// Package config reads and checks larder's configuration file. Parsing is
// strict: a key larder does not know is an error, so a misspelled setting
// cannot be silently ignored. Secrets are never in that file; it names files
// the platform provides. The package makes no network call.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"
	"go.yaml.in/yaml/v3"
)

// Config is the configuration file. A key exists here only once something
// uses it; docs/design.md has the ones still to come.
type Config struct {
	// Listen is the address to serve on.
	Listen string `yaml:"listen"`
	// PublicURL is the address clients use. It may be empty when listen is a
	// loopback address.
	PublicURL string   `yaml:"public_url"`
	TLS       TLS      `yaml:"tls"`
	Database  Database `yaml:"database"`
	Storage   Storage  `yaml:"storage"`
	// Backup is a second bucket, for backups, or nil for none.
	Backup     *Storage   `yaml:"backup"`
	Encryption Encryption `yaml:"encryption"`
	AgeGate    AgeGate    `yaml:"age_gate"`
	OCI        OCI        `yaml:"oci"`
	NPM        Packages   `yaml:"npm"`
	Pub        Packages   `yaml:"pub"`
	// Go is nil when larder serves no Go modules.
	Go   *Go  `yaml:"go"`
	Auth Auth `yaml:"auth"`
}

// TLS is the server's certificate. Without one larder speaks plain HTTP.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Auth says which outside logins larder accepts besides its own tokens.
type Auth struct {
	Issuers []Issuer `yaml:"issuers"`
	// Rules are tried in order, and the first that matches decides.
	Rules []Rule `yaml:"rules"`
}

// Issuer is an OpenID Connect issuer, such as GitHub Actions or a Kubernetes
// cluster.
type Issuer struct {
	Name string `yaml:"name"`
	// URL is the issuer exactly as tokens name it.
	URL string `yaml:"issuer"`
	// Audience is what tokens must be made for.
	Audience string `yaml:"audience"`
	// CAFile holds the only certificates to trust for the issuer's address.
	CAFile string `yaml:"ca_file"`
	// TokenFile holds a bearer token to send when asking for its keys.
	TokenFile string `yaml:"token_file"`
	// KeysFile is a JSON Web Key Set. With it larder never contacts the issuer.
	KeysFile string `yaml:"keys_file"`
}

// Rule gives access to an issuer's tokens whose claims all match.
type Rule struct {
	Issuer string            `yaml:"issuer"`
	Match  map[string]string `yaml:"match"`
	Read   []string          `yaml:"read"`
	Push   []string          `yaml:"push"`
}

// Database is the Postgres database that holds all metadata.
type Database struct {
	// URLFile holds one line, a postgres:// URL.
	URLFile string `yaml:"url_file"`
}

// Storage is the S3-compatible bucket that holds all artifacts.
type Storage struct {
	Endpoint string `yaml:"endpoint"`
	Region   string `yaml:"region"`
	Bucket   string `yaml:"bucket"`
	// CredentialsFile holds one line, access_key:secret_key.
	CredentialsFile string `yaml:"credentials_file"`
	// MaxCacheBytes is how much cached content to keep. Hosted content does not
	// count.
	MaxCacheBytes Bytes `yaml:"max_cache_bytes"`
}

// Bytes is a size that is written with a unit, such as 500GiB.
type Bytes int64

// DefaultMaxCacheBytes is the limit of a configuration that sets none.
const DefaultMaxCacheBytes = Bytes(100 << 30)

var (
	sizePattern = regexp.MustCompile(`^([1-9][0-9]{0,5})(MiB|GiB|TiB)$`)
	sizeUnits   = map[string]int64{"MiB": 1 << 20, "GiB": 1 << 30, "TiB": 1 << 40}
)

// UnmarshalText reads a whole number and a unit.
func (b *Bytes) UnmarshalText(text []byte) error {
	match := sizePattern.FindSubmatch(text)
	if match == nil {
		return fmt.Errorf("%q must be a size such as 500GiB, in MiB, GiB or TiB", text)
	}
	// Six digits of the largest unit fit.
	n, _ := strconv.ParseInt(string(match[1]), 10, 64)
	*b = Bytes(n * sizeUnits[string(match[2])])
	return nil
}

// Encryption configures the key everything stored is protected by.
type Encryption struct {
	// RootKeyFiles each hold one key made by larder key generate. The first
	// one protects new data keys. There are two only while it is replaced.
	RootKeyFiles []string `yaml:"root_key_files"`
	// RecoveryRecipient is the public half of an offline key that can open
	// everything too, or empty.
	RecoveryRecipient string `yaml:"recovery_recipient"`
}

// Modes of the age gate.
const (
	Enforce = "enforce"
	Observe = "observe"
)

// AgeGate says how old a release must be.
type AgeGate struct {
	// Mode is Enforce, or Observe to only report what would be refused.
	Mode   string   `yaml:"mode"`
	MinAge Duration `yaml:"min_age"`
	// ExceptionsFile lists releases to allow early or to deny, or is empty.
	ExceptionsFile string `yaml:"exceptions_file"`
}

// Duration is a time.Duration that can be written in days, such as 7d.
type Duration time.Duration

// UnmarshalText reads what ParseDuration does.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := ParseDuration(string(text))
	*d = Duration(parsed)
	return err
}

// maxDays is the longest duration, in days.
const maxDays = 3650

// ParseDuration reads a positive time such as 7d or 12h.
func ParseDuration(text string) (time.Duration, error) {
	parsed, err := time.ParseDuration(text)
	if number, ok := strings.CutSuffix(text, "d"); ok {
		var days int
		if days, err = strconv.Atoi(number); err == nil && days <= maxDays {
			parsed = time.Duration(days) * 24 * time.Hour
		}
	}
	if err != nil || parsed < time.Second || parsed > maxDays*24*time.Hour {
		return 0, fmt.Errorf("%q must be a time such as 90d or 12h, at most %dd", text, maxDays)
	}
	return parsed, nil
}

// OCI configures the container registry side.
type OCI struct {
	// Trusted lists names, or prefixes that end in a slash, whose images need
	// no age.
	Trusted []string `yaml:"trusted"`
	// Upstreams are the registries to cache, by the first path segment
	// clients use for them, such as docker.io.
	Upstreams map[string]Upstream `yaml:"upstreams"`
	// Hosted are prefixes of repositories that clients push to, such as
	// autobutler/. They are never fetched from anywhere.
	Hosted []string `yaml:"hosted"`
	// FreshFor is how long a tag is served without asking its upstream again.
	FreshFor Duration `yaml:"fresh_for"`
}

// What the package registries are called in names of access, in the database
// and in metrics. No registry in OCI.Upstreams can have these names.
const (
	NPMName = "npm"
	PubName = "pub"
)

var packageRegistries = []string{NPMName, PubName}

// Packages configures a registry of packages. It is off without a URL.
type Packages struct {
	URL string `yaml:"url"`
	// Private lists packages that are never asked for upstream. An entry that
	// ends in * covers every name that starts like it.
	Private []string `yaml:"private"`
	// FreshFor is how long the document of a package is served without asking
	// the registry again.
	FreshFor Duration `yaml:"fresh_for"`
	// MaxFetches is as for Upstream.
	MaxFetches int `yaml:"max_fetches"`
}

// IsPrivate reports whether name must not be asked for upstream. Case does
// not count, so no spelling of a private name leaves larder.
func (p Packages) IsPrivate(name string) bool {
	name = strings.ToLower(name)
	return slices.ContainsFunc(p.Private, func(entry string) bool {
		start, whole := strings.CutSuffix(strings.ToLower(entry), "*")
		return name == start || whole && strings.HasPrefix(name, start)
	})
}

// validate checks the section called key. private is what an entry of Private
// must match, and shape says that in words.
func (p Packages) validate(key, example string, private *regexp.Regexp, shape string) error {
	var errs []error
	if p.URL == "" {
		if len(p.Private) > 0 || p.MaxFetches != 0 {
			errs = append(errs, fmt.Errorf("%s.url is required, for example %s", key, example))
		}
	} else {
		errs = append(errs, checkURL(key+".url", p.URL, example))
	}
	for _, entry := range p.Private {
		if !private.MatchString(entry) {
			errs = append(errs, fmt.Errorf("%s.private: %q must be %s", key, entry, shape))
		}
	}
	if p.MaxFetches < 0 {
		errs = append(errs, fmt.Errorf("%s.max_fetches must be 1 or more", key))
	}
	if p.FreshFor <= 0 || time.Duration(p.FreshFor) > MaxStale {
		errs = append(errs, fmt.Errorf("%s.fresh_for must be a time such as 5m, at most 7d", key))
	}
	return errors.Join(errs...)
}

// Upstream is one remote registry.
type Upstream struct {
	URL string `yaml:"url"`
	// HubURL is the address of Docker Hub's API, which says when a tag was
	// pushed. Empty means https://hub.docker.com if URL is Docker Hub's
	// registry, and that nobody is asked otherwise.
	HubURL string `yaml:"hub_url"`
	// CredentialsFile holds one line, username:password. Empty means larder
	// pulls anonymously.
	CredentialsFile string `yaml:"credentials_file"`
	// Trace sends the W3C trace context to this upstream. Set it only for
	// registries we run.
	Trace bool `yaml:"trace"`
	// MaxFetches is the most fetches from it at once, per server. 0 means
	// DefaultMaxFetches.
	MaxFetches int `yaml:"max_fetches"`
}

// Go configures the Go module proxy.
type Go struct {
	// URL is the module mirror to cache.
	URL string `yaml:"url"`
	// Index is the server that says when the mirror first had each version.
	Index string `yaml:"index"`
	// SumDB is the checksum database to pass on, as GOSUMDB names it: a name,
	// and an address if that is not https:// and the name.
	SumDB string `yaml:"sumdb"`
	// Private are patterns, as in GOPRIVATE, of modules that are never asked
	// for upstream.
	Private []string `yaml:"private"`
}

// The names of the servers behind Go, in metrics. No registry may have them.
const (
	GoMirror = "go"
	GoIndex  = "go-index"
	GoSumDB  = "go-sumdb"
)

// Checksums returns the name and the address of the checksum database.
func (g Go) Checksums() (name, address string) {
	name, address, _ = strings.Cut(g.SumDB, " ")
	return name, cmp.Or(address, "https://"+name)
}

func (g Go) validate() error {
	errs := []error{checkURL("go.url", g.URL, "https://proxy.golang.org"), checkURL("go.index", g.Index, "https://index.golang.org")}
	name, address := g.Checksums()
	if !upstreamName.MatchString(name) {
		errs = append(errs, errors.New("go.sumdb must be the name of a checksum database, such as sum.golang.org, and can have its address after a space"))
	}
	errs = append(errs, checkURL("go.sumdb", address, "https://sum.golang.org"))
	for _, pattern := range g.Private {
		if _, err := path.Match(pattern, ""); err != nil || pattern == "" || strings.Contains(pattern, ",") {
			errs = append(errs, fmt.Errorf("go.private: %q must be one module path or a pattern, such as github.com/autobutler-org/private-*", pattern))
		}
	}
	return errors.Join(errs...)
}

// DefaultMaxFetches is the limit of an upstream that sets none. Each fetch can
// hold 16 MiB in memory.
const DefaultMaxFetches = 16

// defaultRegion is what S3-compatible services without regions expect.
const defaultRegion = "us-east-1"

// MaxStale is how long a tag is served without word from its upstream.
const MaxStale = 7 * 24 * time.Hour

// npmWord is a scope or a name. Old packages have capital letters.
const npmWord = `[a-zA-Z0-9~_-][a-zA-Z0-9~._-]*`

var (
	unknownKey   = regexp.MustCompile(`field (\S+) not found in type \S+`)
	hostedPrefix = regexp.MustCompile(`^([a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*/)+$`)
	upstreamName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$`)

	npmPrivate = regexp.MustCompile(`^(@` + npmWord + `/(\*|` + npmWord + `)|` + npmWord + `)$`)
	pubPrivate = regexp.MustCompile(`^[a-zA-Z0-9_]+\*?$`)
	npmAccess  = regexp.MustCompile(`^npm/(@` + npmWord + `/(` + npmWord + `)?|` + npmWord + `)$`)
)

// Parse reads and validates a configuration file's contents. The error lists
// every problem found.
func Parse(raw []byte) (Config, error) {
	cfg := Config{Listen: "127.0.0.1:8080", Storage: Storage{Region: defaultRegion, MaxCacheBytes: DefaultMaxCacheBytes}, AgeGate: AgeGate{Mode: Enforce, MinAge: Duration(7 * 24 * time.Hour)}, OCI: OCI{FreshFor: Duration(5 * time.Minute)}, NPM: Packages{FreshFor: Duration(5 * time.Minute)}, Pub: Packages{FreshFor: Duration(5 * time.Minute)}}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		if te, ok := errors.AsType[*yaml.TypeError](err); ok {
			var errs []error
			for _, e := range te.Errors {
				errs = append(errs, errors.New(unknownKey.ReplaceAllString(e, `unknown key "$1"`)))
			}
			return Config{}, errors.Join(errs...)
		}
		return Config{}, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Config{}, errors.New("the file holds more than one YAML document; keep one")
	}
	if cfg.Backup != nil && cfg.Backup.Region == "" {
		cfg.Backup.Region = defaultRegion
	}
	if cfg.Go != nil {
		cfg.Go.Index = cmp.Or(cfg.Go.Index, "https://index.golang.org")
		cfg.Go.SumDB = cmp.Or(cfg.Go.SumDB, "sum.golang.org")
	}
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	var errs []error
	errs = append(errs, c.checkAddresses(), c.Auth.validate())
	errs = append(errs, checkFile("database.url_file", c.Database.URLFile),
		c.Storage.validate("storage"))
	if c.Backup != nil {
		errs = append(errs, c.Backup.validate("backup"))
		if c.Backup.Endpoint == c.Storage.Endpoint && c.Backup.Bucket == c.Storage.Bucket {
			errs = append(errs, errors.New("backup.bucket must be another bucket than storage.bucket, best at another provider"))
		}
	}
	if len(c.Encryption.RootKeyFiles) == 0 {
		errs = append(errs, errors.New("encryption.root_key_files is required; create a key with: larder key generate --out /etc/larder/root.key"))
	}
	for _, path := range c.Encryption.RootKeyFiles {
		errs = append(errs, checkFile("encryption.root_key_files", path))
	}
	if to := c.Encryption.RecoveryRecipient; to != "" {
		if _, err := age.ParseHybridRecipient(to); err != nil {
			errs = append(errs, errors.New("encryption.recovery_recipient must be a post-quantum age public key, which starts with age1pq1"))
		}
	}
	if len(c.OCI.Upstreams)+len(c.OCI.Hosted) == 0 && c.NPM.URL+c.Pub.URL == "" && c.Go == nil {
		errs = append(errs, errors.New("there is nothing to serve: oci.upstreams needs at least one registry, for example docker.io: {url: https://registry-1.docker.io}, or set oci.hosted, npm.url, go.url or pub.url"))
	}
	for _, prefix := range c.OCI.Hosted {
		if !hostedPrefix.MatchString(prefix) {
			errs = append(errs, fmt.Errorf("oci.hosted: %q must be a prefix in lowercase that ends in a slash, such as autobutler/", prefix))
		}
		first, _, _ := strings.Cut(prefix, "/")
		if first == GoMirror {
			errs = append(errs, fmt.Errorf("oci.hosted: %q cannot be hosted, because access names that start with go/ are taken by Go modules", prefix))
		}
		if slices.Contains(packageRegistries, first) {
			errs = append(errs, fmt.Errorf("oci.hosted: %q cannot be hosted, because the name %s is taken by the %s registry", prefix, first, first))
		}
		if _, ok := c.OCI.Upstreams[first]; ok {
			errs = append(errs, fmt.Errorf("oci.hosted: %q cannot be hosted, because %s is in oci.upstreams", prefix, first))
		}
	}
	if c.OCI.FreshFor <= 0 || time.Duration(c.OCI.FreshFor) > MaxStale {
		errs = append(errs, errors.New("oci.fresh_for must be a time such as 5m, at most 7d"))
	}
	errs = append(errs, c.checkAgeGate(),
		c.NPM.validate("npm", "https://registry.npmjs.org", npmPrivate, "a scope such as @autobutler/*, or one full name"),
		c.Pub.validate("pub", "https://pub.dev", pubPrivate, "one full name, or the start of names and a * such as autobutler_*"))
	if c.Go != nil {
		errs = append(errs, c.Go.validate())
	}
	names := make([]string, 0, len(c.OCI.Upstreams))
	for name := range c.OCI.Upstreams {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		if !upstreamName.MatchString(name) {
			errs = append(errs, fmt.Errorf("oci.upstreams: %q is not a registry name such as docker.io", name))
		}
		if slices.Contains([]string{GoMirror, GoIndex, GoSumDB}, name) {
			errs = append(errs, fmt.Errorf("oci.upstreams: the name %q is taken by Go modules; use another", name))
		}
		if slices.Contains(packageRegistries, name) {
			errs = append(errs, fmt.Errorf("oci.upstreams: the name %s is taken by the %s registry; use another one", name, name))
		}
		if err := c.OCI.Upstreams[name].validate(); err != nil {
			errs = append(errs, fmt.Errorf("oci.upstreams: %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (s Storage) validate(section string) error {
	errs := []error{
		checkURL(section+".endpoint", s.Endpoint, "https://nyc3.digitaloceanspaces.com"),
		checkFile(section+".credentials_file", s.CredentialsFile),
	}
	if s.Bucket == "" {
		errs = append(errs, errors.New(section+".bucket is required"))
	}
	return errors.Join(errs...)
}

func (c Config) checkAgeGate() error {
	var errs []error
	if c.AgeGate.Mode != Enforce && c.AgeGate.Mode != Observe {
		errs = append(errs, fmt.Errorf("age_gate.mode %q must be enforce, or observe to report refusals and serve anyway", c.AgeGate.Mode))
	}
	if c.AgeGate.MinAge <= 0 {
		errs = append(errs, errors.New("age_gate.min_age must be a time such as 7d"))
	}
	if path := c.AgeGate.ExceptionsFile; path != "" && !filepath.IsAbs(path) {
		errs = append(errs, errors.New("age_gate.exceptions_file must be an absolute path"))
	}
	for _, name := range c.OCI.Trusted {
		registry, _, ok := strings.Cut(name, "/")
		if _, known := c.OCI.Upstreams[registry]; !ok || !known || !accessName.MatchString(name) {
			errs = append(errs, fmt.Errorf("oci.trusted: %q must start with a name from oci.upstreams, and be a prefix that ends in a slash such as ghcr.io/autobutler-org/, or one full name", name))
		}
	}
	return errors.Join(errs...)
}

// checkAddresses makes sure that no login crosses a network unencrypted.
func (c Config) checkAddresses() error {
	var errs []error
	host, _, err := net.SplitHostPort(c.Listen)
	if err != nil {
		errs = append(errs, fmt.Errorf("listen %q is not an address such as 127.0.0.1:8080", c.Listen))
	}
	if c.TLS != (TLS{}) {
		errs = append(errs, checkFile("tls.cert_file", c.TLS.CertFile), checkFile("tls.key_file", c.TLS.KeyFile))
	}
	if err == nil && !isLoopback(host) {
		if c.TLS == (TLS{}) {
			errs = append(errs, fmt.Errorf("listen %q is not a loopback address, so tls.cert_file and tls.key_file are required: clients send their tokens to it", c.Listen))
		}
		if c.PublicURL == "" {
			errs = append(errs, fmt.Errorf("listen %q is not a loopback address, so public_url is required, for example https://larder.example.com", c.Listen))
		}
	}
	if c.PublicURL != "" {
		errs = append(errs, checkURL("public_url", c.PublicURL, "https://larder.example.com"))
		if public, err := url.Parse(c.PublicURL); err == nil && public.Scheme == "http" && !isLoopback(public.Hostname()) {
			errs = append(errs, errors.New("public_url must be an https address: clients send their tokens to it"))
		}
	}
	return errors.Join(errs...)
}

func isLoopback(host string) bool {
	ip := net.ParseIP(host)
	return host == "localhost" || ip != nil && ip.IsLoopback()
}

const githubIssuer = "https://token.actions.githubusercontent.com"

var (
	issuerName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	// impersonal claims do not say who a token is for.
	impersonal = []string{"iss", "aud", "exp", "iat", "nbf", "jti"}
	// githubOwners are the claims of a GitHub token that say whose workflow it
	// is. Anyone can get one with any other claim, such as ref.
	githubOwners = []string{"sub", "repository", "repository_id", "repository_owner", "repository_owner_id"}
	accessName   = regexp.MustCompile(`^[a-z0-9]+([._:/-]+[a-z0-9]+)*/?$`)
)

func (a Auth) validate() error {
	var errs []error
	urls := map[string]string{}
	for i, issuer := range a.Issuers {
		where := fmt.Sprintf("auth.issuers[%d]", i)
		if !issuerName.MatchString(issuer.Name) || issuer.Name == "larder" || issuer.Name == "unknown" {
			errs = append(errs, fmt.Errorf("%s: name %q must be lowercase letters, digits and dashes, and not larder or unknown", where, issuer.Name))
		}
		if _, ok := urls[issuer.Name]; ok {
			errs = append(errs, fmt.Errorf("%s: the name %q is used twice", where, issuer.Name))
		}
		for name, other := range urls {
			if other == issuer.URL {
				errs = append(errs, fmt.Errorf("%s: %s has the same issuer; a token could not be told apart", where, name))
			}
		}
		urls[issuer.Name] = issuer.URL
		if err := issuer.validate(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	for i, rule := range a.Rules {
		where := fmt.Sprintf("auth.rules[%d]", i)
		url, ok := urls[rule.Issuer]
		if !ok {
			errs = append(errs, fmt.Errorf("%s: issuer %q is not the name of one in auth.issuers", where, rule.Issuer))
		}
		if err := rule.validate(url); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
	}
	return errors.Join(errs...)
}

func (i Issuer) validate() error {
	parsed, err := url.Parse(i.URL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		// Not repeated, since it could hold a password.
		return errors.New("issuer must be an https address, for example " + githubIssuer)
	}
	if i.Audience == "" {
		return errors.New("audience is required; use larder's own address, and ask the issuer for a token with that audience")
	}
	for key, path := range map[string]string{"ca_file": i.CAFile, "token_file": i.TokenFile, "keys_file": i.KeysFile} {
		if path != "" && !filepath.IsAbs(path) {
			return fmt.Errorf("%s must be an absolute path", key)
		}
	}
	if i.KeysFile != "" && (i.CAFile != "" || i.TokenFile != "") {
		return errors.New("keys_file replaces asking the issuer, so ca_file and token_file have no use; remove one or the other")
	}
	if i.TokenFile != "" && i.CAFile == "" {
		return errors.New("token_file needs ca_file, so the token only goes to a server of that authority")
	}
	return nil
}

func (r Rule) validate(issuerURL string) error {
	personal := func(claim string) bool { return !slices.Contains(impersonal, claim) }
	need := "a claim that says who the token is for, such as sub; an issuer and an audience alone let in everyone the issuer knows"
	if issuerURL == githubIssuer {
		personal = func(claim string) bool { return slices.Contains(githubOwners, claim) }
		need = "one of " + strings.Join(githubOwners, ", ") + "; without it the rule lets in workflows of any GitHub user"
	}
	found := false
	for claim, value := range r.Match {
		if value == "" || strings.Contains(value, "*") {
			return fmt.Errorf("match.%s must be the exact value of the claim; there are no wildcards", claim)
		}
		found = found || personal(claim)
	}
	if !found {
		return errors.New("match needs " + need)
	}
	if len(r.Read)+len(r.Push) == 0 {
		return errors.New("the rule gives no access; set read or push")
	}
	for _, name := range slices.Concat(r.Read, r.Push) {
		if err := CheckAccess(name); err != nil {
			return err
		}
	}
	return nil
}

// goAccess matches entries for Go modules. Their paths can have capitals.
var goAccess = regexp.MustCompile(`^go/([A-Za-z0-9._~-]+/)*([A-Za-z0-9._~-]+)?$`)

// CheckAccess checks one entry of a list of names someone may read or push:
// "*" for everything, a prefix that ends in a slash, or one full name.
func CheckAccess(name string) error {
	if name != "*" && !accessName.MatchString(name) && !goAccess.MatchString(name) && !npmAccess.MatchString(name) {
		return fmt.Errorf("access %q must be * for everything, a prefix that ends in a slash such as docker.io/library/ or npm/, or one full name such as docker.io/library/alpine or npm/@babel/core", name)
	}
	return nil
}

// Covers reports whether name is in a list of such entries.
func Covers(list []string, name string) bool {
	return slices.ContainsFunc(list, func(entry string) bool {
		return entry == "*" || entry == name || strings.HasSuffix(entry, "/") && strings.HasPrefix(name, entry)
	})
}

func (u Upstream) validate() error {
	if err := checkURL("url", u.URL, "https://registry-1.docker.io"); err != nil {
		return err
	}
	if u.HubURL != "" {
		if err := checkURL("hub_url", u.HubURL, "https://hub.docker.com"); err != nil {
			return err
		}
	}
	if u.MaxFetches < 0 {
		return errors.New("max_fetches must be 1 or more")
	}
	if u.CredentialsFile != "" {
		return checkFile("credentials_file", u.CredentialsFile)
	}
	return nil
}

// checkURL never puts the URL in its error, since it can hold a password.
func checkURL(key, raw, example string) error {
	parsed, err := url.Parse(raw)
	switch {
	case err != nil:
		return fmt.Errorf("%s is not a valid URL", key)
	case parsed.Scheme != "https" && parsed.Scheme != "http" || parsed.Host == "":
		return fmt.Errorf("%s must be an http or https address, for example %s", key, example)
	case parsed.User != nil:
		return fmt.Errorf("%s must not contain credentials", key)
	case strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "":
		return fmt.Errorf("%s must have no path, query or fragment", key)
	}
	return nil
}

func checkFile(key, path string) error {
	switch {
	case path == "":
		return fmt.Errorf("%s is required; it names a file that holds the secret", key)
	case !filepath.IsAbs(path):
		return fmt.Errorf("%s must be an absolute path", key)
	}
	return nil
}

// ReadPair reads a file with one line, name:secret.
func ReadPair(path string) (name, secret string, err error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", "", fmt.Errorf("read the credentials: %w", err)
	}
	name, secret, ok := strings.Cut(strings.TrimSpace(string(raw)), ":")
	if !ok || name == "" || secret == "" {
		return "", "", fmt.Errorf("%s must hold one line, name:secret", path)
	}
	return name, secret, nil
}
