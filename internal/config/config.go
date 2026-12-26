// Package config reads and checks larder's configuration file. Parsing is
// strict: a key larder does not know is an error, so a misspelled setting
// cannot be silently ignored. Secrets are never in that file; it names files
// the platform provides. The package makes no network call.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"filippo.io/age"
	"go.yaml.in/yaml/v3"
)

// Config is the configuration file. A key exists here only once something
// uses it; docs/design.md has the ones still to come.
type Config struct {
	// Listen is the address to serve on.
	Listen     string     `yaml:"listen"`
	Database   Database   `yaml:"database"`
	Storage    Storage    `yaml:"storage"`
	Encryption Encryption `yaml:"encryption"`
	OCI        OCI        `yaml:"oci"`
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

// OCI configures the container registry side.
type OCI struct {
	// Upstreams are the registries to cache, by the first path segment
	// clients use for them, such as docker.io.
	Upstreams map[string]Upstream `yaml:"upstreams"`
}

// Upstream is one remote registry.
type Upstream struct {
	URL string `yaml:"url"`
	// CredentialsFile holds one line, username:password. Empty means larder
	// pulls anonymously.
	CredentialsFile string `yaml:"credentials_file"`
	// Trace sends the W3C trace context to this upstream. Set it only for
	// registries we run.
	Trace bool `yaml:"trace"`
}

var (
	unknownKey   = regexp.MustCompile(`field (\S+) not found in type \S+`)
	upstreamName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$`)
)

// Parse reads and validates a configuration file's contents. The error lists
// every problem found.
func Parse(raw []byte) (Config, error) {
	cfg := Config{Listen: "127.0.0.1:8080", Storage: Storage{Region: "us-east-1"}}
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
	if err := cfg.validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) validate() error {
	var errs []error
	host, _, err := net.SplitHostPort(c.Listen)
	switch ip := net.ParseIP(host); {
	case err != nil:
		errs = append(errs, fmt.Errorf("listen %q is not an address such as 127.0.0.1:8080", c.Listen))
	case host != "localhost" && (ip == nil || !ip.IsLoopback()):
		errs = append(errs, fmt.Errorf("listen %q must be a loopback address, because larder has no login yet", c.Listen))
	}
	errs = append(errs, checkFile("database.url_file", c.Database.URLFile),
		checkURL("storage.endpoint", c.Storage.Endpoint, "https://nyc3.digitaloceanspaces.com"),
		checkFile("storage.credentials_file", c.Storage.CredentialsFile))
	if c.Storage.Bucket == "" {
		errs = append(errs, errors.New("storage.bucket is required"))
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
	if len(c.OCI.Upstreams) == 0 {
		errs = append(errs, errors.New("oci.upstreams needs at least one registry, for example docker.io: {url: https://registry-1.docker.io}"))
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
		if err := c.OCI.Upstreams[name].validate(); err != nil {
			errs = append(errs, fmt.Errorf("oci.upstreams: %s: %w", name, err))
		}
	}
	return errors.Join(errs...)
}

func (u Upstream) validate() error {
	if err := checkURL("url", u.URL, "https://registry-1.docker.io"); err != nil {
		return err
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
