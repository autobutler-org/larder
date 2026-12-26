// Package config reads and checks larder's configuration file. Parsing is
// strict: a key larder does not know is an error, so a misspelled setting
// cannot be silently ignored. The package opens no other file and makes no
// network call.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

// Config is the configuration file. A key exists here only once something
// uses it; docs/design.md has the ones still to come.
type Config struct {
	// Listen is the address to serve on.
	Listen string `yaml:"listen"`
	// DataDir holds the database and the stored objects.
	DataDir string `yaml:"data_dir"`
	OCI     OCI    `yaml:"oci"`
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
}

var (
	unknownKey   = regexp.MustCompile(`field (\S+) not found in type \S+`)
	upstreamName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]+)?$`)
)

// Parse reads and validates a configuration file's contents. The error lists
// every problem found.
func Parse(raw []byte) (Config, error) {
	cfg := Config{Listen: "127.0.0.1:8080"}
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
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		errs = append(errs, fmt.Errorf("listen %q is not an address such as 127.0.0.1:8080", c.Listen))
	}
	switch {
	case c.DataDir == "":
		errs = append(errs, errors.New("data_dir is required, for example data_dir: /var/lib/larder"))
	case !filepath.IsAbs(c.DataDir):
		errs = append(errs, fmt.Errorf("data_dir %q must be an absolute path", c.DataDir))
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

// validate never puts the URL in its error, since it can hold a password.
func (u Upstream) validate() error {
	parsed, err := url.Parse(u.URL)
	switch {
	case err != nil:
		return errors.New("url is not a valid URL")
	case parsed.Scheme != "https" && parsed.Scheme != "http" || parsed.Host == "":
		return errors.New("url must be an http or https address, for example https://registry-1.docker.io")
	case parsed.User != nil:
		return errors.New("url must not contain credentials")
	case strings.Trim(parsed.Path, "/") != "" || parsed.RawQuery != "" || parsed.Fragment != "":
		return errors.New("url must have no path, query or fragment")
	}
	return nil
}
