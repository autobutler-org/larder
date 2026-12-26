package agegate

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// maxExpiry is how far away the end of an allow entry may be.
const maxExpiry = 30 * 24 * time.Hour

// Exceptions is the exceptions file.
type Exceptions struct {
	Allow []Allow `yaml:"allow"`
	Deny  []Deny  `yaml:"deny"`
}

// Allow lets one exact release through before it is old enough.
type Allow struct {
	Protocol string `yaml:"protocol"`
	Name     string `yaml:"name"`
	// Digest is the release of an image, and Version that of a package.
	Digest  string `yaml:"digest"`
	Version string `yaml:"version"`
	Reason  string `yaml:"reason"`
	// ApprovedBy is who decided this.
	ApprovedBy string `yaml:"approved_by"`
	// Expires is when the entry stops working. A date means its first moment
	// in UTC.
	Expires time.Time `yaml:"expires"`
}

// Deny refuses a release however old it is.
type Deny struct {
	Protocol string `yaml:"protocol"`
	Name     string `yaml:"name"`
	Digest   string `yaml:"digest"`
	// Version is a package's version, or "*" for everything of that name.
	Version string `yaml:"version"`
	Reason  string `yaml:"reason"`
}

var (
	digestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	namePattern   = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?(/[a-z0-9]+([._-]+[a-z0-9]+)*)+$`)
	npmName       = regexp.MustCompile(`^(@[a-zA-Z0-9~_-][a-zA-Z0-9~._-]*/)?[a-zA-Z0-9~_][a-zA-Z0-9~._-]*$`)
	npmVersion    = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// LoadExceptions reads the file at path, or none if path is empty.
func LoadExceptions(path string, now time.Time) (Exceptions, error) {
	if path == "" {
		return Exceptions{}, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Exceptions{}, fmt.Errorf("read age_gate.exceptions_file: %w", err)
	}
	e, err := ParseExceptions(raw, now)
	if err != nil {
		return Exceptions{}, fmt.Errorf("%s:\n  %s", path, strings.ReplaceAll(err.Error(), "\n", "\n  "))
	}
	return e, nil
}

// ParseExceptions reads and checks the contents of an exceptions file. The
// error lists every problem. An entry that has expired is no problem, since
// the file must not turn invalid by itself.
func ParseExceptions(raw []byte, now time.Time) (Exceptions, error) {
	var e Exceptions
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&e); err != nil && !errors.Is(err, io.EOF) {
		return Exceptions{}, fmt.Errorf("parse YAML: %w", err)
	}
	if err := dec.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return Exceptions{}, errors.New("the file holds more than one YAML document; keep one")
	}
	var errs []error
	problem := func(list string, i int, text string) {
		errs = append(errs, fmt.Errorf("%s[%d]: %s", list, i, text))
	}
	common := func(list string, i int, protocol, name, reason string) {
		switch {
		case protocol != OCI && protocol != NPM:
			problem(list, i, "protocol must be oci or npm, the ones larder has an age gate for")
		case protocol == OCI && !namePattern.MatchString(name):
			problem(list, i, "name must be a full image name with its upstream, such as docker.io/library/caddy")
		case protocol == NPM && !npmName.MatchString(name):
			problem(list, i, "name must be a package name, such as left-pad or @babel/core")
		}
		if strings.TrimSpace(reason) == "" {
			problem(list, i, "reason is required")
		}
	}
	// exact reports whether an entry names one release, the way its protocol
	// does.
	exact := func(protocol, digest, version string) bool {
		if protocol == NPM {
			return digest == "" && npmVersion.MatchString(version)
		}
		return version == "" && digestPattern.MatchString(digest)
	}
	for i, a := range e.Allow {
		common("allow", i, a.Protocol, a.Name, a.Reason)
		if !exact(a.Protocol, a.Digest, a.Version) {
			what := "digest must be the exact digest, sha256: and 64 hex digits, and version is not for images"
			if a.Protocol == NPM {
				what = "version must be one exact version such as 1.3.0, and digest is not for packages"
			}
			problem("allow", i, what)
		}
		if strings.TrimSpace(a.ApprovedBy) == "" {
			problem("allow", i, "approved_by is required")
		}
		if a.Expires.IsZero() || a.Expires.After(now.Add(maxExpiry)) {
			problem("allow", i, "expires must be a date at most 30 days away")
		}
	}
	for i, d := range e.Deny {
		common("deny", i, d.Protocol, d.Name, d.Reason)
		if everything := d.Version == "*" && d.Digest == ""; !everything && !exact(d.Protocol, d.Digest, d.Version) {
			problem("deny", i, `set digest to an exact digest, or version to one exact version for npm, or version to "*" for everything of that name`)
		}
	}
	if len(errs) > 0 {
		return Exceptions{}, errors.Join(errs...)
	}
	return e, nil
}
