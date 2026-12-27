package deploy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
)

const (
	// publicName is what the certificate of a larder under test is for.
	publicName = "larder.test"
	// smallImage is a public image of less than 1 MiB, from a registry that
	// does not limit anonymous pulls. Its first segment names the upstream.
	smallImage = "registry.k8s.io/pause:3.10"
	// layerAttempts is how often docker asks for a layer whose download broke.
	layerAttempts = 5
)

// needs skips a test unless variable is set, which target does.
func needs(t *testing.T, variable, target string) {
	t.Helper()
	if os.Getenv(variable) == "" {
		t.Skipf("set %s, or run make %s", variable, target)
	}
}

// run returns the standard output of a program that must succeed.
func run(t *testing.T, stdin, program string, args ...string) string {
	t.Helper()
	out, err := try(t.Context(), stdin, program, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func try(ctx context.Context, stdin, program string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, program, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = strings.NewReader(stdin), &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%s %s: %w\n%s%s", program, strings.Join(args, " "), err, stdout.String(), stderr.String())
	}
	return stdout.String(), nil
}

// eventually repeats check until it returns nil or limit is over.
func eventually(t *testing.T, limit time.Duration, check func() error) {
	t.Helper()
	deadline := time.Now().Add(limit)
	for {
		err := check()
		if err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s: %v", limit, err)
		}
		time.Sleep(time.Second)
	}
}

// certificate returns a self-signed certificate for publicName, and its key.
func certificate(t *testing.T) (cert, key []byte) {
	t.Helper()
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{publicName}, IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
}

// registryClient pulls and pushes as container clients do, over TLS.
type registryClient struct {
	rt    http.RoundTripper
	token string
}

// newRegistryClient reaches publicName at address, such as 127.0.0.1:8443, and
// trusts only cert.
func newRegistryClient(t *testing.T, address, token string, cert []byte) registryClient {
	t.Helper()
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(cert) {
		t.Fatal("no certificate")
	}
	rt := &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, address)
		},
		ForceAttemptHTTP2: true,
	}
	t.Cleanup(rt.CloseIdleConnections)
	return registryClient{rt: rt, token: strings.TrimSpace(token)}
}

func (c registryClient) options(ctx context.Context) []remote.Option {
	return []remote.Option{
		remote.WithContext(ctx), remote.WithTransport(c.rt),
		remote.WithAuth(&authn.Basic{Username: "anyone", Password: c.token}),
		remote.WithPlatform(v1.Platform{OS: "linux", Architecture: "amd64"}),
	}
}

// pull reads image, such as smallImage, through larder with all its layers and
// returns its digest. go-containerregistry checks every digest and repeats
// requests that fail, but not a download that breaks off. Docker repeats those
// too, so pull does.
func (c registryClient) pull(ctx context.Context, image string) (string, error) {
	ref, err := name.ParseReference(publicName + "/" + image)
	if err != nil {
		return "", err
	}
	img, err := remote.Image(ref, c.options(ctx)...)
	if err != nil {
		return "", fmt.Errorf("pull %s: %w", image, err)
	}
	digest, err := img.Digest()
	if err != nil {
		return "", err
	}
	if _, err := img.RawConfigFile(); err != nil {
		return "", fmt.Errorf("pull the config of %s: %w", image, err)
	}
	layers, err := img.Layers()
	if err != nil {
		return "", err
	}
	for _, layer := range layers {
		for attempt := 1; ; attempt++ {
			err := download(layer)
			if err == nil {
				break
			}
			// An answer from larder is not a broken download.
			if _, answered := errors.AsType[*transport.Error](err); answered || attempt == layerAttempts || ctx.Err() != nil {
				return "", fmt.Errorf("pull a layer of %s: %w", image, err)
			}
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	return digest.String(), nil
}

func download(layer v1.Layer) error {
	content, err := layer.Compressed()
	if err != nil {
		return err
	}
	_, err = io.Copy(io.Discard, content)
	return errors.Join(err, content.Close())
}

// push sends a new random image to a hosted repository, such as ours/app:v1,
// and returns its digest.
func (c registryClient) push(ctx context.Context, image string) (string, error) {
	ref, err := name.ParseReference(publicName + "/" + image)
	if err != nil {
		return "", err
	}
	img, err := random.Image(64<<10, 2)
	if err != nil {
		return "", err
	}
	if err := remote.Write(ref, img, c.options(ctx)...); err != nil {
		return "", fmt.Errorf("push %s: %w", image, err)
	}
	digest, err := img.Digest()
	return digest.String(), err
}
