package server

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/telemetry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
	"github.com/minio/minio-go/v7"
)

// dump returns every row of every table as text.
func (s services) dump(t *testing.T) string {
	t.Helper()
	pool := s.pool(t)
	var all strings.Builder
	rows, err := pool.Query(t.Context(), "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil || len(tables) < 4 {
		t.Fatalf("tables %v, %v", tables, err)
	}
	for _, table := range tables {
		var text string
		if err := pool.QueryRow(t.Context(), "SELECT coalesce(string_agg(encode(convert_to(r::text, 'UTF8'), 'escape'), ' '), '') FROM "+table+" AS r").Scan(&text); err != nil {
			t.Fatal(err)
		}
		all.WriteString(text)
	}
	return all.String()
}

func TestNothingIsStoredInPlaintext(t *testing.T) {
	clearOTEL(t)
	scratch := t.TempDir()
	t.Setenv("TMPDIR", scratch)
	const marker = "MARKED-LAYER-CONTENT-"
	layer := static.NewLayer([]byte(strings.Repeat(marker, 1<<20)), types.DockerLayer) // more than one part
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		t.Fatal(err)
	}
	up := newUpstream(t)
	up.push(t, "r", img)

	reached, k := newServices(t).linked(t)
	var mu sync.Mutex
	var sent bytes.Buffer
	onDisk := 0
	k.bucket.hook(func(r *http.Request) {
		if r.Method != http.MethodPut {
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		files, _ := os.ReadDir(scratch)
		mu.Lock()
		defer mu.Unlock()
		sent.Write(body)
		onDisk += len(files)
	}, nil)
	l := reached.start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	l.pull(t, "a.io/r:latest")

	mu.Lock()
	defer mu.Unlock()
	if sent.Len() < 20<<20 {
		t.Fatalf("saw %d bytes go to the bucket, so the search proves nothing", sent.Len())
	}
	// Any run of the layer longer than the marker holds a whole one.
	if bytes.Contains(sent.Bytes(), []byte(marker)) || bytes.Contains(sent.Bytes(), []byte("rootfs")) {
		t.Error("plaintext was sent to the bucket")
	}
	if strings.Contains(l.dump(t), marker) || strings.Contains(l.dump(t), "AGE-SECRET-KEY") {
		t.Error("plaintext or a bare key is in the database")
	}
	if files, err := os.ReadDir(scratch); err != nil || len(files)+onDisk != 0 {
		t.Errorf("larder used local disk: %d files during and %d after, %v", onDisk, len(files), err)
	}
}

func TestRangesAtChunkBoundaries(t *testing.T) {
	clearOTEL(t)
	const chunk = 64 << 10
	content := make([]byte, 5*chunk+7)
	if _, err := rand.Read(content); err != nil {
		t.Fatal(err)
	}
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer(content, types.DockerLayer))
	if err != nil {
		t.Fatal(err)
	}
	up := newUpstream(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest := layerDigest(t, img, 0)
	l.get(t, "/v2/a.io/r/blobs/"+digest)
	size := len(content)
	for _, r := range [][2]int{
		{0, 0},
		{chunk - 1, chunk - 1},
		{chunk, chunk},
		{chunk - 1, chunk},
		{chunk, 2*chunk - 1},
		{4*chunk - 1, 4 * chunk},
		{5*chunk - 1, 5 * chunk},
		{5 * chunk, size - 1},
		{size - 1, size - 1},
		{0, size - 1},
	} {
		header := fmt.Sprintf("bytes=%d-%d", r[0], r[1])
		if status, body, err := l.raw(t, "/v2/a.io/r/blobs/"+digest, header); status != http.StatusPartialContent || err != nil || !bytes.Equal(body, content[r[0]:r[1]+1]) {
			t.Errorf("%s: %d with %d bytes, %v", header, status, len(body), err)
		}
	}
	for _, n := range []int{1, 7, 8, chunk, chunk + 7, chunk + 8, size} {
		header := fmt.Sprintf("bytes=-%d", n)
		if status, body, err := l.raw(t, "/v2/a.io/r/blobs/"+digest, header); status != http.StatusPartialContent || err != nil || !bytes.Equal(body, content[size-n:]) {
			t.Errorf("%s: %d with %d bytes, %v", header, status, len(body), err)
		}
	}
	// The same digest stored elsewhere gets another name, so a name says
	// nothing about it.
	other := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	other.get(t, "/v2/a.io/r/blobs/"+digest)
	one, two := l.objectOf(t, digest), other.objectOf(t, digest)
	if one == two || !regexp.MustCompile(`^o/[A-Z2-7]{26}$`).MatchString(one) {
		t.Errorf("objects %q and %q, want random names", one, two)
	}
}

// Someone who can write to the bucket changes an object in every way short of
// removing it. No client may get a byte that is not the layer's.
func TestTamperingIsDetected(t *testing.T) {
	// The layers have the same size, so only the header tells them apart.
	content, second := make([]byte, 1<<20), make([]byte, 1<<20)
	_, _ = rand.Read(content)
	_, _ = rand.Read(second)
	img, err := mutate.AppendLayers(empty.Image, static.NewLayer(content, types.DockerLayer), static.NewLayer(second, types.DockerLayer))
	if err != nil {
		t.Fatal(err)
	}
	digest := layerDigest(t, img, 0)
	flip := func(at func(size int) int) func([]byte, []byte) []byte {
		return func(object, _ []byte) []byte {
			changed := bytes.Clone(object)
			changed[at(len(object))] ^= 1
			return changed
		}
	}
	// age writes its version, one stanza and a MAC of the header first.
	header := func(object []byte) int { return bytes.Index(object, []byte("\n---")) }
	const chunk = 64<<10 + 16
	tests := map[string]struct {
		tamper func(object, other []byte) []byte
		// late means the header and the length are intact, so the damage may be
		// found while reading: the answer is cut short before it, and a range
		// that does not reach it is served.
		late bool
	}{
		"header":          {tamper: func(o, _ []byte) []byte { return flip(func(int) int { return header(o) - 10 })(o, nil) }},
		"nonce":           {tamper: func(o, _ []byte) []byte { return flip(func(int) int { return header(o) + 60 })(o, nil) }},
		"first chunk":     {tamper: flip(func(int) int { return 4096 }), late: true},
		"middle":          {tamper: flip(func(size int) int { return size / 2 }), late: true},
		"last byte":       {tamper: flip(func(size int) int { return size - 1 }), late: true},
		"one byte short":  {tamper: func(o, _ []byte) []byte { return o[:len(o)-1] }},
		"one chunk short": {tamper: func(o, _ []byte) []byte { return o[:len(o)-chunk] }},
		"only the header": {tamper: func(o, _ []byte) []byte { return o[:header(o)+48] }},
		"empty":           {tamper: func([]byte, []byte) []byte { return nil }},
		"one byte more":   {tamper: func(o, _ []byte) []byte { return append(bytes.Clone(o), 0) }},
		"another object":  {tamper: func(_, other []byte) []byte { return other }},
		"spliced":         {tamper: func(o, other []byte) []byte { return append(bytes.Clone(o[:header(o)]), other[header(other):]...) }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			c := newCollector(t)
			up := newUpstream(t)
			up.push(t, "r", img)
			l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
			l.pull(t, "a.io/r:latest")
			mine := l.objectOf(t, digest)
			object := l.object(t, mine)
			changed := tt.tamper(object, l.object(t, l.objectOf(t, layerDigest(t, img, 1))))
			if _, err := l.bucket.Client.PutObject(t.Context(), l.bucket.Name, mine, bytes.NewReader(changed), int64(len(changed)), minio.PutObjectOptions{}); err != nil {
				t.Fatal(err)
			}

			middle := len(content) / 2
			ranges := map[string][]byte{
				"":              content,
				"bytes=0-99999": content[:100_000],
				"bytes=-10":     content[len(content)-10:],
			}
			ranges["bytes="+strconv.Itoa(middle-9000)+"-"+strconv.Itoa(middle+9000)] = content[middle-9000 : middle+9001]
			damaged := 0.0
			for header, want := range ranges {
				status, body, err := l.raw(t, "/v2/a.io/r/blobs/"+digest, header)
				if status != http.StatusInternalServerError && !bytes.HasPrefix(want, body) {
					t.Errorf("range %q: %d with bytes that are not the layer's", header, status)
				}
				complete := err == nil && bytes.Equal(body, want) && status < 300
				switch {
				case !complete:
					damaged++
				case !tt.late:
					t.Errorf("range %q: %d, served whole", header, status)
				}
				if !tt.late && status != http.StatusInternalServerError {
					t.Errorf("range %q: %d, want 500 before the first byte", header, status)
				}
			}
			if damaged < 2 {
				t.Errorf("%v of %d reads failed", damaged, len(ranges))
			}
			l.flush(t)
			if got := c.sum("larder.integrity.failures", "source", "storage"); got != damaged {
				t.Errorf("%v integrity failures, want %v", got, damaged)
			}
			if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != damaged {
				t.Errorf("%v requests with server_error, want %v", got, damaged)
			}
		})
	}
}

// A data key the root key does not open is larder's failure, not the client's.
func TestUnusableDataKeyIsServerError(t *testing.T) {
	c := newCollector(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	digest, _ := firstLayer(t, img)
	l.get(t, "/v2/a.io/r/blobs/"+digest)
	if _, err := l.pool(t).Exec(t.Context(), "UPDATE data_keys SET wrapped = 'x'"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{digest, layerDigest(t, img, 1)} { // one cached, one new
		if resp, _ := l.get(t, "/v2/a.io/r/blobs/"+d); resp.StatusCode != http.StatusInternalServerError {
			t.Errorf("got %d, want 500", resp.StatusCode)
		}
	}
	if left := l.names(t, "writing"); len(left) != 0 {
		t.Errorf("rows %v are left", left)
	}
	l.flush(t)
	if got := c.sum("larder.requests", "outcome", telemetry.OutcomeServerError); got != 2 {
		t.Errorf("%v requests with server_error, want 2", got)
	}
}

func layerDigest(t *testing.T, img v1.Image, i int) string {
	t.Helper()
	layers, err := img.Layers()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := layers[i].Digest()
	if err != nil {
		t.Fatal(err)
	}
	return digest.String()
}
