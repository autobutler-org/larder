package server

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
	"github.com/autobutler-org/larder/internal/db"
	"github.com/autobutler-org/larder/internal/keys"
	"github.com/autobutler-org/larder/internal/testenv"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/minio/minio-go/v7"
)

// services are the database and the bucket servers share.
type services struct {
	databaseURL string
	rootKey     string
	// token gives access to everything. The harness sends it unless a test
	// sets its own login.
	token string
	// auth and hosted go into the configuration.
	auth   config.Auth
	hosted []string
	// freshFor is how long a tag is not checked again. 0 checks every time.
	freshFor time.Duration
	// ageGate goes into the configuration too. Without a mode it observes, so
	// a test about something else can pull at once.
	ageGate config.AgeGate
	trusted []string
	// maxCache is the limit of the cache.
	maxCache config.Bytes
	npm      config.Packages
	pub      config.Packages
	golang   *config.Go
	bucket   testenv.Bucket
	// backups is the backup bucket, or nil for none.
	backups *testenv.Bucket
	// rootKeys replaces rootKey in the configuration, if it is set.
	rootKeys []string
	recovery string
}

func newServices(t *testing.T) services {
	t.Helper()
	s := services{hosted: []string{"ours/"}, maxCache: config.DefaultMaxCacheBytes, databaseURL: testenv.Postgres(t), rootKey: filepath.Join(t.TempDir(), "root.key"), bucket: testenv.NewBucket(t)}
	if err := keys.Generate(s.rootKey); err != nil {
		t.Fatal(err)
	}
	if _, _, err := db.Migrate(t.Context(), s.pool(t)); err != nil {
		t.Fatal(err)
	}
	// A test that is about them starts the background jobs itself.
	s.exec(t, "UPDATE jobs SET until = now() + interval '1 day'")
	s.token, _ = s.create(t, "tester", auth.Access{Push: []string{"*"}}, 365*day)
	return s
}

func (s services) tokens(t *testing.T) *auth.Tokens {
	t.Helper()
	root, err := keys.Load([]string{s.rootKey}, "")
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := auth.Open(t.Context(), s.pool(t), root, "")
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

// create makes a static token.
func (s services) create(t *testing.T, name string, access auth.Access, lifetime time.Duration) (secret, id string) {
	t.Helper()
	secret, token, err := s.tokens(t).Create(t.Context(), name, "", access, lifetime)
	if err != nil {
		t.Fatal(err)
	}
	return secret, token.ID
}

func (s services) pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(t.Context(), s.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func (s services) config(t *testing.T, upstreams map[string]config.Upstream) config.Config {
	t.Helper()
	dir := t.TempDir()
	database, credentials := filepath.Join(dir, "database-url"), filepath.Join(dir, "s3")
	for path, text := range map[string]string{database: s.databaseURL, credentials: s.bucket.AccessKey + ":" + s.bucket.SecretKey} {
		if err := os.WriteFile(path, []byte(text+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if s.ageGate.Mode == "" {
		s.ageGate = config.AgeGate{Mode: config.Observe, MinAge: week}
	}
	if s.rootKeys == nil {
		s.rootKeys = []string{s.rootKey}
	}
	cfg := config.Config{
		Database:   config.Database{URLFile: database},
		Storage:    config.Storage{Endpoint: s.bucket.Endpoint, Region: "us-east-1", Bucket: s.bucket.Name, CredentialsFile: credentials, MaxCacheBytes: s.maxCache},
		Encryption: config.Encryption{RootKeyFiles: s.rootKeys, RecoveryRecipient: s.recovery},
		AgeGate:    s.ageGate,
		OCI:        config.OCI{Upstreams: upstreams, Trusted: s.trusted, Hosted: s.hosted, FreshFor: config.Duration(s.freshFor)},
		Go:         s.golang,
		NPM:        s.npm,
		Pub:        s.pub,
		Auth:       s.auth,
	}
	if s.backups != nil {
		cfg.Backup = &config.Storage{Endpoint: s.backups.Endpoint, Region: "us-east-1", Bucket: s.backups.Name, CredentialsFile: credentials}
	}
	return cfg
}

// names lists the objects Postgres knows in a state.
func (s services) names(t *testing.T, state string) []string {
	t.Helper()
	rows, err := s.pool(t).Query(t.Context(), "SELECT name FROM objects WHERE state = $1", state)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return names
}

// links are one server's connections to the services, which a test can cut.
// Cutting both looks to everyone else like killing the server.
type links struct {
	database, bucket *link
}

// link is one connection path. While it is down, every open connection is
// closed and every new one refused.
type link struct {
	mu    sync.Mutex
	down  bool
	conns map[net.Conn]bool
	// Set by hook.
	before, after func(*http.Request)
	// sent counts what a server sent to the database, one for each round trip.
	sent atomic.Int64
	// Set by answer.
	instead func(http.ResponseWriter, *http.Request) bool
}

func (l *link) set(down bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.down = down
	if down {
		for conn := range l.conns {
			_ = conn.Close()
		}
		clear(l.conns)
	}
}

// hook sets what sees each request to the bucket, before it is forwarded and
// after it was answered.
func (l *link) hook(before, after func(*http.Request)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.before, l.after = before, after
}

func (l *link) hooks() (before, after func(*http.Request)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.before, l.after
}

// answer sets what answers a request in place of the bucket when it returns
// true.
func (l *link) answer(instead func(http.ResponseWriter, *http.Request) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.instead = instead
}

func (l *link) answers(w http.ResponseWriter, r *http.Request) bool {
	l.mu.Lock()
	instead := l.instead
	l.mu.Unlock()
	return instead != nil && instead(w, r)
}

func (l *link) isDown() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.down
}

// track adds a connection, or closes it when the link is down.
func (l *link) track(conn net.Conn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.down {
		_ = conn.Close()
		return false
	}
	l.conns[conn] = true
	return true
}

func (k links) cut() {
	k.database.set(true)
	k.bucket.set(true)
}

// countedWrites hides the net.TCPConn, so io.Copy writes what each read gave.
type countedWrites struct {
	net.Conn
	n *atomic.Int64
}

func (c countedWrites) Write(p []byte) (int, error) {
	c.n.Add(1)
	return c.Conn.Write(p)
}

// linked returns the same services, reached through links.
func (s services) linked(t *testing.T) (services, links) {
	t.Helper()
	k := links{&link{conns: map[net.Conn]bool{}}, &link{conns: map[net.Conn]bool{}}}

	databaseURL, err := url.Parse(s.databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	target := databaseURL.Host
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := new(net.Dialer).DialContext(t.Context(), "tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			if !k.database.track(client) || !k.database.track(server) {
				_, _ = client.Close(), server.Close()
				continue
			}
			pipe := func(to, from net.Conn) {
				_, _ = io.Copy(to, from)
				_, _ = to.Close(), from.Close()
			}
			go pipe(countedWrites{server, &k.database.sent}, client)
			go pipe(client, server)
		}
	}()
	databaseURL.Host = listener.Addr().String()
	s.databaseURL = databaseURL.String()

	endpoint, err := url.Parse(s.bucket.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		// The signature covers the Host header, so it must stay as sent.
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(endpoint)
			r.Out.Host = r.In.Host
		},
		ErrorHandler: func(http.ResponseWriter, *http.Request, error) { panic(http.ErrAbortHandler) },
	}
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		before, after := k.bucket.hooks()
		if before != nil {
			before(r)
		}
		if k.bucket.isDown() {
			panic(http.ErrAbortHandler)
		}
		if k.bucket.answers(w, r) {
			return
		}
		proxy.ServeHTTP(w, r)
		if after != nil {
			after(r)
		}
		if k.bucket.isDown() {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(front.Close)
	s.bucket.Endpoint = front.URL
	return s, k
}

// objectOf names the ready object of a digest.
func (s services) objectOf(t *testing.T, digest string) (name string) {
	t.Helper()
	if err := s.pool(t).QueryRow(t.Context(), "SELECT name FROM objects WHERE digest = $1 AND state = 'ready'", digest).Scan(&name); err != nil {
		t.Fatal(err)
	}
	return name
}

// object returns the bytes of an object as they are in the bucket.
func (s services) object(t *testing.T, name string) []byte {
	t.Helper()
	object, err := s.bucket.Client.GetObject(t.Context(), s.bucket.Name, name, minio.GetObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer object.Close()
	raw, err := io.ReadAll(object)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// rootKeyText returns the key itself, without the file's comment.
func (s services) rootKeyText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(s.rootKey)
	if err != nil {
		t.Fatal(err)
	}
	_, key, _ := strings.Cut(string(raw), "\n")
	return key
}

// endLeases lets the time of every claim and every remembered failure run out,
// as if this test had waited.
func (s services) endLeases(t *testing.T) {
	t.Helper()
	if _, err := s.pool(t).Exec(t.Context(), "UPDATE fetches SET until = clock_timestamp()"); err != nil {
		t.Fatal(err)
	}
}
