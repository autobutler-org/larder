package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/autobutler-org/larder/internal/auth"
	"github.com/autobutler-org/larder/internal/config"
)

// The slots of a server and one caller's share, as docs/configuration.md says.
const (
	uploadSlots, uploadShare     = 16, 8
	downloadSlots, downloadShare = 200, 100
)

// reach waits until get gives want.
func reach(t *testing.T, what string, want int, get func() int) {
	t.Helper()
	for end := time.Now().Add(time.Minute); get() < want; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d %s, want %d", get(), what, want)
		}
	}
}

// expectAs is expect with the login of someone else.
func (l *larder) expectAs(t *testing.T, token string, status int, method, path string, content io.Reader) {
	t.Helper()
	if resp, answer := l.send(t, method, path, content, "Authorization", "Bearer "+token); resp.StatusCode != status {
		t.Errorf("%s %s: %d %.200s, want %d", method, path, resp.StatusCode, answer, status)
	}
}

func TestTricklingPushesLeaveSlotsForOthers(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	theirs, own := randomImage(t), randomImage(t)
	up.push(t, "theirs", theirs)
	up.push(t, "own", own)
	theirLayer, _ := firstLayer(t, theirs)
	ownLayer, _ := firstLayer(t, own)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	other, _ := l.create(t, "other", auth.Access{Push: []string{"*"}}, day)
	scoped := l.scoped(t, l.token, "repository:ours/slow:pull,push")
	pool := l.pool(t)
	receiving := func() (n int) {
		if err := pool.QueryRow(t.Context(), "SELECT count(*) FROM objects WHERE state = 'writing'").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	// A token fetched with a login shares its slots.
	statuses, finish := make(chan int, uploadSlots), make(chan struct{})
	for i := range uploadSlots {
		body, send := io.Pipe()
		go func() {
			_, _ = io.WriteString(send, "x")
			<-finish
			_, _ = io.WriteString(send, "x")
			_ = send.Close()
		}()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, l.URL+"/v2/ours/slow/blobs/uploads/?digest="+shaOf([]byte("xx")), body)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+[]string{l.token, scoped}[i%2])
		go func() {
			resp, err := l.Client().Do(req)
			if err != nil {
				statuses <- 0
				return
			}
			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}()
	}
	reach(t, "pushes are being stored", uploadShare, receiving)

	l.expectAs(t, other, 201, "POST", "/v2/ours/app/blobs/uploads/?digest="+shaOf([]byte("quick")), strings.NewReader("quick"))
	l.expectAs(t, other, 200, "GET", "/v2/a.io/theirs/blobs/"+theirLayer, nil)
	// Others may wait for a fetch, so it is nobody's.
	l.expect(t, 200, "GET", "/v2/a.io/own/blobs/"+ownLayer)
	if n := receiving(); n != uploadShare {
		t.Errorf("one caller stores %d layers at once, want %d", n, uploadShare)
	}

	// The slow ones wait for each other, and none is refused.
	close(finish)
	for range uploadSlots {
		if status := <-statuses; status != http.StatusCreated {
			t.Errorf("a slow push: %d, want 201", status)
		}
	}
}

func TestTricklingDownloadsLeaveSlotsForOthers(t *testing.T) {
	clearOTEL(t)
	up := newUpstream(t)
	img := randomImage(t)
	up.push(t, "r", img)
	layer, _ := firstLayer(t, img)
	l := start(t, map[string]config.Upstream{"a.io": {URL: up.URL}})
	other, _ := l.create(t, "other", auth.Access{Push: []string{"*"}}, day)
	large := l.pushBlob(t, "ours/app", body(t, 1<<20))

	// With small buffers a client that does not read holds the answer up.
	const buffer = 4 << 10
	narrow := httptest.NewUnstartedServer(l.Config.Handler)
	narrow.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		_ = c.(*net.TCPConn).SetWriteBuffer(buffer)
		return ctx
	}
	narrow.Start()
	defer narrow.Close()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := new(net.Dialer).DialContext(ctx, network, addr)
		if err == nil {
			_ = c.(*net.TCPConn).SetReadBuffer(buffer)
		}
		return c, err
	}}}
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	var begun, refused atomic.Int64
	for range downloadSlots {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, narrow.URL+"/v2/ours/app/blobs/"+large, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+l.token)
		go func() {
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				refused.Add(1)
				return
			}
			begun.Add(1)
			<-ctx.Done()
		}()
	}
	reach(t, "downloads have begun", downloadShare, func() int { return int(begun.Load()) })

	l.expectAs(t, other, 200, "GET", "/v2/ours/app/blobs/"+large, nil)
	l.expectAs(t, other, 200, "GET", "/v2/a.io/r/blobs/"+layer, nil)
	l.expectAs(t, other, 201, "POST", "/v2/ours/app/blobs/uploads/?digest="+shaOf([]byte("quick")), strings.NewReader("quick"))
	reach(t, "downloads were refused", downloadSlots-downloadShare, func() int { return int(refused.Load()) })
	if n := begun.Load(); n != downloadShare {
		t.Errorf("one caller has %d downloads at once, want %d", n, downloadShare)
	}
}
