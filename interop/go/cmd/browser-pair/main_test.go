package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/wsconn"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const testOrigin = "https://demo.example.ts.net:8443"

var hostKey, clientKey = strings.Repeat("a1", 32), strings.Repeat("b2", 32)

func testRendezvous() *rendezvous {
	pairs := newRendezvous()
	pairs.relays = append(pairs.relays, "test")
	return pairs
}

// withRelay adds a real DERP relay, which production never serves.
func withRelay(t *testing.T, site, origin string, pairs *rendezvous) http.Handler {
	relay := derpserver.New(key.NewNode(), logger.Discard)
	t.Cleanup(func() { relay.Close() })
	mux := http.NewServeMux()
	mux.Handle("/", handler(site, origin, pairs))
	// The library accepts any origin, so guard checks it first.
	mux.Handle("GET /derp", guard(origin, "derp", 64, derpserver.AddWebSocketSupport(relay, http.NotFoundHandler())))
	return mux
}

func startDemo(t *testing.T, pairs *rendezvous) string {
	server := httptest.NewServer(withRelay(t, t.TempDir(), testOrigin, pairs))
	t.Cleanup(server.Close)
	return server.URL
}

func offerFor(t *testing.T, hostKey string) string {
	t.Helper()
	raw, err := hex.DecodeString("a161705820" + hostKey) // CBOR {"p": key}
	if err != nil {
		t.Fatal(err)
	}
	return "tc" + base64.RawURLEncoding.EncodeToString(raw)
}

func dial(t *testing.T, ctx context.Context, url string, protocols ...string) *websocket.Conn {
	t.Helper()
	c, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{
		HTTPHeader: http.Header{"Origin": {testOrigin}}, Subprotocols: protocols,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	return c
}

func say(t *testing.T, ctx context.Context, c *websocket.Conn, m message) {
	t.Helper()
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(ctx, websocket.MessageText, data); err != nil {
		t.Fatal(err)
	}
}

func hear(t *testing.T, ctx context.Context, c *websocket.Conn) message {
	t.Helper()
	_, data, err := c.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var m message
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func expect(t *testing.T, ctx context.Context, c *websocket.Conn, want message) {
	t.Helper()
	if got := hear(t, ctx, c); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func expectClosed(t *testing.T, ctx context.Context, c *websocket.Conn) {
	t.Helper()
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusNormalClosure {
		t.Fatalf("got %v, want normal close", err)
	}
}

func openRoom(t *testing.T, ctx context.Context, url string) (*websocket.Conn, string) {
	t.Helper()
	host := dial(t, ctx, url)
	say(t, ctx, host, message{Type: "host", Key: hostKey, Relay: "test"})
	m := hear(t, ctx, host)
	if m.Type != "room" || !isHex(m.Room, 16) {
		t.Fatalf("got %+v, want room", m)
	}
	return host, m.Room
}

func TestRendezvous(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	url := startDemo(t, testRendezvous()) + "/pair"

	requested := func(t *testing.T) (host, client *websocket.Conn, room string) {
		t.Helper()
		host, room = openRoom(t, ctx, url)
		client = dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey, Relay: "test"})
		expect(t, ctx, client, message{Type: "waiting", Key: hostKey})
		expect(t, ctx, host, message{Type: "request", Key: clientKey})
		return host, client, room
	}
	offer := offerFor(t, hostKey)
	for decision, answer := range map[string]message{
		"accept": {Type: "accept", Offer: offer},
		"reject": {Type: "reject"},
	} {
		t.Run(decision, func(t *testing.T) {
			host, client, room := requested(t)
			replay := dial(t, ctx, url)
			say(t, ctx, replay, message{Type: "join", Room: room, Key: clientKey, Relay: "test"})
			expect(t, ctx, replay, expired)
			say(t, ctx, host, message{Type: decision, Offer: offer})
			expect(t, ctx, client, answer)
			expectClosed(t, ctx, client)
			expectClosed(t, ctx, host)
		})
	}
	t.Run("client leaves", func(t *testing.T) {
		host, client, _ := requested(t)
		client.CloseNow()
		expect(t, ctx, host, expired)
	})
	t.Run("host leaves", func(t *testing.T) {
		host, client, _ := requested(t)
		host.CloseNow()
		expect(t, ctx, client, expired)
	})
	for name, bad := range map[string]string{
		"missing":   "",
		"no prefix": offer[2:],
		"padded":    offer + "=",
		"newline":   offer + "\n",
		"other key": offerFor(t, clientKey),
		"too long":  offer + strings.Repeat("A", 1024),
	} {
		t.Run("offer "+name, func(t *testing.T) {
			host, client, _ := requested(t)
			say(t, ctx, host, message{Type: "accept", Offer: bad})
			expect(t, ctx, client, expired)
			expect(t, ctx, host, expired)
		})
	}
	t.Run("relay mismatch", func(t *testing.T) {
		_, room := openRoom(t, ctx, url)
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey, Relay: "301"})
		expect(t, ctx, client, expired)
	})
	t.Run("production relays", func(t *testing.T) {
		url := startDemo(t, newRendezvous()) + "/pair"
		for _, relay := range []string{"", "300", "305", "test"} {
			c := dial(t, ctx, url)
			say(t, ctx, c, message{Type: "host", Key: hostKey, Relay: relay})
			expect(t, ctx, c, expired)
		}
		for _, relay := range []string{"301", "302", "303", "304"} {
			c := dial(t, ctx, url)
			say(t, ctx, c, message{Type: "host", Key: hostKey, Relay: relay})
			if m := hear(t, ctx, c); m.Type != "room" {
				t.Fatalf("relay %s: got %+v, want room", relay, m)
			}
		}
	})
	t.Run("invalid key", func(t *testing.T) {
		c := dial(t, ctx, url)
		say(t, ctx, c, message{Type: "host", Key: strings.ToUpper(hostKey), Relay: "test"})
		expect(t, ctx, c, expired)
	})
}

func TestAutoRelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	url := startDemo(t, newRendezvous()) + "/pair"
	for _, selected := range []string{"301", "304", "auto", "test", "", "305"} {
		host := dial(t, ctx, url)
		say(t, ctx, host, message{Type: "host", Relay: "auto", Key: hostKey})
		room := hear(t, ctx, host)
		if room.Type != "room" {
			t.Fatal("automatic room was not issued")
		}
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Relay: "auto", Key: clientKey, Room: room.Room})
		expect(t, ctx, client, message{Type: "waiting", Key: hostKey})
		expect(t, ctx, host, message{Type: "request", Key: clientKey})
		answer := message{Type: "accept", Relay: selected, Offer: offerFor(t, hostKey)}
		say(t, ctx, host, answer)
		if selected == "301" || selected == "304" {
			expect(t, ctx, client, answer)
		} else {
			expect(t, ctx, client, expired)
		}
		replay := dial(t, ctx, url)
		say(t, ctx, replay, message{Type: "join", Relay: "auto", Key: clientKey, Room: room.Room})
		expect(t, ctx, replay, expired)
	}
}

func TestRendezvousTimeouts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	t.Run("room", func(t *testing.T) {
		pairs := testRendezvous()
		pairs.roomTTL = 20 * time.Millisecond
		url := startDemo(t, pairs) + "/pair"
		host, room := openRoom(t, ctx, url)
		expect(t, ctx, host, expired)
		expectClosed(t, ctx, host)
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey, Relay: "test"})
		expect(t, ctx, client, expired)
	})
	t.Run("decision", func(t *testing.T) {
		pairs := testRendezvous()
		pairs.decisionTTL = 20 * time.Millisecond
		url := startDemo(t, pairs) + "/pair"
		host, room := openRoom(t, ctx, url)
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey, Relay: "test"})
		expect(t, ctx, client, message{Type: "waiting", Key: hostKey})
		expect(t, ctx, host, message{Type: "request", Key: clientKey})
		expect(t, ctx, client, expired)
		expect(t, ctx, host, expired)
	})
}

func TestProductionRoutes(t *testing.T) {
	site := t.TempDir()
	if err := os.Mkdir(filepath.Join(site, "bundle"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range append([]string{"bundle/secret"}, assets...) {
		if err := os.WriteFile(filepath.Join(site, file), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := handler(site, testOrigin, newRendezvous())
	for path, want := range map[string]int{
		"/": 200, "/relays.js": 200, "/bundle/client.js": 200, "/bundle/SOURCE": 200,
		"/bundle/": 404, "/bundle/secret": 404, "/derp": 404,
	} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != want {
			t.Errorf("%s: got %d, want %d", path, w.Code, want)
		}
		if want == 200 && w.Header().Get("Content-Security-Policy") != contentPolicy {
			t.Errorf("%s: missing policy", path)
		}
	}
}

// TestChatPreview serves CHAT_SITE with a loopback relay until interrupted.
func TestChatPreview(t *testing.T) {
	site := os.Getenv("CHAT_SITE")
	if site == "" {
		t.Skip("CHAT_SITE is unset")
	}
	if err := checkSite(site); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:8790")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + ln.Addr().String()
	server := httptest.NewUnstartedServer(withRelay(t, site, origin, testRendezvous()))
	server.Listener.Close()
	server.Listener = ln
	server.StartTLS()
	t.Cleanup(server.Close)
	ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	t.Logf("serving %s", origin)
	<-ctx.Done()
}

func TestAssetRevalidation(t *testing.T) {
	site := t.TempDir()
	path := filepath.Join(site, "browser_check_bg.wasm")
	if err := os.WriteFile(path, []byte("first"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := handler(site, testOrigin, newRendezvous())
	get := func(tag string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/browser_check_bg.wasm", nil)
		req.Header.Set("If-None-Match", tag)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w
	}
	first := get("")
	tag := first.Header().Get("ETag")
	if tag == "" || first.Header().Get("Cache-Control") != "private, no-cache" || get(tag).Code != 304 {
		t.Fatal("unchanged assets must revalidate without sending the body")
	}
	if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	h = handler(site, testOrigin, newRendezvous())
	if next := get(tag); next.Code != 200 || next.Body.String() != "other" {
		t.Fatal("stale asset after restart")
	}
}

func TestOriginRequired(t *testing.T) {
	url := startDemo(t, newRendezvous())
	for _, path := range []string{"/pair", "/derp"} {
		// The server's own URL is same-host, which the library alone would allow.
		for _, origin := range []string{"", url, testOrigin + ".evil.test"} {
			c, resp, err := websocket.Dial(t.Context(), url+path, &websocket.DialOptions{
				HTTPHeader: http.Header{"Origin": {origin}}, Subprotocols: []string{"derp"},
			})
			if err == nil {
				c.CloseNow()
				t.Fatalf("%s accepted origin %q", path, origin)
			}
			if resp == nil || resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s origin %q: %v", path, origin, err)
			}
		}
	}
}

func TestDERPBetweenPeers(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	url := startDemo(t, newRendezvous()) + "/derp"
	connect := func(private key.NodePrivate) *derp.Client {
		nc := wsconn.NetConn(ctx, dial(t, ctx, url, "derp"), websocket.MessageBinary, "relay")
		c, err := derp.NewClient(private, nc, bufio.NewReadWriter(bufio.NewReader(nc), bufio.NewWriter(nc)), logger.Discard)
		if err != nil {
			t.Fatal(err)
		}
		// The server registers a peer before sending its info.
		if m, err := c.Recv(); err != nil {
			t.Fatal(err)
		} else if _, ok := m.(derp.ServerInfoMessage); !ok {
			t.Fatalf("got %T, want server info", m)
		}
		return c
	}
	aKey, bKey := key.NewNode(), key.NewNode()
	a, b := connect(aKey), connect(bKey)
	exchange := func(from, to *derp.Client, source, target key.NodePublic) {
		t.Helper()
		want := bytes.Repeat([]byte{0x5a}, 1280)
		if err := from.Send(target, want); err != nil {
			t.Fatal(err)
		}
		for {
			m, err := to.Recv()
			if err != nil {
				t.Fatal(err)
			}
			if p, ok := m.(derp.ReceivedPacket); ok {
				if p.Source != source || !bytes.Equal(p.Data, want) {
					t.Fatal("wrong packet")
				}
				return
			}
		}
	}
	exchange(a, b, aKey.Public(), bKey.Public())
	exchange(b, a, bKey.Public(), aKey.Public())
}
