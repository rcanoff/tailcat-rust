package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func startDemo(t *testing.T, pairs *rendezvous) string {
	relay := derpserver.New(key.NewNode(), logger.Discard)
	server := httptest.NewServer(handler(t.TempDir(), testOrigin, relay, pairs))
	t.Cleanup(server.Close)
	t.Cleanup(func() { relay.Close() })
	return server.URL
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
	say(t, ctx, host, message{Type: "host", Key: hostKey})
	m := hear(t, ctx, host)
	if m.Type != "room" || !isHex(m.Room, 16) {
		t.Fatalf("got %+v, want room", m)
	}
	return host, m.Room
}

func TestRendezvous(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	url := startDemo(t, newRendezvous()) + "/pair"

	requested := func(t *testing.T) (host, client *websocket.Conn, room string) {
		t.Helper()
		host, room = openRoom(t, ctx, url)
		client = dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey})
		expect(t, ctx, client, message{Type: "waiting", Key: hostKey})
		expect(t, ctx, host, message{Type: "request", Key: clientKey})
		return host, client, room
	}
	for _, decision := range []string{"accept", "reject"} {
		t.Run(decision, func(t *testing.T) {
			host, client, room := requested(t)
			replay := dial(t, ctx, url)
			say(t, ctx, replay, message{Type: "join", Room: room, Key: clientKey})
			expect(t, ctx, replay, expired)
			say(t, ctx, host, message{Type: decision})
			expect(t, ctx, client, message{Type: decision})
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
	t.Run("invalid key", func(t *testing.T) {
		c := dial(t, ctx, url)
		say(t, ctx, c, message{Type: "host", Key: strings.ToUpper(hostKey)})
		expect(t, ctx, c, expired)
	})
}

func TestRendezvousTimeouts(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	t.Run("room", func(t *testing.T) {
		pairs := newRendezvous()
		pairs.roomTTL = 20 * time.Millisecond
		url := startDemo(t, pairs) + "/pair"
		host, room := openRoom(t, ctx, url)
		expect(t, ctx, host, expired)
		expectClosed(t, ctx, host)
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey})
		expect(t, ctx, client, expired)
	})
	t.Run("decision", func(t *testing.T) {
		pairs := newRendezvous()
		pairs.decisionTTL = 20 * time.Millisecond
		url := startDemo(t, pairs) + "/pair"
		host, room := openRoom(t, ctx, url)
		client := dial(t, ctx, url)
		say(t, ctx, client, message{Type: "join", Room: room, Key: clientKey})
		expect(t, ctx, client, message{Type: "waiting", Key: hostKey})
		expect(t, ctx, host, message{Type: "request", Key: clientKey})
		expect(t, ctx, client, expired)
		expect(t, ctx, host, expired)
	})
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
