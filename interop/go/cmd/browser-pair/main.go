// Command browser-pair serves the private two-browser demo: static assets, a
// DERP relay for encrypted packets, and one-use rendezvous for public keys.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

const (
	helloTimeout    = 10 * time.Second
	writeTimeout    = 5 * time.Second
	maxMessageBytes = 512
	maxPairConns    = 64 // Each pending room holds one, so this also bounds rooms.
	maxDERPConns    = 64
)

var assets = []string{
	"index.html", "app.js", "style.css", "qr.js",
	"browser_check.js", "browser_check_bg.wasm", "transport.js",
}

type message struct {
	Type   string `json:"type"`
	Key    string `json:"key,omitempty"`
	Room   string `json:"room,omitempty"`
	Reason string `json:"reason,omitempty"`
}

var expired = message{Type: "error", Reason: "expired"}

func main() {
	addr := flag.String("addr", "127.0.0.1:8787", "loopback IP:port to listen on")
	site := flag.String("site", "", "directory holding the demo assets")
	origin := flag.String("origin", "", "exact browser origin, such as https://host.example.ts.net:8443")
	flag.Parse()
	if err := run(*addr, *site, *origin); err != nil {
		log.Fatal(err)
	}
}

func run(addr, site, origin string) error {
	listen, err := netip.ParseAddrPort(addr)
	if err != nil || !listen.Addr().IsLoopback() {
		return errors.New("-addr must be a loopback IP:port")
	}
	if err := checkOrigin(origin); err != nil {
		return err
	}
	for _, file := range assets {
		if info, err := os.Stat(filepath.Join(site, file)); err != nil {
			return fmt.Errorf("-site: %w", err)
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("-site: %s is not a regular file", file)
		}
	}
	relay := derpserver.New(key.NewNode(), logger.Discard)
	defer relay.Close()
	server := &http.Server{
		Addr:              addr,
		Handler:           handler(site, origin, relay, newRendezvous()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("serving %s on http://%s", origin, addr)
	return server.ListenAndServe()
}

func checkOrigin(origin string) error {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || origin != strings.ToLower(u.Scheme+"://"+u.Host) {
		return errors.New("-origin must be a lowercase scheme://host[:port] with no path")
	}
	ip, ipErr := netip.ParseAddr(u.Hostname())
	loopback := u.Hostname() == "localhost" || ipErr == nil && ip.IsLoopback()
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return errors.New("-origin must use https, or http on loopback")
	}
	if u.Scheme == "https" && u.Port() == "443" || u.Scheme == "http" && u.Port() == "80" {
		return errors.New("-origin must omit the default port, as browsers do")
	}
	return nil
}

func handler(site, origin string, relay *derpserver.Server, pairs *rendezvous) http.Handler {
	mux := http.NewServeMux()
	for _, file := range assets {
		path := "/" + file
		if file == "index.html" {
			path = "/{$}"
		}
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			http.ServeFile(w, r, filepath.Join(site, file))
		})
	}
	// The library accepts any origin, so guard checks it first.
	derp := derpserver.AddWebSocketSupport(relay, http.NotFoundHandler())
	mux.Handle("GET /derp", guard(origin, "derp", maxDERPConns, derp))
	mux.Handle("GET /pair", guard(origin, "", maxPairConns, pairs))
	return mux
}

// guard admits only WebSocket upgrades from the exact origin, up to limit at once.
func guard(origin, protocol string, limit int, next http.Handler) http.Handler {
	slots := make(chan struct{}, limit)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != origin {
			http.Error(w, "origin not allowed", http.StatusForbidden)
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Protocol") != protocol {
			http.Error(w, "upgrade required", http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
			next.ServeHTTP(w, r)
		default:
			http.Error(w, "busy", http.StatusServiceUnavailable)
		}
	})
}

type join struct {
	key   string
	reply chan message  // Buffered, so the host never blocks on a departed client.
	gone  chan struct{} // Closed when the client leaves.
}

type room struct {
	key  string
	join chan join // Buffered; filled only by whoever removes the room from the map.
}

type rendezvous struct {
	roomTTL, decisionTTL time.Duration

	mu    sync.Mutex
	rooms map[string]*room
}

func newRendezvous() *rendezvous {
	return &rendezvous{roomTTL: 5 * time.Minute, decisionTTL: 90 * time.Second, rooms: make(map[string]*room)}
}

// take consumes a room; only one caller ever gets it.
func (p *rendezvous) take(id string) *room {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.rooms[id]
	delete(p.rooms, id)
	return r
}

func (p *rendezvous) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// guard has already matched the exact origin; Serve may rewrite Host.
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer c.CloseNow()
	c.SetReadLimit(maxMessageBytes)

	// Reading continuously is what detects a peer that leaves while waiting.
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	inbox := make(chan message)
	go func() {
		defer close(inbox)
		for {
			kind, data, err := c.Read(ctx)
			if err != nil {
				return
			}
			var m message
			if kind != websocket.MessageText || json.Unmarshal(data, &m) != nil {
				m = message{} // Unknown type, rejected by every state.
			}
			select {
			case inbox <- m:
			case <-ctx.Done():
				return
			}
		}
	}()
	send := func(m message) bool {
		data, err := json.Marshal(m)
		if err != nil {
			return false
		}
		ctx, cancel := context.WithTimeout(ctx, writeTimeout)
		defer cancel()
		return c.Write(ctx, websocket.MessageText, data) == nil
	}

	final := expired
	select {
	case m := <-inbox: // A closed inbox yields an empty, invalid message.
		switch {
		case m.Type == "host" && isHex(m.Key, 32):
			final = p.host(m.Key, inbox, send)
		case m.Type == "join" && isHex(m.Key, 32) && isHex(m.Room, 16):
			final = p.client(m, inbox, send)
		}
	case <-time.After(helloTimeout):
	}
	if final.Type != "" {
		send(final)
	}
	c.Close(websocket.StatusNormalClosure, "")
}

// host returns the last message to send to the host, if any.
func (p *rendezvous) host(hostKey string, inbox <-chan message, send func(message) bool) message {
	var raw [16]byte
	rand.Read(raw[:]) // Never fails since Go 1.24.
	id := hex.EncodeToString(raw[:])
	rm := &room{key: hostKey, join: make(chan join, 1)}
	p.mu.Lock()
	p.rooms[id] = rm
	p.mu.Unlock()
	// If a client took the room as the host left, tell it.
	defer func() {
		if p.take(id) == nil {
			select {
			case j := <-rm.join:
				j.reply <- expired
			default:
			}
		}
	}()

	if !send(message{Type: "room", Room: id}) {
		return expired
	}
	var j join
	select {
	case j = <-rm.join:
	case <-inbox: // Left, or spoke before a request.
		return expired
	case <-time.After(p.roomTTL):
		return expired
	}

	answer := expired
	defer func() { j.reply <- answer }()
	if !send(message{Type: "request", Key: j.key}) {
		return expired
	}
	select {
	case m := <-inbox:
		if m.Type == "accept" || m.Type == "reject" {
			answer = message{Type: m.Type}
			return message{}
		}
	case <-j.gone:
	case <-time.After(p.decisionTTL):
	}
	return expired
}

// client returns the last message to send to the client.
func (p *rendezvous) client(hello message, inbox <-chan message, send func(message) bool) message {
	j := join{key: hello.Key, reply: make(chan message, 1), gone: make(chan struct{})}
	defer close(j.gone)

	// Hand over under the lock, so a departing host sees either the room or the join.
	p.mu.Lock()
	rm := p.rooms[hello.Room]
	if rm == nil || rm.key == hello.Key { // One key cannot be both DERP peers.
		p.mu.Unlock()
		return expired
	}
	delete(p.rooms, hello.Room)
	rm.join <- j
	p.mu.Unlock()

	if !send(message{Type: "waiting", Key: rm.key}) {
		return expired
	}
	select {
	case m := <-j.reply:
		return m
	case <-inbox: // Left, or spoke out of turn.
		return expired
	}
}

func isHex(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && s == strings.ToLower(s)
}
