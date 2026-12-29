// Command browser-pair serves the private two-browser demo: static assets and
// one-use rendezvous for public keys and the approved client's offer.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
)

const (
	helloTimeout    = 10 * time.Second
	writeTimeout    = 5 * time.Second
	maxOfferBytes   = 1024 // An offer names one relay, so it is a few hundred bytes.
	maxMessageBytes = 2 * maxOfferBytes
	maxPairConns    = 64 // Each pending room holds one, so this also bounds rooms.
)

var assets = []string{
	"index.html", "app.js", "style.css", "qr.js",
	"browser_check.js", "browser_check_bg.wasm", "transport.js", "relays.js",
	"bundle/client.js", "bundle/pairing.js", "bundle/browser_check.js", "bundle/browser_check_bg.wasm",
	"bundle/NOTICE", "bundle/LICENSE", "bundle/LLVM-NOTICE", "bundle/THIRD_PARTY_NOTICES.md",
	"bundle/DEPENDENCY_LICENSES.txt", "bundle/SOURCE", "bundle/SHA256SUMS",
}

// Tests reach their own relay through 'self'.
const contentPolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; img-src 'self' blob:; " +
	"connect-src 'self' wss://tc301a.ipn.dev wss://tc302a.ipn.dev wss://tc303a.ipn.dev wss://tc304a.ipn.dev; " +
	"object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

type message struct {
	Type   string `json:"type"`
	Key    string `json:"key,omitempty"`
	Room   string `json:"room,omitempty"`
	Relay  string `json:"relay,omitempty"`
	Offer  string `json:"offer,omitempty"`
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
	if err := checkSite(site); err != nil {
		return err
	}
	server := &http.Server{
		Addr:              addr,
		Handler:           handler(site, origin, newRendezvous()),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
	}
	log.Printf("serving %s on http://%s", origin, addr)
	return server.ListenAndServe()
}

func checkSite(site string) error {
	for _, file := range assets {
		if info, err := os.Stat(filepath.Join(site, file)); err != nil {
			return fmt.Errorf("-site: %w", err)
		} else if !info.Mode().IsRegular() {
			return fmt.Errorf("-site: %s is not a regular file", file)
		}
	}
	return nil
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

func handler(site, origin string, pairs *rendezvous) http.Handler {
	mux := http.NewServeMux()
	for _, file := range assets {
		// Only static build artifacts have validators. Pairing data is never cached.
		data, err := os.ReadFile(filepath.Join(site, file))
		if err != nil {
			continue
		}
		tag := fmt.Sprintf(`"%x"`, sha256.Sum256(data))
		path := "/" + file
		if file == "index.html" {
			path = "/{$}"
		}
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "private, no-cache")
			w.Header().Set("ETag", tag)
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", contentPolicy)
			http.ServeContent(w, r, file, time.Time{}, bytes.NewReader(data))
		})
	}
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
	key, relay string
	join       chan join // Buffered; filled only by whoever removes the room from the map.
}

type rendezvous struct {
	roomTTL, decisionTTL time.Duration
	relays               []string

	mu    sync.Mutex
	rooms map[string]*room
}

func newRendezvous() *rendezvous {
	return &rendezvous{
		roomTTL: 5 * time.Minute, decisionTTL: 90 * time.Second,
		relays: []string{"301", "302", "303", "304"}, rooms: make(map[string]*room),
	}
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
		case m.Relay != "auto" && !slices.Contains(p.relays, m.Relay):
		case m.Type == "host" && isHex(m.Key, 32):
			final = p.host(m, inbox, send)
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
func (p *rendezvous) host(hello message, inbox <-chan message, send func(message) bool) message {
	var raw [16]byte
	rand.Read(raw[:]) // Never fails since Go 1.24.
	id := hex.EncodeToString(raw[:])
	rm := &room{key: hello.Key, relay: hello.Relay, join: make(chan join, 1)}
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
		if m.Type == "reject" || m.Type == "accept" && isOffer(m.Offer, hello.Key) {
			answer = message{Type: m.Type}
			if m.Type == "accept" {
				answer.Offer = m.Offer
				if hello.Relay == "auto" {
					if !slices.Contains(p.relays, m.Relay) {
						answer = expired
						return expired
					}
					answer.Relay = m.Relay
				}
			}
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
	if rm == nil || rm.relay != hello.Relay || rm.key == hello.Key { // One key cannot be both DERP peers.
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

// isOffer checks the canonical encoding and that the offer embeds the host's
// key as its CBOR "p" field. The client's SDK does the full parse.
func isOffer(s, hostKey string) bool {
	text, ok := strings.CutPrefix(s, "tc")
	if !ok || len(s) > maxOfferBytes {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(text)
	want, keyErr := hex.DecodeString(hostKey)
	return err == nil && keyErr == nil && base64.RawURLEncoding.EncodeToString(raw) == text &&
		bytes.Contains(raw, append([]byte{0x61, 'p', 0x58, 32}, want...))
}

func isHex(s string, size int) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == size && s == strings.ToLower(s)
}
