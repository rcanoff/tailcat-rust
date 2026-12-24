package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

// The explicitly configured HTTP proxy can reach a restricted TLS front
// end. Direct connections would reach the ordinary, unrestricted relay.
type proxyFixture struct {
	addr                              string
	tunnels, refused, websocket, maps atomic.Int64
	cancelled                         chan struct{}
}

func policyProxy(t *testing.T, f *fixture, mode string) *proxyFixture {
	t.Helper()
	p := &proxyFixture{cancelled: make(chan struct{}, 1)}
	backend := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "https", Host: f.upstream})
	roots := x509.NewCertPool()
	backend.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
	restricted := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/derp" {
			http.NotFound(w, r)
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "derp") {
			p.refused.Add(1)
			http.Error(w, "WebSocket only", http.StatusUpgradeRequired)
			return
		}
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Protocol") != "derp" {
			http.Error(w, "expected DERP WebSocket", http.StatusBadRequest)
			return
		}
		p.websocket.Add(1)
		// Forward the WebSocket to the unmodified Tailscale DERP server.
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(restricted.Close)
	roots.AddCert(restricted.Certificate())
	target := restricted.Listener.Addr().String()
	retry := target
	if mode == "invalid-tls" {
		retry = untrustedRelay(t)
	}
	authority := fmt.Sprintf("127.0.0.1:%d", f.region.Nodes[0].DERPPort)
	alternate := make(chan struct{}, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mode == "map" && r.Method == http.MethodGet && r.URL.String() == "http://127.0.0.1:1/map" {
			p.maps.Add(1)
			region := *f.region
			region.RegionID = 7
			json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{7: &region}})
			return
		}
		n := p.tunnels.Add(1)
		expected := authority
		if mode == "truncated" || mode == "delayed-denial" {
			if r.Host == authority {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error(err)
					return
				}
				defer conn.Close()
				io.WriteString(conn, "HTTP/1.1 403 Forbidden\r\n")
				if mode == "delayed-denial" {
					// Stay open beyond the stagger interval with a partial denial.
					time.Sleep(500 * time.Millisecond)
				}
				return
			}
			expected = fmt.Sprintf("[::1]:%d", f.region.Nodes[0].DERPPort)
		}
		if mode == "dual-stack" {
			if r.Host == authority {
				http.Error(w, "IPv4 unavailable", http.StatusBadGateway)
				return
			}
			expected = fmt.Sprintf("[::1]:%d", f.region.Nodes[0].DERPPort)
		}
		if mode == "slow-first" || mode == "reset-alternate" {
			if r.Host == fmt.Sprintf("[::1]:%d", f.region.Nodes[0].DERPPort) {
				if mode == "reset-alternate" {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.(*net.TCPConn).SetLinger(0)
					conn.Close()
				} else {
					http.Error(w, "IPv6 unavailable", http.StatusBadGateway)
				}
				alternate <- struct{}{}
				return
			}
			// IPv4 only completes after IPv6 has been attempted. Abandoning
			// IPv4 at the stagger deadline must not strand this connection.
			select {
			case <-alternate:
				if mode == "reset-alternate" {
					time.Sleep(50 * time.Millisecond)
				}
			case <-time.After(2 * time.Second):
				t.Error("alternate CONNECT missing")
				return
			}
		}
		if r.Method != http.MethodConnect || r.Host != expected {
			http.Error(w, "unexpected destination", http.StatusForbidden)
			return
		}
		if mode == "denied" {
			http.Error(w, "policy", http.StatusForbidden)
			return
		}
		client, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		if mode == "cancel" {
			client.SetReadDeadline(time.Now().Add(4 * time.Second))
			if _, err := rw.ReadByte(); err == io.EOF {
				p.cancelled <- struct{}{}
			}
			return
		}
		dest := target
		if n > 1 {
			dest = retry
		}
		remote, err := net.DialTimeout("tcp", dest, 2*time.Second)
		if err != nil {
			return
		}
		defer remote.Close()
		io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
		done := make(chan struct{})
		go func() { defer close(done); io.Copy(client, remote); client.Close() }()
		io.Copy(remote, rw)
		remote.Close()
		<-done
	}))
	t.Cleanup(proxy.Close)
	p.addr = proxy.Listener.Addr().String()
	return p
}

// Only the second CONNECT uses this certificate. A fallback must repeat the
// original pin check instead of trusting the proxy or the first connection.
func untrustedRelay(t *testing.T) string {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	bad := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { t.Error("client accepted wrong TLS certificate") }))
	bad.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	bad.StartTLS()
	t.Cleanup(bad.Close)
	return bad.Listener.Addr().String()
}

func TestProxy(t *testing.T) {
	bin := buildPeer(t)
	for _, mode := range []string{"client", "server", "map", "unapproved", "denied", "invalid-tls", "cancel", "no-ipv4", "no-ipv6", "dual-stack", "truncated", "delayed-denial", "slow-first", "reset-alternate", "mapped", "mapped-host"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			f := localRelay(t)
			p := policyProxy(t, f, mode)
			region, err := json.Marshal(f.region)
			if err != nil {
				t.Fatal(err)
			}
			var server *peer
			if mode == "server" {
				server = startPeer(t, ctx, bin, "Rust", "proxy-server", p.addr+" "+string(region))
			} else {
				server = startPeer(t, ctx, bin, "Go", "server", string(region))
			}
			addr := server.line(t)
			switch mode {
			case "no-ipv4", "no-ipv6", "dual-stack", "truncated", "delayed-denial", "slow-first", "reset-alternate", "mapped", "mapped-host":
				info, err := tailcat.ParseAddr(tailcat.Addr(addr))
				if err != nil {
					t.Fatal("bad invitation")
				}
				node := info.Region[0].Nodes[0]
				switch mode {
				case "no-ipv4":
					node.HostName, node.IPv4, node.IPv6 = "localhost", "none", ""
				case "no-ipv6":
					node.HostName, node.IPv4, node.IPv6 = "localhost", "", "none"
				case "mapped":
					node.IPv4, node.IPv6 = "none", "::ffff:127.0.0.1"
				case "mapped-host":
					node.HostName, node.IPv4, node.IPv6 = "::ffff:127.0.0.1", "none", ""
				case "dual-stack", "truncated", "delayed-denial", "slow-first", "reset-alternate":
					node.IPv6 = "::1"
				}
				addr = string(info.Addr())
			}
			if mode == "map" {
				info, err := tailcat.ParseAddr(tailcat.Addr(addr))
				if err != nil {
					t.Fatal("bad invitation")
				}
				info.Region, info.RegionID = nil, 7
				addr = "http://127.0.0.1:1/map " + string(info.Addr())
			}
			if mode == "server" {
				startPeer(t, ctx, bin, "Go", "client", addr).finish(t)
				server.replyVerified(t)
			} else {
				client := startPeer(t, ctx, bin, "Rust", "proxy-"+mode, p.addr+" "+addr)
				if mode == "cancel" {
					if client.line(t) != "cancelled" {
						t.Fatal("peer did not cancel CONNECT")
					}
					select {
					case <-p.cancelled:
					case <-time.After(2 * time.Second):
						t.Fatal("cancellation left CONNECT open")
					}
					if _, err := io.WriteString(client.in, "observed\n"); err != nil {
						t.Fatal(err)
					}
				}
				client.finish(t)
			}
			switch mode {
			case "client", "server", "map", "dual-stack", "slow-first", "reset-alternate":
				server.finish(t)
				want := int64(2)
				if mode == "dual-stack" || mode == "slow-first" || mode == "reset-alternate" {
					want = 4
				}
				if p.tunnels.Load() != want || p.refused.Load() != 1 || p.websocket.Load() != 1 || f.data.Load() < size {
					t.Fatal("expected DERP refusal, WebSocket upgrade and relay payload")
				}
				if mode == "map" && p.maps.Load() != 1 {
					t.Fatal("map did not traverse configured proxy")
				}
				t.Logf("verified %d bytes each way via DERP WebSocket after HTTP upgrade refusal", size)
			case "unapproved", "no-ipv4", "no-ipv6", "mapped", "mapped-host":
				if p.tunnels.Load() != 0 {
					t.Fatal("unapproved or family-restricted destination reached proxy")
				}
			case "denied", "truncated", "delayed-denial":
				if p.tunnels.Load() != 1 || p.refused.Load() != 0 {
					t.Fatal("denied CONNECT was retried or bypassed")
				}
			case "invalid-tls":
				if p.tunnels.Load() != 2 || p.refused.Load() != 1 || p.websocket.Load() != 0 {
					t.Fatal("expected TLS rejection on WebSocket retry")
				}
			}
			if f.accepted.Load() != 1 {
				t.Fatalf("got %d direct connections; only the Go peer should dial directly", f.accepted.Load())
			}
		})
	}
}
