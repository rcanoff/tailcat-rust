package interop

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/disco"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/logger"
)

type fixture struct {
	region      *tailcfg.DERPRegion
	data, disco atomic.Int64
	accepted    atomic.Int64
	mu          sync.Mutex
	upstream    string
	active      map[net.Conn]bool
	allowDisco  func(destination []byte) bool
	receive     func(io.Writer, io.Reader)
}

// Terminate TLS on loopback and forward the upgraded connection to the real
// DERP server. Filter only disco frames, never inspect application plaintext.
func localRelay(t testing.TB) *fixture {
	return relayWithDelay(t, 0)
}

func relayWithDelay(t testing.TB, oneWay time.Duration) *fixture {
	f := &fixture{region: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1").Regions[1]}
	node := f.region.Nodes[0]
	f.upstream = fmt.Sprintf("127.0.0.1:%d", node.DERPPort)
	f.active = make(map[net.Conn]bool)
	roots := x509.NewCertPool()
	front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/derp" {
			http.NotFound(w, r)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		f.mu.Lock()
		upstream := f.upstream
		f.active[conn] = true
		f.mu.Unlock()
		defer func() { f.mu.Lock(); delete(f.active, conn); f.mu.Unlock() }()
		dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots}}
		back, err := dialer.DialContext(r.Context(), "tcp", upstream)
		if err != nil {
			return
		}
		defer back.Close()
		if err := r.Write(back); err != nil {
			return
		}
		f.mu.Lock()
		receive := f.receive
		f.mu.Unlock()
		go func() {
			defer conn.Close()
			if receive != nil {
				receive(conn, back)
			} else {
				io.Copy(conn, back)
			}
		}()
		var dst io.Writer = back
		if oneWay > 0 {
			delayed := newDelayWriter(back, oneWay)
			defer delayed.drain()
			dst = delayed
		}
		f.forward(rw.Reader, bufio.NewWriter(dst))
	}))
	front.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			f.accepted.Add(1)
		}
	}
	front.StartTLS()
	t.Cleanup(front.Close)
	// Both ends use Go's httptest certificate; the peers pin the front end.
	roots.AddCert(front.Certificate())
	node.DERPPort = front.Listener.Addr().(*net.TCPAddr).Port
	node.InsecureForTests = false
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(front.Certificate().Raw))
	return f
}

// Keep the advertised TLS endpoint but throw away all DERP state and sessions.
func (f *fixture) restart(t *testing.T) {
	t.Helper()
	replacement := integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.upstream = fmt.Sprintf("127.0.0.1:%d", replacement.Regions[1].Nodes[0].DERPPort)
	if len(f.active) == 0 {
		t.Fatal("no live sessions to restart")
	}
	for conn := range f.active {
		conn.Close()
	}
}

func (f *fixture) forward(r *bufio.Reader, w *bufio.Writer) {
	buf := make([]byte, 128<<10)
	for {
		kind, n, err := derp.ReadFrameHeader(r)
		if err != nil || n > uint32(len(buf)) {
			return
		}
		body := buf[:n]
		if _, err := io.ReadFull(r, body); err != nil {
			return
		}
		if kind == derp.FrameSendPacket && n >= 36 {
			packet := body[32:]
			if bytes.HasPrefix(packet, []byte(disco.Magic)) {
				f.mu.Lock()
				allowed := f.allowDisco != nil && f.allowDisco(body[:32])
				f.mu.Unlock()
				if !allowed {
					f.disco.Add(1)
					continue
				}
			}
			if bytes.HasPrefix(packet, []byte{4, 0, 0, 0}) {
				f.data.Add(int64(len(packet)))
			}
		}
		if derp.WriteFrame(w, kind, body) != nil {
			return
		}
	}
}
