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
	"sync/atomic"
	"testing"

	"tailscale.com/derp"
	"tailscale.com/disco"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/logger"
)

type fixture struct {
	region      *tailcfg.DERPRegion
	data, disco atomic.Int64
}

// Terminate TLS on loopback and forward the upgraded connection to the real
// DERP server. Filter only disco frames, never inspect application plaintext.
func localRelay(t *testing.T) *fixture {
	f := &fixture{region: integration.RunDERPAndSTUN(t, logger.Discard, "127.0.0.1").Regions[1]}
	node := f.region.Nodes[0]
	upstream := fmt.Sprintf("127.0.0.1:%d", node.DERPPort)
	roots := x509.NewCertPool()
	front := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/derp" {
			http.NotFound(w, r)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		dialer := tls.Dialer{Config: &tls.Config{RootCAs: roots}}
		back, err := dialer.DialContext(r.Context(), "tcp", upstream)
		if err != nil {
			return
		}
		defer back.Close()
		if err := r.Write(back); err != nil {
			return
		}
		go func() { io.Copy(conn, back); conn.Close() }()
		f.forward(rw.Reader, bufio.NewWriter(back))
	}))
	t.Cleanup(front.Close)
	// Both ends use Go's httptest certificate; the peers pin the front end.
	roots.AddCert(front.Certificate())
	node.DERPPort = front.Listener.Addr().(*net.TCPAddr).Port
	node.InsecureForTests = false
	node.CertName = fmt.Sprintf("sha256-raw:%x", sha256.Sum256(front.Certificate().Raw))
	return f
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
				f.disco.Add(1)
				continue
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
