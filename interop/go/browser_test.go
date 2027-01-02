//go:build browser && (darwin || linux)

package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"tailscale.com/derp"
)

// Only the disposable browser sees this freshly generated loopback SPKI.
func browserTLS(t *testing.T, h http.Handler, contacts *atomic.Int32) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(h)
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.Config.ReadHeaderTimeout = 3 * time.Second
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	if contacts != nil {
		s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				contacts.Add(1)
			}
		}
	}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestBrowserEvidence(t *testing.T) {
	if deniedEvidence("register", 0) {
		t.Fatal("queued but dropped ping passed denial")
	}
	if cleanupEvidence("complete", 0) || cleanupEvidence("disposed", 1) {
		t.Fatal("missing disposal or live relay passed cleanup")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	exited := make(chan struct{})
	go func() {
		select {
		case exited <- struct{}{}:
		case <-ctx.Done():
		}
	}()
	if !relayExited(ctx, exited) {
		t.Fatal("delayed relay exit rejected")
	}
	leak, stop := context.WithTimeout(ctx, 10*time.Millisecond)
	defer stop()
	if relayExited(leak, exited) || leak.Err() != context.DeadlineExceeded {
		t.Fatal("missing handler exit did not fail at deadline")
	}
	cancel()
	if relayExited(ctx, exited) {
		t.Fatal("cancelled wait passed")
	}
	// The helper outlives its reaped leader, like a surviving browser process.
	leader := exec.Command("sh", "-c", "sleep 30 &")
	leader.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := leader.Run(); err != nil {
		t.Fatal(err)
	}
	pgid := leader.Process.Pid
	survived := !groupExited(pgid, 50*time.Millisecond)
	syscall.Kill(-pgid, syscall.SIGKILL)
	if !survived {
		t.Fatal("surviving process passed group exit")
	}
	if !groupExited(pgid, 2*time.Second) {
		t.Fatal("killed group rejected")
	}
}

// Wait reaps only the leader; its killed helpers can take a moment longer to go.
func groupExited(pgid int, grace time.Duration) bool {
	for deadline := time.Now().Add(grace); ; time.Sleep(5 * time.Millisecond) {
		if syscall.Kill(-pgid, 0) == syscall.ESRCH {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

func relayExited(ctx context.Context, exited <-chan struct{}) bool {
	select {
	case <-exited:
		return true
	case <-ctx.Done():
		return false
	}
}

func deniedEvidence(stage string, delivered int32) bool {
	return stage == "register" && delivered == 1
}

func cleanupEvidence(stage string, active int32) bool {
	return stage == "disposed" && active == 0
}

// Inspect only native-bound DERP registration metadata, after forwarding
// the HTTP upgrade. Count a matching ping only after the native write.
func observeRegistration(dst io.Writer, src io.Reader, key *atomic.Pointer[[32]byte], delivered *atomic.Int32) {
	r := bufio.NewReader(src)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil {
			return
		}
		if _, err := dst.Write(line); err != nil {
			return
		}
		if bytes.Equal(line, []byte("\r\n")) {
			break
		}
	}
	w := bufio.NewWriter(dst)
	buf := make([]byte, 128<<10)
	for {
		kind, n, err := derp.ReadFrameHeader(r)
		if err != nil || n > uint32(len(buf)) {
			return
		}
		body := buf[:n]
		if _, err := io.ReadFull(r, body); err != nil || derp.WriteFrame(w, kind, body) != nil {
			return
		}
		if k := key.Load(); k != nil && kind == derp.FrameRecvPacket && n == 101 &&
			bytes.Equal(body[:32], k[:]) && bytes.Equal(body[32:37], []byte("meow\x01")) && bytes.Equal(body[37:69], k[:]) {
			delivered.Add(1)
		}
	}
}

func TestBrowserTransport(t *testing.T) {
	chrome := os.Getenv("TAILCAT_CHROME")
	if chrome == "" {
		t.Fatal("TAILCAT_CHROME required")
	}
	type transportCase struct {
		mode, want string
		ops        int
	}
	cases := []transportCase{
		{"control", "complete", 1},
		{"denied", "HandshakeError ERR_TAILCAT_TIMED_OUT", 1}, // Same invitation, then enroll and run one control.
		{"unapproved", "RelayError ERR_TAILCAT_UNAPPROVED_RELAY", 0},
		{"untrusted", "RelayError ERR_TAILCAT_RELAY_UNAVAILABLE", 0},
		{"protocol", "RelayError ERR_TAILCAT_RELAY_UNAVAILABLE", 0},
		{"split", "complete", 1},
		{"binary", "complete", 1},
		{"truncated", "incomplete", 1},
		{"missing-eof", "TimeoutError ERR_TAILCAT_TIMED_OUT", 1},
		{"read-timeout", "TimeoutError ERR_TAILCAT_TIMED_OUT", 1},
		{"interrupt", "StreamError ERR_TAILCAT_IO", 1},
		{"cancel", "AbortError ABORT_ERR", 0},
		{"cancel-read", "AbortError ABORT_ERR", 1},
		{"connect-abort", "AbortError ABORT_ERR", 0}, // Aborted while connect reads its options.
		{"stall", "TimeoutError ERR_TAILCAT_TIMED_OUT", 0},
		{"queue", "RelayError ERR_TAILCAT_CAPACITY", 0},
		{"fresh", "complete", 1},
		{"expected-omitted", "complete", 1},
		{"expected-enforced", "InvalidInputError ERR_TAILCAT_INVALID_KEY", 0},
		{"idle-close", "complete", 0},
		{"dial-invalid", "complete", 0},
		{"consumer", "complete", 1},
		{"consumer-peer-first", "complete", 1},
		{"consumer-close", "StreamError ERR_TAILCAT_CLOSED", 1},
		{"consumer-abort", "AbortError ABORT_ERR", 1},
		{"accept-native", "complete", 2},
		{"accept-browser", "complete", 2},
		{"accept-unlisted", "AdmissionError ERR_TAILCAT_PERMISSION_DENIED", 0},
		{"accept-psk", "tunnel", 0},
		{"accept-revoke-pending", "AdmissionError ERR_TAILCAT_PERMISSION_DENIED", 0},
		{"accept-revoke-active", "AdmissionError ERR_TAILCAT_PERMISSION_DENIED", 1},
		{"matrix", "complete", 1}, // The binary exchange twice, with a fresh service and identity.
		{"relay-refused", "RelayError ERR_TAILCAT_RELAY_UNAVAILABLE", 0},
	}
	required := strings.Fields("control denied unapproved untrusted protocol split binary truncated missing-eof read-timeout interrupt cancel cancel-read connect-abort stall queue fresh expected-omitted expected-enforced idle-close dial-invalid consumer consumer-peer-first consumer-close consumer-abort accept-native accept-browser accept-unlisted accept-psk accept-revoke-pending accept-revoke-active")
	matrix := strings.Fields("Rust-Chrome Chrome-Rust Chrome/relay-refused")
	if runtime.GOOS == "darwin" {
		matrix = append(matrix, strings.Fields("Rust-Safari Safari-Rust Chrome-Safari Safari-Chrome Safari/relay-refused Safari/accept-unlisted Safari/accept-psk Safari/cancel Safari/interrupt Safari/truncated")...)
	} else {
		t.Log("Safari cases not applicable on Linux")
	}
	required = append(required, matrix...)
	version, err := exec.CommandContext(t.Context(), chrome, "--version").Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Log(strings.TrimSpace(string(version)))
	cmd := exec.CommandContext(t.Context(), "sh", "../../wasm/build.sh", "proof")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("wasm build: %v: %s", err, out)
	}
	bin := buildPeer(t)
	completed := make(map[string]int)
	type run struct {
		name string
		tc   transportCase
	}
	var runs []run
	for _, tc := range cases {
		names := []string{tc.mode} // Chrome alone, unless the name says otherwise.
		switch tc.mode {
		case "matrix":
			names = []string{"Rust-Chrome", "Rust-Safari"}
		case "accept-native":
			names = append(names, "Chrome-Rust", "Safari-Rust")
		case "accept-browser":
			names = append(names, "Chrome-Safari", "Safari-Chrome")
		case "relay-refused":
			names = []string{"Chrome/relay-refused", "Safari/relay-refused"}
		case "accept-unlisted", "accept-psk", "cancel", "interrupt", "truncated":
			names = append(names, "Safari/"+tc.mode)
		}
		for _, name := range names {
			if runtime.GOOS == "linux" && strings.Contains(name, "Safari") {
				continue
			}
			runs = append(runs, run{name, tc})
		}
	}
	for _, entry := range runs {
		name, tc := entry.name, entry.tc
		t.Run(name, func(t *testing.T) {
			cross := name == "Chrome-Safari" || name == "Safari-Chrome"
			ctx, cancel := context.WithTimeout(t.Context(), 18*time.Second)
			defer cancel()
			f := localRelay(t)
			var deniedKey atomic.Pointer[[32]byte]
			var delivered atomic.Int32
			if tc.mode == "denied" {
				f.mu.Lock()
				f.receive = func(dst io.Writer, src io.Reader) {
					observeRegistration(dst, src, &deniedKey, &delivered)
				}
				f.mu.Unlock()
			}
			region, err := json.Marshal(f.region)
			if err != nil {
				t.Fatal(err)
			}
			port := 4433
			consumer := strings.HasPrefix(tc.mode, "consumer")
			if consumer {
				port = 9031
			}
			if tc.mode == "binary" || tc.mode == "matrix" {
				port = 8443
			}
			startService := func() (*peer, string, []int) {
				server := startPeer(t, ctx, bin, "Rust", "browser-server", fmt.Sprintf("%d %s", port, region))
				var expected []int
				if json.Unmarshal([]byte(server.line(t)), &expected) != nil || len(expected) != 32 {
					t.Fatal("invalid service identity")
				}
				return server, server.line(t), expected
			}
			accepting := strings.HasPrefix(tc.mode, "accept-")
			var server *peer
			var offer string
			var expectedKey []int
			if !accepting {
				server, offer, expectedKey = startService()
			} else if tc.mode == "accept-native" {
				server = startPeer(t, ctx, bin, "Rust", "browser-client", fmt.Sprint(port))
				if json.Unmarshal([]byte(server.line(t)), &expectedKey) != nil || len(expectedKey) != 32 {
					t.Fatal("invalid dialing identity")
				}
			}
			finishService := func() {
				server.replyVerified(t)
				if server.line(t) != fmt.Sprint(tc.ops) {
					t.Fatal("wrong application operation count")
				}
				server.finish(t)
			}
			upstream := &url.URL{Scheme: "https", Host: f.upstream}
			proxy := httputil.NewSingleHostReverseProxy(upstream)
			roots := x509.NewCertPool()
			trust := httptest.NewTLSServer(http.NotFoundHandler())
			roots.AddCert(trust.Certificate())
			trust.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}
			defer tr.CloseIdleConnections()
			proxy.Transport = tr
			proxy.ErrorLog = log.New(io.Discard, "", 0)
			want := int32(1)
			switch tc.mode {
			case "accept-browser":
				want = 4
			case "denied", "fresh", "matrix", "accept-native", "accept-unlisted", "accept-psk", "accept-revoke-active":
				want = 2
			case "unapproved", "untrusted", "expected-enforced", "connect-abort":
				want = 0
			}
			var upgrades, active, contacts atomic.Int32
			exits := make([]chan struct{}, want)
			for i := range exits {
				exits[i] = make(chan struct{})
			}
			var wrong string
			if tc.mode == "untrusted" || tc.mode == "unapproved" || tc.mode == "connect-abort" {
				bad := browserTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected HTTP request to rejected relay") }), &contacts)
				wrong = "wss" + strings.TrimPrefix(bad.URL, "https") + "/derp"
			}
			mux := http.NewServeMux()
			site := browserTLS(t, mux, nil)
			origin := site.URL
			mux.HandleFunc("/derp", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Origin") != origin || r.Header.Get("Sec-WebSocket-Protocol") != "derp" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
					http.Error(w, "upgrade required", 400)
					return
				}
				n := upgrades.Add(1)
				if n > want {
					t.Error("unexpected WSS upgrade")
					return
				}
				defer close(exits[n-1])
				active.Add(1)
				defer active.Add(-1)
				if tc.mode == "relay-refused" {
					http.Error(w, "refused", 503)
					return
				}
				if tc.mode == "stall" || tc.mode == "cancel" {
					select {
					case <-r.Context().Done():
					case <-ctx.Done():
					}
					return
				}
				proxy.ServeHTTP(w, r)
			})
			// Browsers expose the same failure for TLS and protocol rejection.
			upgraded := make(chan io.Closer, 1)
			var negotiated atomic.Int32
			proxy.ModifyResponse = func(r *http.Response) error {
				if r.StatusCode != 101 || r.Header.Get("Sec-WebSocket-Protocol") != "derp" {
					return fmt.Errorf("upstream failed to negotiate DERP")
				}
				negotiated.Add(1)
				if tc.mode == "protocol" {
					r.Header.Del("Sec-WebSocket-Protocol")
				}
				if tc.mode == "interrupt" {
					select {
					case upgraded <- r.Body:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return nil
			}
			serve := func(path, file string) {
				mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Cache-Control", "no-store")
					http.ServeFile(w, r, filepath.Join("../../wasm", file))
				})
			}
			serve("/browser-resources.js", "browser-resources.js")
			endpoint := "/step"
			if accepting {
				serve("/{$}", "accept.html")
				serve("/dial", "accept.html")
				if cross {
					bridge(ctx, mux, origin)
				}
			} else if consumer {
				endpoint = "/enroll"
				serve("/{$}", "consumer.html")
			} else {
				serve("/{$}", "index.html")
				serve("/adapter.js", "adapter.js")
				serve("/probe.js", "target/site/probe.js")
				serve("/probe_bg.wasm", "target/site/probe_bg.wasm")
			}
			for _, file := range []string{"index.mjs", "errors.mjs", "pairing.js", "regions.js", "tailcat.js", "tailcat_bg.wasm"} {
				serve("/assets/local/"+file, "target/bundle/"+file)
				if consumer && !strings.HasSuffix(file, ".wasm") {
					serve("/missing/"+file, "target/bundle/"+file)
				}
			}
			type event struct {
				RejectedPairings        int
				RejectedPorts           int
				RejectedOptions         int
				Opened                  int
				Live                    []int // Sockets, then timers.
				Invitation              string
				Mode                    string
				Key                     []int
				Result                  string
				Stage                   string
				Received, Reads, Memory int
				Partial, Rejected       bool
			}
			events := make(chan event, 1)
			ack := make(chan bool, 1)
			mux.HandleFunc("POST "+endpoint, func(w http.ResponseWriter, r *http.Request) {
				var e event
				if r.Header.Get("Origin") != origin || r.Header.Get("Content-Type") != "application/json" || json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&e) != nil {
					http.Error(w, "invalid", 400)
					return
				}
				select {
				case events <- e:
				case <-ctx.Done():
					return
				}
				select {
				case <-ack:
				case <-ctx.Done():
					return
				}
				w.Header().Set("Cache-Control", "no-store")
				if len(e.Key) == 0 && !(accepting && e.Stage == "setup") {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				node := f.region.Nodes[0]
				json.NewEncoder(w).Encode(map[string]any{
					"offer": offer, "mode": tc.mode, "wrong": wrong, "expected": expectedKey, "port": port,
					"native": map[string]any{
						"h": node.HostName, "t": node.CertName, "4": node.IPv4, "6": node.IPv6,
						"s": node.STUNPort, "d": node.DERPPort,
					},
				})
			})
			launch := func(safari bool, page string) {
				if safari {
					startSafari(t, ctx, page)
					return
				}
				pin := sha256.Sum256(site.Certificate().RawSubjectPublicKeyInfo)
				browser := exec.CommandContext(ctx, chrome, "--headless", "--user-data-dir="+t.TempDir(), "--disable-background-networking", "--disable-component-update", "--no-first-run", "--no-proxy-server", "--ignore-certificate-errors-spki-list="+base64.StdEncoding.EncodeToString(pin[:]), page)
				browser.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				if err := browser.Start(); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					syscall.Kill(-browser.Process.Pid, syscall.SIGKILL)
					browser.Wait()
					if !groupExited(browser.Process.Pid, 2*time.Second) {
						t.Error("browser group survived")
					}
				})
			}
			if cross {
				launch(name == "Safari-Chrome", origin+"/?cross")
				launch(name == "Chrome-Safari", origin+"/dial?cross")
			} else {
				launch(strings.Contains(name, "Safari"), origin+"/")
			}
			next := func() event {
				select {
				case e := <-events:
					return e
				case <-ctx.Done():
					t.Fatal("browser step timeout")
					return event{}
				}
			}
			e := next()
			if accepting {
				if e.Stage != "setup" {
					t.Fatal("missing listener setup")
				}
				ack <- true
				if server != nil {
					for range 2 {
						if invitation := next().Invitation; invitation == "" {
							t.Fatal("missing browser invitation")
						} else if _, err := fmt.Fprintln(server.in, invitation); err != nil {
							t.Fatal(err)
						}
						ack <- true
					}
					server.finish(t)
				}
				result := next()
				ack <- true
				if result.Result != tc.want || result.Received != tc.ops {
					t.Fatalf("accept outcome %q, exchanges %d", result.Result, result.Received)
				}
				deadline, stop := context.WithTimeout(ctx, 2*time.Second)
				defer stop()
				for _, exit := range exits {
					if !relayExited(deadline, exit) {
						t.Fatal("missing relay exit")
					}
				}
				if negotiated.Load() != want || active.Load() != 0 {
					t.Fatal("wrong listener relay lifecycle")
				}
				completed[name]++
				return
			}
			if len(e.Key) != 32 {
				t.Fatal("missing browser identity")
			}
			pub, err := json.Marshal(e.Key)
			if err != nil {
				t.Fatal(err)
			}
			if tc.mode == "denied" {
				var key [32]byte
				for i, v := range e.Key {
					key[i] = byte(v)
				}
				deniedKey.Store(&key)
			}
			pair := func(mode string, previous string) {
				switch mode {
				case "read-timeout":
					mode = "missing-eof" // The service replies, then holds the stream open.
				case "expected-omitted", "expected-enforced", "idle-close", "dial-invalid", "connect-abort":
					mode = "control"
				case "matrix":
					mode = "binary"
				}
				if _, err := fmt.Fprintf(server.in, "%s %s\n", mode, pub); err != nil {
					t.Fatal(err)
				}
				if previous != "" && server.line(t) != previous {
					t.Fatal("wrong first session operation count")
				}
				if server.line(t) != "ready" {
					t.Fatal("native not ready")
				}
				ack <- true
			}
			pair(tc.mode, "")
			if tc.mode == "interrupt" {
				partial := next()
				if partial.Stage != "cut" || partial.Received != 2 {
					t.Fatal("missing partial response before interruption")
				}
				select {
				case body := <-upgraded:
					body.Close()
				case <-ctx.Done():
					t.Fatal("no upgraded relay to interrupt")
				}
				ack <- true
			}
			result := next()
			checkLeft := func(result event) {
				if consumer {
					return // Only adapter.js instruments the page.
				}
				opened := 1
				if tc.mode == "unapproved" || tc.mode == "expected-enforced" || tc.mode == "connect-abort" {
					opened = 0
				}
				if result.Opened != opened || !slices.Equal(result.Live, []int{0, 0}) {
					t.Fatalf("browser opened %d sockets, want %d; left sockets and timers %v", result.Opened, opened, result.Live)
				}
			}
			if result.Result != tc.want || result.Mode != tc.mode {
				t.Fatalf("unexpected browser outcome %q at %q", result.Result, result.Stage)
			}
			if tc.mode == "unapproved" && result.RejectedPairings != 13 {
				t.Fatal("missing offline pairing rejections")
			}
			if (tc.mode == "control" || tc.mode == "dial-invalid") && result.RejectedOptions != 6 {
				t.Fatal("missing dial option rejections")
			}
			if (tc.mode == "control" || tc.mode == "dial-invalid") && result.RejectedPorts != 3 {
				t.Fatal("missing port rejections")
			}
			checkLeft(result)
			if (tc.mode == "binary" || tc.mode == "matrix") && (!result.Partial || !result.Rejected || result.Reads < 2 || result.Received != 8193) {
				t.Fatal("missing binary progress, write rejection or full reply")
			}
			if tc.mode == "split" && result.Reads < 2 {
				t.Fatal("response was not split")
			}
			if (tc.mode == "missing-eof" || tc.mode == "read-timeout" || tc.mode == "cancel-read") && result.Received != 5 {
				t.Fatal("did not receive complete bytes before waiting for EOF")
			}
			if tc.mode == "truncated" && result.Received != 2 {
				t.Fatal("missing truncated bytes")
			}
			if tc.mode == "queue" && result.Stage != "auth" {
				t.Fatal("send budget not exercised during authentication")
			}
			// The browser reports close over a different connection from DERP.
			var completedRelays int32
			waitRelay := func() {
				if want == 0 {
					return
				}
				// WebKit can deliver close several seconds before abandoning a pending upgrade.
				grace := 2 * time.Second
				if name == "Safari/cancel" {
					grace = 8 * time.Second
				}
				deadline, stop := context.WithTimeout(ctx, grace)
				defer stop()
				if !relayExited(deadline, exits[completedRelays]) {
					t.Fatalf("relay handler %d did not exit: %v", completedRelays+1, deadline.Err())
				}
				completedRelays++
				if active.Load() != 0 {
					t.Fatal("live browser relay after handler exit")
				}
			}
			checkDisposed := func() {
				waitRelay()
				ack <- true
				if !cleanupEvidence(next().Stage, active.Load()) {
					t.Fatal("missing disposal or active browser relay")
				}
			}
			if tc.mode == "denied" {
				waitRelay()
				if !deniedEvidence(result.Stage, delivered.Load()) {
					t.Fatal("missing or duplicate native registration during denial")
				}
				pair("control", "0")
				result = next()
				if result.Result != "complete" || result.Mode != "control" {
					t.Fatal("same-invitation enrollment failed")
				}
				checkLeft(result)
			}
			if tc.mode == "fresh" || tc.mode == "matrix" {
				checkDisposed()
				if upgrades.Load() != 1 || negotiated.Load() != 1 || f.data.Load() == 0 {
					t.Fatal("wrong first session relay evidence")
				}
				first := f.data.Load()
				finishService()
				previous := offer
				server, offer, expectedKey = startService()
				if previous == offer {
					t.Fatal("fresh service reused invitation")
				}
				ack <- true
				second := next()
				if len(second.Key) != 32 || slices.Equal(e.Key, second.Key) {
					t.Fatal("missing fresh identity")
				}
				pub, err = json.Marshal(second.Key)
				if err != nil {
					t.Fatal(err)
				}
				pair(tc.mode, "")
				result = next()
				if result.Mode != tc.mode || result.Result != "complete" || tc.mode == "matrix" && (result.Reads < 2 || result.Received != 8193) || f.data.Load() <= first {
					t.Fatal("second fresh exchange failed")
				}
				checkLeft(result)
			}
			checkDisposed()
			ack <- true
			finishService()
			expected := tc.ops
			if upgrades.Load() != want {
				t.Fatal("wrong WSS upgrade count")
			}
			if ((tc.mode == "unapproved" || tc.mode == "connect-abort") && contacts.Load() != 0) || (tc.mode == "untrusted" && contacts.Load() == 0) {
				t.Fatal("relay contact mismatch")
			}
			if expected == 1 && f.data.Load() == 0 {
				t.Fatal("no native encrypted data")
			}
			if active.Load() != 0 {
				t.Fatal("leftover relay session")
			}
			if tc.mode != "stall" && tc.mode != "cancel" && tc.mode != "relay-refused" && negotiated.Load() != want {
				t.Fatal("upstream negotiation count mismatch")
			}
			t.Logf("Wasm linear memory: %d bytes; receiver CPU: %s", result.Memory, server.cmd.ProcessState.UserTime()+server.cmd.ProcessState.SystemTime())
			completed[name]++
		})
	}
	for _, name := range required {
		if completed[name] != 1 {
			t.Errorf("browser case %s completed %d times", name, completed[name])
		}
	}
	if len(completed) != len(required) {
		t.Fatal("browser case set mismatch")
	}
}
