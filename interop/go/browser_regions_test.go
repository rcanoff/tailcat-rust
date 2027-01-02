//go:build browser && (darwin || linux)

package interop

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestBrowserRegions(t *testing.T) {
	if out, err := exec.CommandContext(t.Context(), "sh", "../../wasm/build.sh").CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, out)
	}
	bin := buildPeer(t)
	node := localRelay(t).region.Nodes[0]
	var pins []string
	serve := func(h http.Handler) *httptest.Server {
		s := browserTLS(t, h, nil)
		pin := sha256.Sum256(s.Certificate().RawSubjectPublicKeyInfo)
		pins = append(pins, base64.StdEncoding.EncodeToString(pin[:]))
		return s
	}
	mux := http.NewServeMux()
	site := serve(mux)
	regions := map[int]any{}
	var fastPort int
	closed := make(chan int, 11)
	for id, delay := range []time.Duration{300 * time.Millisecond, 0, -1, -2, 0} {
		s := serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.RequestURI() != "/derp" || r.Header.Get("Origin") != site.URL || r.Header.Get("Sec-WebSocket-Protocol") != "derp" {
				t.Error("unexpected probe request")
				return
			}
			if delay == -1 {
				w.WriteHeader(503)
				return
			}
			c, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{"derp"}, OriginPatterns: []string{site.Listener.Addr().String()}})
			if err != nil {
				t.Error(err)
				return
			}
			defer c.CloseNow()
			ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
			defer cancel()
			if delay >= 0 {
				time.Sleep(delay)
				frame := make([]byte, 45)
				copy(frame, "\x01\x00\x00\x00\x28DERP🔑")
				if id != 4 {
					frame[13] = 9
				}
				if err := c.Write(ctx, websocket.MessageBinary, frame); err != nil {
					t.Error(err)
					return
				}
			}
			if _, _, err := c.Read(ctx); websocket.CloseStatus(err) == -1 {
				t.Error("probe sent data or failed to close")
			}
			closed <- id
		}))
		regions[id+1] = map[string]any{"RegionID": id + 1, "RegionCode": fmt.Sprint(id + 1), "Nodes": []any{map[string]any{"HostName": "127.0.0.1", "DERPPort": s.Listener.Addr().(*net.TCPAddr).Port}}}
		if id == 1 {
			fastPort = s.Listener.Addr().(*net.TCPAddr).Port
		}
	}
	mux.HandleFunc("/map/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/map/malformed":
			fmt.Fprint(w, `{"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"ok.test"},{"HostName":"bad@host"}]}}}`)
			return
		case "/map/oversized":
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat(" ", 1<<20))
		case "/map/stuffed":
			fmt.Fprintf(w, `{"Regions":{"1":{"RegionID":1,"Other":"%s","Nodes":[{"HostName":"127.0.0.1","DERPPort":%d,"Extra":true}]},"2":{"RegionID":2,"Nodes":[{"HostName":"127.0.0.1","DERPPort":%d}]}}}`,
				strings.Repeat("x", 900000), fastPort, fastPort)
			return
		case "/map/native":
			fmt.Fprintf(w, `{"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"127.0.0.1","CertName":%q,"DERPPort":%d}]},"2":{"RegionID":2,"RegionCode":"fra","RegionName":"Frankfurt","Nodes":[{"Name":"2a","RegionID":2,"HostName":"127.0.0.1","CertName":%q,"IPv4":"127.0.0.1","IPv6":"::1","DERPPort":%d,"CanPort80":true}]}}}`, node.CertName, node.DERPPort, node.CertName, node.DERPPort)
			return
		case "/map/non-json":
			w.Header().Set("Content-Type", "text/plain")
		case "/map/stall":
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Regions": regions})
	})
	results := make(chan map[string]string, 1)
	mux.HandleFunc("/results", func(w http.ResponseWriter, r *http.Request) {
		var result map[string]string
		if json.NewDecoder(r.Body).Decode(&result) == nil {
			results <- result
		}
	})
	mux.HandleFunc("/regions", func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, "../../wasm/regions.html") })
	mux.Handle("/", http.FileServer(http.Dir("../../wasm/target/bundle")))
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("TAILCAT_CHROME"), "--headless", "--user-data-dir="+t.TempDir(), "--disable-background-networking", "--no-proxy-server", "--ignore-certificate-errors-spki-list="+strings.Join(pins, ","), site.URL+"/regions")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() }()
	select {
	case got := <-results:
		for _, name := range strings.Fields("valid malformed oversized non-json faster unreachable none cancellation deadline zero-first zero-only native relay approved open-control float duplicate whitespace unknown roundtrip native-shape") {
			ran := false
			t.Run(name, func(t *testing.T) {
				ran = true
				if got[name] != "ok" {
					t.Fatalf("missing or failed: %q", got[name])
				}
			})
			if !ran {
				t.Errorf("missing Chrome region case %s", name)
			}
		}
		simple := got["simple"]
		if !strings.HasPrefix(simple, "{") || !strings.HasPrefix(got["publicShape"], "{") {
			t.Fatal("missing native region inputs")
		}
		// Native also accepts whitespace and unknown fields. Browser pins are stricter.
		for _, text := range []string{simple, got["publicShape"], " " + simple, `{"Other":true,` + simple[1:]} {
			p := startPeer(t, ctx, bin, "Rust", "browser-server", "9031 "+text)
			if !strings.HasPrefix(p.line(t), "[") || !strings.HasPrefix(p.line(t), "tc") {
				t.Fatal("native rejected browser region")
			}
		}
		for reason, text := range map[string]string{
			"floating point":    strings.Replace(simple, `"RegionID":1`, `"RegionID":1.0`, 1),
			"duplicate field":   strings.Replace(simple, `"HostName":`, `"HostName":"localhost","HostName":`, 1),
			"end of hex escape": `{"RegionCode":"\ud800",` + simple[1:],
		} {
			cmd := exec.CommandContext(ctx, bin)
			cmd.Env = append(os.Environ(), "TAILCAT_TEST_ROLE=browser-server")
			cmd.Stdin = strings.NewReader("9031 " + text + "\n")
			if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), reason) {
				t.Errorf("expected native %s rejection", reason)
			}
		}
	case <-ctx.Done():
		t.Fatal("missing Chrome results")
	}
	if !t.Failed() {
		counts := [5]int{}
		for range 11 {
			select {
			case id := <-closed:
				counts[id]++
			case <-ctx.Done():
				t.Fatal("missing probe close")
			}
		}
		if counts != [5]int{2, 5, 0, 2, 2} {
			t.Fatalf("unexpected probe counts %v", counts)
		}
	}
}
