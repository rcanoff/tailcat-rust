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
	closed := make(chan int, 8)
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
	}
	mux.HandleFunc("/map/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/map/malformed":
			fmt.Fprint(w, `{"Regions":{"1":{"RegionID":1,"Nodes":[{"HostName":"ok.test"},{"HostName":"bad@host"}]}}}`)
			return
		case "/map/oversized":
			w.(http.Flusher).Flush()
			fmt.Fprint(w, strings.Repeat(" ", 8<<20))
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
	cmd := exec.CommandContext(ctx, os.Getenv("TAILCAT_CHROME"), "--user-data-dir="+t.TempDir(), "--disable-background-networking", "--no-proxy-server", "--ignore-certificate-errors-spki-list="+strings.Join(pins, ","), site.URL+"/regions")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); cmd.Wait() }()
	select {
	case got := <-results:
		for _, name := range strings.Fields("valid malformed oversized non-json faster unreachable none cancellation deadline zero-first zero-only native relay approved") {
			t.Run(name, func(t *testing.T) {
				if got[name] != "ok" {
					t.Fatalf("missing or failed: %q", got[name])
				}
			})
		}
	case <-ctx.Done():
		t.Fatal("missing Chrome results")
	}
	if !t.Failed() {
		counts := [5]int{}
		for range 8 {
			select {
			case id := <-closed:
				counts[id]++
			case <-ctx.Done():
				t.Fatal("missing probe close")
			}
		}
		if counts != [5]int{2, 2, 0, 2, 2} {
			t.Fatalf("unexpected probe counts %v", counts)
		}
	}
}
