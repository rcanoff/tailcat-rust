//go:build browser && (darwin || linux)

package interop

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func startSafari(t *testing.T, ctx context.Context, page string) {
	t.Helper()
	if err := exec.CommandContext(ctx, "open", "-g", "-a", "Safari").Run(); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	driver := exec.Command("safaridriver", "-p", strings.Split(addr, ":")[1])
	if err := driver.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { driver.Process.Kill(); driver.Wait() })
	client := &http.Client{Timeout: 5 * time.Second}
	t.Cleanup(client.CloseIdleConnections)
	base := "http://" + addr
	for {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+"/status", nil)
		if r, e := client.Do(req); e == nil {
			r.Body.Close()
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("Safari driver not ready")
		case <-time.After(50 * time.Millisecond):
		}
	}
	post := func(path, data string) string {
		req, _ := http.NewRequestWithContext(ctx, "POST", base+path, strings.NewReader(data))
		req.Header.Set("Content-Type", "application/json")
		r, e := client.Do(req)
		if e != nil {
			t.Fatal("Safari command failed")
		}
		defer r.Body.Close()
		var v struct {
			Value struct {
				SessionID    string
				Capabilities struct{ BrowserVersion string }
			}
		}
		if r.StatusCode != 200 || json.NewDecoder(io.LimitReader(r.Body, 65536)).Decode(&v) != nil {
			t.Fatalf("Safari command HTTP %d; check Allow remote automation", r.StatusCode)
		}
		if path == "/session" {
			t.Log("Safari", v.Value.Capabilities.BrowserVersion)
		}
		return v.Value.SessionID
	}
	id := post("/session", `{"capabilities":{"alwaysMatch":{"browserName":"safari","acceptInsecureCerts":true,"pageLoadStrategy":"none"}}}`)
	if id == "" {
		t.Fatal("missing Safari session")
	}
	path := "/session/" + id
	t.Cleanup(func() {
		req, _ := http.NewRequest("DELETE", base+path, nil)
		r, e := client.Do(req)
		if e != nil {
			t.Error("Safari session teardown failed")
			return
		}
		r.Body.Close()
		if r.StatusCode != 200 {
			t.Error("Safari session survived")
		}
	})
	post(path+"/url", `{"url":"`+page+`"}`)
}

// Exchange a public identity for an invitation, then acknowledge verified EOF.
func bridge(ctx context.Context, mux *http.ServeMux, origin string) {
	for _, phase := range []string{"key", "offer", "done"} {
		ch := make(chan []byte)
		mux.HandleFunc("POST /bridge/"+phase, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") != origin {
				http.Error(w, "origin", 403)
				return
			}
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
			if err != nil {
				http.Error(w, "size", 400)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			if len(b) > 0 {
				select {
				case <-ctx.Done():
					http.Error(w, "timeout", 408)
				case <-r.Context().Done():
				case ch <- b:
				}
			} else {
				select {
				case <-ctx.Done():
					http.Error(w, "timeout", 408)
				case <-r.Context().Done():
				case other := <-ch:
					w.Write(other)
				}
			}
		})
	}
}
