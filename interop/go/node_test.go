//go:build node

package interop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Run by `npm run interop` in node/, after the package has been built. An absent
// runtime fails its named case instead of skipping it.
var nodeRuntimes = []struct{ name, bin string }{{"Node", "node"}, {"Bun", "bun"}}

func TestNodeEndpoints(t *testing.T) {
	for _, runtime := range nodeRuntimes {
		t.Run(runtime.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			relay, unapproved := localRelay(t), localRelay(t)
			// Registered before the peer, so it runs once the peer has stopped
			// and also checks contacts when the peer reports a failure.
			t.Cleanup(func() {
				// The server that creates the invitation connects once. Every
				// rejected option, region or signal must add nothing.
				if n := unapproved.accepted.Load(); n > 1 {
					t.Errorf("rejected calls opened %d relay connections", n-1)
				} else if n == 0 && !t.Failed() {
					t.Error("the invitation did not come from the unapproved relay")
				}
			})
			p := startNode(t, ctx, runtime.bin, "endpoints.mjs", regionLine(t, relay)+regionLine(t, unapproved))
			p.finish(t)
			// Two servers, four admitted clients, two denied attempts, and a
			// start and a connect that were aborted after they succeeded.
			if n := relay.accepted.Load(); n < 10 {
				t.Errorf("only %d relay connections; an attempt never reached the relay", n)
			}
		})
	}
}

func TestNodeStreams(t *testing.T) {
	for _, runtime := range nodeRuntimes {
		t.Run(runtime.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			relay := localRelay(t)
			startNode(t, ctx, runtime.bin, "streams.mjs", regionLine(t, relay)).finish(t)
			// The script checks the contents. Its two simultaneous transfers and
			// the paused one carry 3 MiB each, which only this relay can deliver.
			n := relay.data.Load()
			if n < 9<<20 {
				t.Errorf("only %d DERP transport bytes", n)
			}
			t.Logf("DERP data=%d", n)
		})
	}
}

func regionLine(t *testing.T, f *fixture) string {
	t.Helper()
	region, err := json.Marshal(f.region)
	if err != nil {
		t.Fatal(err)
	}
	return string(region) + "\n"
}

// startNode runs a script from node/test with input as its entire stdin. The
// script prints its result on stdout and fixed diagnostics, prefixed "# ", on
// stderr. Other stderr output could quote a credential and is never logged.
func startNode(t *testing.T, ctx context.Context, bin, script, input string) *peer {
	t.Helper()
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Fatalf("%s is required", bin)
	}
	// Relay connections ignore this variable, but a relay map request would
	// use it. Catch those requests here instead of on the public network.
	var public atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		public.Add(1)
		http.Error(w, "loopback only", http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)

	cmd := exec.CommandContext(ctx, path, filepath.Join("..", "..", "node", "test", script))
	cmd.Env = append(os.Environ(), "HTTPS_PROXY="+proxy.URL, "https_proxy="+proxy.URL, "NO_PROXY=", "no_proxy=")
	cmd.WaitDelay = 5 * time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		withheld := 0
		for line := range strings.Lines(stderr.String()) {
			if note, ok := strings.CutPrefix(line, "# "); ok {
				t.Log(strings.TrimSpace(note))
			} else {
				withheld++
			}
		}
		if withheld > 0 {
			t.Errorf("withheld %d lines of unexpected stderr output", withheld)
		}
		if n := public.Load(); n > 0 {
			t.Errorf("%d requests tried to leave loopback", n)
		}
	})
	// Never put a credential in the process list. Do not stop on a failure here:
	// reading the result also reports the exit status of a peer that died early.
	_, err = io.WriteString(in, input)
	if err := errors.Join(err, in.Close()); err != nil {
		t.Errorf("sending the peer its input: %v", err)
	}
	return &peer{cmd, bufio.NewScanner(out), in}
}
