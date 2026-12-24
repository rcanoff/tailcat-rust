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
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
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

func TestNodeInterop(t *testing.T) {
	for _, runtime := range nodeRuntimes {
		t.Run(runtime.name+"ToGo", func(t *testing.T) { exchangeWithGo(t, runtime.bin, "client") })
		t.Run("GoTo"+runtime.name, func(t *testing.T) { exchangeWithGo(t, runtime.bin, "server") })
	}
}

// Closing the control pipe is not proof that the client got the reply.
func TestNodeUnconfirmedReply(t *testing.T) {
	for _, runtime := range nodeRuntimes {
		t.Run(runtime.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			relay := localRelay(t)
			server := openNode(t, ctx, runtime.bin, "peer.mjs", "server\n"+regionLine(t, relay))
			client := startPeer(t, ctx, "", "Go", "client", privateInvitation(t, relay, server))
			client.finish(t)
			if err := server.in.Close(); err != nil {
				t.Fatal(err)
			}
			if server.out.Scan() || server.out.Err() != nil {
				t.Fatal("unexpected output after unconfirmed reply")
			}
			if err := server.cmd.Wait(); err == nil || ctx.Err() != nil {
				t.Fatalf("expected the server to reject missing confirmation, got %v", err)
			}
			notes := server.cmd.Stderr.(*bytes.Buffer).Bytes()
			if !bytes.Contains(notes, []byte("# failed before reply-confirmed ")) || bytes.Contains(notes, []byte("# drained ")) {
				t.Fatal("server did not stop at the missing confirmation")
			}
		})
	}
}

// Run by `npm run test:install` in node/, because only an installed package has
// a compiled copy of the example in its README.
func TestInstalledExample(t *testing.T) {
	for _, runtime := range nodeRuntimes {
		t.Run(runtime.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			relay := localRelay(t)
			startNode(t, ctx, runtime.bin, "example.mjs", regionLine(t, relay)).finish(t)
			n := relay.data.Load()
			if n == 0 {
				t.Error("the example did not use the relay")
			}
			t.Logf("DERP data=%d", n)
		})
	}
}

var releaseVersion = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+$`)

// Run by `npm run bench` in node/, which builds the add-on for release first.
// The numbers describe one small loopback transfer, not real network speed.
func BenchmarkNodeRelay(b *testing.B) {
	for _, runtime := range nodeRuntimes {
		b.Run(runtime.name+"ToGo", func(b *testing.B) {
			if b.N != 1 {
				b.Fatal("use -benchtime=1x; repeat with -count")
			}
			b.StopTimer()
			line, relayed := exchangeWithGo(b, runtime.bin, "bench")
			// Idle CPU time can round to zero, so only a negative value means it is missing.
			s := struct {
				Runtime, Version                   string
				Bytes, RSSBytes                    int64
				IdleMs, CPUMs, TransferMs, CloseMs float64
			}{CPUMs: -1}
			if json.Unmarshal([]byte(line), &s) != nil || s.Runtime != runtime.name || !releaseVersion.MatchString(s.Version) ||
				s.Bytes != size || s.RSSBytes <= size || s.IdleMs < 900 || s.CPUMs < 0 || s.TransferMs <= 0 || s.CloseMs <= 0 {
				b.Fatal("missing or incomplete measurement")
			}
			b.Logf("%s %s to Go over private loopback DERP", s.Runtime, s.Version)
			b.ReportMetric(0, "ns/op")
			b.ReportMetric(s.TransferMs, "transfer-ms")
			b.ReportMetric(s.IdleMs, "idle-ms")
			b.ReportMetric(s.CPUMs, "idle-cpu-ms")
			b.ReportMetric(float64(s.RSSBytes)/1024, "rss-KiB")
			b.ReportMetric(s.CloseMs, "close-ms")
			b.ReportMetric(float64(relayed)/1024, "derp-KiB")
		})
	}
}

// exchangeWithGo runs exchange between peer.mjs and a Go peer over a fresh relay.
// It returns the measurement that the "bench" role prints and the DERP data bytes.
func exchangeWithGo(t testing.TB, bin, role string) (sample string, relayed int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	relay := localRelay(t)
	region := regionLine(t, relay)
	var client, server *peer
	if role == "server" {
		server = openNode(t, ctx, bin, "peer.mjs", "server\n"+region)
		client = startPeer(t, ctx, "", "Go", "drain-client", privateInvitation(t, relay, server))
		finishNodeServer(t, client, server)
	} else {
		server = startPeer(t, ctx, "", "Go", "server", region)
		client = startNode(t, ctx, bin, "peer.mjs", role+"\n"+region+privateInvitation(t, relay, server)+"\n")
		if role == "bench" {
			sample = client.line(t)
		}
		client.finish(t)
		t.Logf("client confirmed %d reply bytes and EOF; checking server shutdown", size)
		server.finish(t)
	}
	relayed = relay.data.Load()
	if relayed < 2*size {
		t.Fatalf("only %d DERP transport bytes", relayed)
	}
	t.Logf("verified %d bytes each way, response after EOF; DERP data=%d, withheld disco=%d", size, relayed, relay.disco.Load())
	return sample, relayed
}

// finishNodeServer lets the server drain only after the client has the complete
// reply, and keeps the client's endpoint open until the server has exited. A
// slow reply then cannot use up the server's drain time, and a lost final
// acknowledgement can be repeated.
func finishNodeServer(t testing.TB, client, server *peer) {
	t.Helper()
	if client.line(t) != "verified" {
		t.Fatal("client did not confirm the reply")
	}
	t.Logf("client verified %d reply bytes and EOF; checking server shutdown", size)
	stage := "server"
	defer func() {
		if stage != "" {
			t.Logf("%s shutdown failed after the verified transfer", stage)
		}
	}()
	// As in openNode, finish also reports the exit status of a peer that died early.
	_, err := io.WriteString(server.in, "verified\n")
	if err := errors.Join(err, server.in.Close()); err != nil {
		t.Errorf("server shutdown: confirming the reply: %v", err)
	}
	server.finish(t)
	stage = "client"
	if _, err := io.WriteString(client.in, "close\n"); err != nil {
		t.Errorf("client shutdown: sending the close command: %v", err)
	}
	client.finish(t)
	stage = ""
}

// privateInvitation reads a server's invitation. A Go client trusts whatever
// relay it names, so it must have a PSK and name exactly the fixture.
func privateInvitation(t testing.TB, relay *fixture, server *peer) string {
	t.Helper()
	addr := server.line(t)
	info, err := tailcat.ParseAddr(tailcat.Addr(addr))
	// Encoding drops some region fields, so compare with a decoded copy of the fixture.
	trusted := tailcat.ConnInfo{Region: []*tailcfg.DERPRegion{relay.region}}
	want, wantErr := tailcat.ParseAddr(trusted.Addr())
	if err != nil || wantErr != nil || info.Hybrid || info.PresharedKey.IsZero() || info.RegionID != 0 || !reflect.DeepEqual(info.Region, want.Region) {
		t.Fatal("expected a self-contained classic invitation for the local fixture")
	}
	return addr
}

func regionLine(t testing.TB, f *fixture) string {
	t.Helper()
	region, err := json.Marshal(f.region)
	if err != nil {
		t.Fatal(err)
	}
	return string(region) + "\n"
}

// startNode runs a script from node/test with input as its entire stdin.
func startNode(t testing.TB, ctx context.Context, bin, script, input string) *peer {
	t.Helper()
	p := openNode(t, ctx, bin, script, input)
	if err := p.in.Close(); err != nil {
		t.Errorf("closing the peer's input: %v", err)
	}
	return p
}

// openNode runs a script from node/test and leaves its stdin open after input.
// The script prints its result on stdout and fixed diagnostics, prefixed "# ",
// on stderr. Other stderr output could quote a credential and is never logged.
// TAILCAT_JS_SCRIPTS replaces that directory with one whose scripts import an
// installed package.
func openNode(t testing.TB, ctx context.Context, bin, script, input string) *peer {
	t.Helper()
	path, err := exec.LookPath(bin)
	if err != nil {
		t.Fatalf("%s is required", bin)
	}
	scripts := filepath.Join("..", "..", "node", "test")
	if installed := os.Getenv("TAILCAT_JS_SCRIPTS"); installed != "" {
		if !filepath.IsAbs(installed) {
			t.Fatal("TAILCAT_JS_SCRIPTS must be an absolute path")
		}
		scripts = installed
	}
	file := filepath.Join(scripts, script)
	// Relay connections ignore this variable, but a relay map request would
	// use it. Catch those requests here instead of on the public network.
	var public atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		public.Add(1)
		http.Error(w, "loopback only", http.StatusForbidden)
	}))
	t.Cleanup(proxy.Close)

	cmd := exec.CommandContext(ctx, path, file)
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
	if _, err := io.WriteString(in, input); err != nil {
		t.Errorf("sending the peer its input: %v", err)
	}
	return &peer{cmd, bufio.NewScanner(out), in}
}
