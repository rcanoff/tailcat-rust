package interop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/tstest"
)

func TestAppleClient(t *testing.T) {
	bin, requested := os.LookupEnv("TAILCAT_APPLE_PROBE")
	if !requested {
		t.Skip("set TAILCAT_APPLE_PROBE to the AppleProbe executable")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("TAILCAT_APPLE_PROBE must be an absolute path")
	}
	t.Run("IndependentMaps", func(t *testing.T) { testIndependentMaps(t, bin) })
	t.Run("ForwardDrop", func(t *testing.T) { testForwardDrop(t, bin) })
}

type appleInput struct {
	Invitation tailcat.Addr `json:"invitation"`
	MapURL     string       `json:"mapURL"`
}

func privateMap(t *testing.T, server *peer, f *fixture, fetched *atomic.Bool) appleInput {
	t.Helper()
	info, err := tailcat.ParseAddr(tailcat.Addr(server.line(t)))
	if err != nil || info.PresharedKey.IsZero() {
		t.Fatal("expected a private server invitation")
	}
	info.Region, info.RegionID = nil, 7
	mapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Tailcat-Mode") != "client" {
			http.Error(w, "expected client", http.StatusBadRequest)
			return
		}
		fetched.Store(true)
		region := *f.region
		region.RegionID = 7
		json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{7: &region}})
	}))
	t.Cleanup(mapServer.Close)
	return appleInput{Invitation: info.Addr(), MapURL: mapServer.URL}
}

func startAppleProbe(t *testing.T, ctx context.Context, bin string, inputs []appleInput) *peer {
	t.Helper()
	input, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal("cannot encode probe request")
	}
	return startPeer(t, ctx, bin, "Swift", "client", string(input))
}

func testIndependentMaps(t *testing.T, bin string) {
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Use independent maps and relays for the same region ID. Neither client
	// can reach its peer through the other client's configured map.
	var inputs [2]appleInput
	var servers [2]*peer
	var relays [2]*fixture
	var fetched [2]atomic.Bool
	for i := range inputs {
		f := localRelay(t)
		relays[i] = f
		region, err := json.Marshal(f.region)
		if err != nil {
			t.Fatal("cannot encode private relay")
		}
		servers[i] = startPeer(t, ctx, "", "Go", "server", string(region))
		inputs[i] = privateMap(t, servers[i], f, &fetched[i])
	}
	probe := startAppleProbe(t, ctx, bin, inputs[:])
	var ports []uint16
	if json.Unmarshal([]byte(probe.line(t)), &ports) != nil || len(ports) != len(inputs) || ports[0] == ports[1] {
		t.Fatal("expected two distinct loopback listeners")
	}
	var transfers sync.WaitGroup
	for i, port := range ports {
		transfers.Go(func() {
			var dialer net.Dialer
			conn, err := dialer.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", port))
			if err != nil {
				t.Errorf("client %d: loopback dial failed", i)
				return
			}
			if exchange(ctx, conn, true) != nil {
				t.Errorf("client %d: bidirectional transfer or EOF failed", i)
			}
		})
	}
	transfers.Wait()
	if t.Failed() {
		return
	}
	for i, server := range servers {
		server.finish(t)
		if !fetched[i].Load() || relays[i].data.Load() < 2*size {
			t.Fatalf("client %d: expected configured map and relayed transfer", i)
		}
	}
	if _, err := io.WriteString(probe.in, "done\n"); err != nil {
		t.Fatal("cannot signal probe shutdown")
	}
	probe.finish(t)
}

func testForwardDrop(t *testing.T, bin string) {
	const requests = 16 // Twice the default per-peer stream limit.
	rust := buildPeer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	// Each fresh client needs a handshake. A 50 ms relay round trip keeps
	// this a stream-lifetime test, below the per-peer handshake rate limit.
	relay := relayWithDelay(t, 25*time.Millisecond)
	input, err := json.Marshal([]any{relay.region, requests})
	if err != nil {
		t.Fatal("cannot encode private relay")
	}
	server := startPeer(t, ctx, rust, "Rust", "keep-alive-server", string(input))
	var fetched atomic.Bool
	probe := startAppleProbe(t, ctx, bin, []appleInput{privateMap(t, server, relay, &fetched)})
	for i := 1; i <= requests; i++ {
		before := relay.accepted.Load()
		forwardOnce(t, ctx, probe, i)
		if relay.accepted.Load() == before {
			t.Fatalf("request %d: reused the previous relay session", i)
		}
		// The server stays connected until the last request. Don't let a
		// retained client turn this into a test of one long-lived session.
		if err := tstest.WaitFor(2*time.Second, func() error {
			relay.mu.Lock()
			defer relay.mu.Unlock()
			if len(relay.active) > 1 || i == requests && len(relay.active) != 0 {
				return fmt.Errorf("request %d: relay still has %d connections", i, len(relay.active))
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	// The server must observe every disconnect before the Swift process exits.
	server.finish(t)
	if !fetched.Load() || relay.data.Load() == 0 {
		t.Fatal("expected configured map and relayed transfer")
	}
	if _, err := io.WriteString(probe.in, "done\n"); err != nil {
		t.Fatal("cannot signal probe shutdown")
	}
	probe.finish(t)
}

func forwardOnce(t *testing.T, ctx context.Context, probe *peer, i int) {
	t.Helper()
	if _, err := io.WriteString(probe.in, "open\n"); err != nil {
		t.Fatalf("request %d: cannot signal open", i)
	}
	var ports []uint16
	if json.Unmarshal([]byte(probe.line(t)), &ports) != nil || len(ports) != 1 {
		t.Fatalf("request %d: expected one loopback listener", i)
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "tcp4", fmt.Sprintf("127.0.0.1:%d", ports[0]))
	if err != nil {
		t.Fatalf("request %d: loopback dial failed", i)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal("cannot set loopback deadline")
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"); err != nil {
		t.Fatalf("request %d: loopback write failed", i)
	}
	const reply = "HTTP/1.1 204 No Content\r\n\r\n"
	var response [len(reply)]byte
	if _, err := io.ReadFull(conn, response[:]); err != nil || string(response[:]) != reply {
		t.Fatalf("request %d: missing keep-alive response", i)
	}
	// Neither TCP endpoint closes first. Dropping the tunnel owns teardown.
	if _, err := io.WriteString(probe.in, "drop\n"); err != nil {
		t.Fatalf("request %d: cannot signal drop", i)
	}
	if _, err := conn.Read(response[:1]); err != io.EOF {
		t.Fatalf("request %d: listener did not close the local connection", i)
	}
}
