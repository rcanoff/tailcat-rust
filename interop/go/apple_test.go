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
)

func TestAppleClient(t *testing.T) {
	bin, requested := os.LookupEnv("TAILCAT_APPLE_PROBE")
	if !requested {
		t.Skip("set TAILCAT_APPLE_PROBE to the AppleProbe executable")
	}
	if !filepath.IsAbs(bin) {
		t.Fatal("TAILCAT_APPLE_PROBE must be an absolute path")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()

	// Use independent maps and relays for the same region ID. Neither client
	// can reach its peer through the other client's configured map.
	var inputs [2]struct {
		Invitation tailcat.Addr `json:"invitation"`
		MapURL     string       `json:"mapURL"`
	}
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
		info, err := tailcat.ParseAddr(tailcat.Addr(servers[i].line(t)))
		if err != nil || info.PresharedKey.IsZero() {
			t.Fatal("expected a private Go server invitation")
		}
		info.Region, info.RegionID = nil, 7
		inputs[i].Invitation = info.Addr()
		mapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Tailcat-Mode") != "client" {
				http.Error(w, "expected client", http.StatusBadRequest)
				return
			}
			fetched[i].Store(true)
			region := *f.region
			region.RegionID = 7
			json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{7: &region}})
		}))
		t.Cleanup(mapServer.Close)
		inputs[i].MapURL = mapServer.URL
	}
	input, err := json.Marshal(inputs)
	if err != nil {
		t.Fatal("cannot encode probe request")
	}
	probe := startPeer(t, ctx, bin, "Swift", "client", string(input))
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
