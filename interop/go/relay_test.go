package interop

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

func TestRelay(t *testing.T) {
	bin := buildPeer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	start := func(t *testing.T, f *fixture) (*peer, tailcat.ConnInfo) {
		region, err := json.Marshal(f.region)
		if err != nil {
			t.Fatal(err)
		}
		server := startPeer(t, ctx, bin, "Rust", "server", string(region))
		info, err := tailcat.ParseAddr(tailcat.Addr(server.line(t)))
		if err != nil {
			t.Fatal("invalid server address")
		}
		return server, info
	}
	t.Run("ApprovalBeforeDNSOrDial", func(t *testing.T) {
		f := localRelay(t)
		_, info := start(t, f)
		n := info.Region[0].Nodes[0]
		n.HostName, n.IPv4 = "localhost", ""
		before := f.accepted.Load()
		startPeer(t, ctx, bin, "Rust", "unapproved", string(info.Addr())).finish(t)
		if f.accepted.Load() != before {
			t.Fatal("unapproved client reached the relay")
		}
	})
	t.Run("InvalidTLS", func(t *testing.T) {
		f := localRelay(t)
		_, info := start(t, f)
		info.Region[0].Nodes[0].CertName = "sha256-raw:" + strings.Repeat("00", 32)
		before := f.accepted.Load()
		startPeer(t, ctx, bin, "Rust", "invalid-tls", string(info.Addr())).finish(t)
		if f.accepted.Load() <= before {
			t.Fatal("certificate failure was not exercised")
		}
	})
	t.Run("WrongPSKAfterDiscovery", func(t *testing.T) {
		f := localRelay(t)
		_, info := start(t, f)
		info.PresharedKey[0] ^= 1
		startPeer(t, ctx, bin, "Rust", "wrong-psk", string(info.Addr())).finish(t)
		if f.data.Load() != 0 {
			t.Fatal("data crossed without the PSK")
		}
	})
	t.Run("ConfiguredMap", func(t *testing.T) {
		f := localRelay(t)
		server, info := start(t, f)
		var fetched atomic.Bool
		mapServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fetched.Store(r.Header.Get("Tailcat-Mode") == "client")
			region := *f.region
			region.RegionID = 7
			json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{7: &region, 9: {RegionID: 9}}})
		}))
		defer mapServer.Close()
		info.Region, info.RegionID = nil, 7
		startPeer(t, ctx, bin, "Rust", "map", mapServer.URL+" "+string(info.Addr())).finish(t)
		server.finish(t)
		if !fetched.Load() || f.data.Load() < 2*size {
			t.Fatal("expected configured map and relayed transfer")
		}
	})
	t.Run("RelayRestart", func(t *testing.T) {
		f := localRelay(t)
		server, info := start(t, f)
		f.restart(t)
		startPeer(t, ctx, bin, "Rust", "client", string(info.Addr())).finish(t)
		server.finish(t)
		if f.accepted.Load() < 3 || f.data.Load() < 2*size {
			t.Fatal("server failed to reconnect and deliver through replacement relay")
		}
	})
}
