package interop

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

var writeAddresses = flag.Bool("write-addresses", false, "capture pinned peer fixtures")

type addressFixture struct {
	Name                  string
	Go, Rust              tailcat.Addr
	ReferenceRust, Policy string
}

func TestAddressFixtures(t *testing.T) {
	bin := buildPeer(t)
	const file = "../fixtures/addresses.json"
	var saved []addressFixture
	if !*writeAddresses {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &saved); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	// Let the unmodified Go server derive the discovery key, then use an
	// offline, deterministic relay description instead of the ephemeral ports.
	region, err := json.Marshal(localRelay(t).region)
	if err != nil {
		t.Fatal(err)
	}
	p := startPeer(t, ctx, bin, "Go", "identity", string(region))
	base, err := tailcat.ParseAddr(tailcat.Addr(p.line(t)))
	if err != nil {
		t.Fatal("invalid identity response")
	}
	p.finish(t)
	base.Region = nil
	base.RegionID = 7
	for i := range base.PresharedKey {
		base.PresharedKey[i] = byte(i + 1)
	}
	var captured []addressFixture
	for _, tc := range []struct {
		name, observation, policy string
		embedded, free, hybrid    bool
	}{
		{"embedded", "classic", "classic", true, false, false},
		{"region-id", "classic", "classic", false, false, false},
		{"no-psk", "classic", "opt-in", false, true, false},
		{"hybrid", "rejected", "reject-hybrid", false, false, true},
		{"hybrid-no-psk", "treated-as-classic", "reject-hybrid", false, true, true},
	} {
		ci := base
		if tc.embedded {
			ci.RegionID = 0
			ci.Region = []*tailcfg.DERPRegion{{Nodes: []*tailcfg.DERPNode{{HostName: "relay.invalid", IPv4: "127.0.0.1", IPv6: "none", DERPPort: 8443, STUNPort: -1}}}}
		}
		if tc.free {
			ci.PresharedKey = tailcat.PresharedKey{}
		}
		ci.Hybrid = tc.hybrid
		addr := ci.Addr()
		want, err := tailcat.ParseAddr(addr)
		if err != nil || want.Hybrid != tc.hybrid || want.PresharedKey.IsZero() != tc.free {
			t.Fatalf("%s: wrong reference wire mode", tc.name)
		}
		p := startPeer(t, ctx, bin, "Rust", "fixture", string(addr))
		reply := p.line(t)
		if err := p.cmd.Wait(); err != nil {
			t.Fatalf("%s: fixture peer failed: %v", tc.name, err)
		}
		fixture := addressFixture{Name: tc.name, Go: addr, ReferenceRust: tc.observation, Policy: tc.policy}
		if reply == "rejected" {
			if tc.observation != "rejected" {
				t.Fatalf("%s: unexpected rejection", tc.name)
			}
		} else {
			if tc.observation == "rejected" {
				t.Fatalf("%s: expected reference rejection", tc.name)
			}
			// The older Rust reference ignores the hybrid bit without a PSK.
			// Capture that behavior, never treat its downgraded output as valid.
			classic := want
			classic.Hybrid = false
			assertDecoded(t, tailcat.Addr(reply), classic)
			if !tc.hybrid {
				fixture.Rust = tailcat.Addr(reply)
			}
		}
		if !*writeAddresses {
			if len(saved) <= len(captured) {
				t.Fatalf("missing fixture %s", tc.name)
			}
			row := saved[len(captured)]
			if row.Name != tc.name || row.ReferenceRust != tc.observation || row.Policy != tc.policy || (row.Rust == "") != tc.hybrid {
				t.Fatalf("%s: unexpected fixture policy", tc.name)
			}
			assertDecoded(t, row.Go, want)
			if !tc.hybrid {
				assertDecoded(t, row.Rust, want)
			}
		}
		t.Logf("%s: rust reference=%s, required=%s", tc.name, tc.observation, tc.policy)
		captured = append(captured, fixture)
	}
	if *writeAddresses {
		data, err := json.MarshalIndent(captured, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, append(data, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	} else if len(saved) != len(captured) {
		t.Fatal("unexpected extra fixtures")
	}
}

func assertDecoded(t *testing.T, addr tailcat.Addr, want tailcat.ConnInfo) {
	t.Helper()
	got, err := tailcat.ParseAddr(addr)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("decoded identity, PSK, mode or region differs")
	}
}
