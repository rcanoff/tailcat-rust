package interop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/net/stun"
)

// A loopback NAT with a switchable link. Its STUN reply advertises the gate,
// never the underlying socket. Only the Rust peer's encrypted CallMeMaybe is
// forwarded, so a second address cannot silently bypass the gate.
type udpGate struct {
	addr                      netip.AddrPort
	port                      atomic.Uint32
	blocked                   atomic.Bool
	dropped, fromGo, fromRust atomic.Int64
}

func loopback(t *testing.T, network string, ip net.IP) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return conn
}

func newGate(t *testing.T, relay *fixture, ipv6 bool) *udpGate {
	t.Helper()
	var conn *net.UDPConn
	if ipv6 {
		conn = loopback(t, "udp6", net.IPv6loopback)
	} else {
		conn = loopback(t, "udp4", net.IPv4(127, 0, 0, 1))
	}
	g := &udpGate{addr: conn.LocalAddr().(*net.UDPAddr).AddrPort()}
	var mapping *net.UDPConn
	node := relay.region.Nodes[0]
	if ipv6 {
		mapping = loopback(t, "udp6", net.IPv6loopback)
		node.IPv6 = "::1"
	} else {
		mapping = loopback(t, "udp4", net.IPv4(127, 0, 0, 1))
	}
	node.STUNPort = mapping.LocalAddr().(*net.UDPAddr).Port
	go g.mapPort(mapping)
	go g.forward(conn)
	return g
}

func (g *udpGate) mapPort(conn *net.UDPConn) {
	var request [512]byte
	for {
		n, src, err := conn.ReadFromUDPAddrPort(request[:])
		if err != nil {
			return
		}
		txid, err := stun.ParseBindingRequest(request[:n])
		if err != nil {
			continue
		}
		g.port.Store(uint32(src.Port()))
		if _, err := conn.WriteToUDPAddrPort(stun.Response(txid, g.addr), src); err != nil {
			return
		}
	}
}

func (g *udpGate) forward(conn *net.UDPConn) {
	var data [65536]byte
	var peer netip.AddrPort
	for {
		n, src, err := conn.ReadFromUDPAddrPort(data[:])
		if err != nil {
			return
		}
		if g.blocked.Load() {
			g.dropped.Add(1)
			continue
		}
		if !src.Addr().IsLoopback() {
			continue
		}
		rust := netip.AddrPortFrom(g.addr.Addr(), uint16(g.port.Load()))
		if rust.Port() == 0 {
			continue
		}
		dst, counter := rust, &g.fromGo
		if src == rust {
			dst, counter = peer, &g.fromRust
		} else {
			peer = src
		}
		if !dst.IsValid() {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(data[:n], dst); err != nil {
			return
		}
		if n > 160 && bytes.HasPrefix(data[:n], []byte{4, 0, 0, 0}) {
			counter.Add(int64(n))
		}
	}
}

const pathSize = 64 << 10

func echoPath(ctx context.Context, conn net.Conn) error {
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	for i := range 3 {
		msg := make([]byte, pathSize)
		if _, err := io.ReadFull(conn, msg); err != nil {
			return err
		}
		for n, b := range msg {
			if b != byte(n+31*i) {
				return fmt.Errorf("corrupt frame at %d", n)
			}
		}
		if _, err := io.Copy(conn, bytes.NewReader(msg)); err != nil {
			return err
		}
	}
	var trailing [1]byte
	if n, err := conn.Read(trailing[:]); n != 0 || err != io.EOF {
		return fmt.Errorf("expected EOF after three exchanges")
	}
	return nil
}

func TestPath(t *testing.T) {
	bin := buildPeer(t)
	for _, pair := range [][2]string{{"Rust", "Go"}, {"Go", "Rust"}} {
		for _, family := range []string{"IPv4", "IPv6"} {
			t.Run(pair[0]+"To"+pair[1]+"/"+family, func(t *testing.T) {
				t.Parallel()
				ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
				defer cancel()
				relay := localRelay(t)
				gate := newGate(t, relay, family == "IPv6")
				// Only Rust may update the gate. Both peers send identical STUN packets.
				clientSTUN := -1
				if pair[0] == "Rust" {
					node := relay.region.Nodes[0]
					clientSTUN, node.STUNPort = node.STUNPort, clientSTUN
				}
				region, err := json.Marshal(relay.region)
				if err != nil {
					t.Fatal(err)
				}
				server := startPeer(t, ctx, bin, pair[1], "path-server", string(region))
				address := server.line(t)
				info, err := tailcat.ParseAddr(tailcat.Addr(address))
				if err != nil {
					t.Fatal("bad local invitation")
				}
				key := info.ServerPublic.AppendTo(nil)
				relay.mu.Lock()
				relay.allowDisco = func(destination []byte) bool { return bytes.Equal(key, destination) == (pair[1] == "Go") }
				relay.mu.Unlock()
				info.Region[0].Nodes[0].STUNPort = clientSTUN
				client := startPeer(t, ctx, bin, pair[0], "path-client", string(info.Addr()))
				rust := client
				if pair[1] == "Rust" {
					rust = server
				}
				var beforeGo, beforeRust, beforeRelay int64
				for i, want := range []string{family, "Relay", family} {
					if rust.line(t) != want {
						t.Fatalf("phase %d: expected %s after checked echo", i, want)
					}
					goBytes, rustBytes, derpBytes := gate.fromGo.Load(), gate.fromRust.Load(), relay.data.Load()
					viaGo, viaRust, viaRelay := goBytes-beforeGo, rustBytes-beforeRust, derpBytes-beforeRelay
					if i == 1 {
						if viaRelay < 2*pathSize || viaGo+viaRust != 0 || gate.dropped.Load() == 0 {
							t.Fatalf("missing fallback: DERP=%d, UDP=%d, dropped=%d", viaRelay, viaGo+viaRust, gate.dropped.Load())
						}
					} else if viaGo < pathSize || viaRust < pathSize || viaRelay >= pathSize {
						t.Fatalf("missing direct payload: Go=%d Rust=%d DERP=%d", viaGo, viaRust, viaRelay)
					}
					t.Logf("%s: %d bytes each way, UDP Go=%d Rust=%d DERP=%d", want, pathSize, viaGo, viaRust, viaRelay)
					beforeGo, beforeRust, beforeRelay = goBytes, rustBytes, derpBytes
					gate.blocked.Store(i == 0)
				}
				client.finish(t)
				server.finish(t)
			})
		}
	}
}
