package interop

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
)

const size = 2 << 20

// A fresh pair cannot discover each other's UDP endpoints without the disco
// advertisements. Count actual encrypted transport data, not just meow/pongs.
func TestBaseline(t *testing.T) {
	bin := buildPeer(t)
	for _, pair := range [][2]string{{"Go", "Rust"}, {"Rust", "Go"}, {"Go", "Go"}, {"Rust", "Rust"}} {
		t.Run(pair[0]+"To"+pair[1], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
			defer cancel()
			relay := localRelay(t)
			region, err := json.Marshal(relay.region)
			if err != nil {
				t.Fatal(err)
			}
			server := startPeer(t, ctx, bin, pair[1], "server", string(region))
			addr := server.line(t)
			info, err := tailcat.ParseAddr(tailcat.Addr(addr))
			if err != nil || info.Hybrid || info.PresharedKey.IsZero() || len(info.Region) != 1 || len(info.Region[0].Nodes) != 1 || info.Region[0].Nodes[0].DERPPort != relay.region.Nodes[0].DERPPort {
				t.Fatal("expected a self-contained classic invitation for the local fixture")
			}
			client := startPeer(t, ctx, bin, pair[0], "client", addr)
			client.finish(t)
			if pair[1] == "Rust" {
				server.replyVerified(t)
			}
			server.finish(t)
			if n := relay.data.Load(); n < 2*size {
				t.Fatalf("only %d DERP transport bytes", n)
			}
			t.Logf("verified %d bytes each way, response after EOF; DERP data=%d, withheld disco=%d", size, relay.data.Load(), relay.disco.Load())
		})
	}
}

func buildPeer(t *testing.T) string {
	t.Helper()
	return buildRustPeer(t, false)
}

func buildRustPeer(t testing.TB, release bool) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "cargo", "build", "--locked", "--target-dir", "../../target/interop", "--manifest-path", "../peer/Cargo.toml")
	profile := "debug"
	if release {
		cmd.Args = append(cmd.Args, "--release")
		profile = "release"
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build peer: %v\n%s", err, out)
	}
	return filepath.Join("..", "..", "target", "interop", profile, "tailcat-peer")
}

type peer struct {
	cmd *exec.Cmd
	out *bufio.Scanner
	in  io.WriteCloser
}

// Matches fewer than 32 bytes, so a line cut to that length is never reported.
var progressLine = regexp.MustCompile(`^# (?:start|registered|listening|connected|accepted|dialed|idle|request-sent|request-received|reply-sent|reply-received|reply-confirmed|drained|closed) [0-9]{1,7}$`)

// progress collects a peer's fixed progress lines from stderr. Anything else
// could quote a credential, so it is dropped without being reported.
type progress struct {
	line   []byte
	stages []string
}

func (p *progress) Write(b []byte) (int, error) {
	for _, c := range b {
		if c != '\n' {
			if len(p.line) < 32 {
				p.line = append(p.line, c)
			}
			continue
		}
		if len(p.stages) < 32 && progressLine.Match(p.line) {
			p.stages = append(p.stages, string(p.line[2:]))
		}
		p.line = p.line[:0]
	}
	return len(b), nil
}

func startPeer(t testing.TB, ctx context.Context, bin, language, role, input string) *peer {
	t.Helper()
	if language == "Go" {
		bin = os.Args[0]
	}
	cmd := exec.CommandContext(ctx, bin)
	cmd.Env = append(os.Environ(), "TAILCAT_TEST_ROLE="+role, "IN_TS_TEST=true", "TS_DEBUG_TAILCAT_LOCAL_DERP=0", "TS_DEBUG_ADDR=0", "NO_PROXY=*")
	// Never put the PSK-bearing invitation in the process list or the test log.
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr progress
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
		// Benchmarks print every log line, so stay quiet unless asked.
		if !t.Failed() && !testing.Verbose() {
			return
		}
		status := cmd.ProcessState.String()
		if status == "signal: killed" {
			// Tell a passed deadline from a peer stopped because the case ended.
			status += fmt.Sprintf(" (%v)", ctx.Err())
		}
		if len(stderr.stages) > 0 {
			status += "; progress in ms: " + strings.Join(stderr.stages, ", ")
		}
		t.Logf("%s %s: %s", language, role, status)
	})
	if _, err := io.WriteString(in, input+"\n"); err != nil {
		t.Fatal(err)
	}
	return &peer{cmd, bufio.NewScanner(out), in}
}

func (p *peer) line(t testing.TB) string {
	t.Helper()
	if !p.out.Scan() {
		err := p.cmd.Wait()
		t.Fatalf("peer stopped before its next result: %v (%v)", err, p.out.Err())
	}
	return p.out.Text()
}

// Release the Rust server only after the client verified every byte and EOF.
func (p *peer) replyVerified(t testing.TB) {
	t.Helper()
	if _, err := io.WriteString(p.in, "verified\n"); err != nil {
		t.Fatalf("confirming the reply to the Rust server: %v", err)
	}
}

func (p *peer) finish(t testing.TB) {
	t.Helper()
	var result struct {
		OK      bool
		Direct  bool
		CPUms   float64
		Parks   int
		PeakKiB int
	}
	if json.Unmarshal([]byte(p.line(t)), &result) != nil || !result.OK || result.Direct {
		t.Fatal("invalid result, or peer reported a direct path")
	}
	if p.out.Scan() || p.out.Err() != nil {
		t.Fatal("unexpected peer output")
	}
	if err := p.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if result.PeakKiB != 0 {
		t.Logf("Rust client idle (1s): %.3f ms CPU, %d runtime parks; peak %d KiB", result.CPUms, result.Parks, result.PeakKiB)
	}
}

// Run the Go reference out of process, just like the Rust peer. Match the
// reference test suite's isolation of gateway and captive portal probes.
func TestMain(m *testing.M) {
	role := os.Getenv("TAILCAT_TEST_ROLE")
	if role == "" {
		os.Exit(m.Run())
	}
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	deadline := 40 * time.Second
	if role == "throughput-client" || role == "throughput-server" {
		deadline = 3 * time.Minute
	} else if role == "benchmark-server" {
		deadline = 90 * time.Second
		role = "server"
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	err := goPeer(ctx, role)
	cancel()
	if err != nil {
		os.Exit(1)
	}
	fmt.Println(`{"ok":true}`)
	os.Exit(0)
}

func goPeer(ctx context.Context, role string) error {
	if role == "drain-client" {
		// Neither reading stdin nor Close takes a context, so enforce the role's
		// deadline here. This is lifted only after Close returns.
		defer context.AfterFunc(ctx, func() { os.Exit(1) })()
	}
	scan := bufio.NewScanner(os.Stdin)
	if !scan.Scan() {
		return io.ErrUnexpectedEOF
	}
	path := role == "path-server" || role == "path-client"
	if path {
		role = role[len("path-"):]
	}
	input := scan.Bytes()
	transfer := exchange
	if role == "throughput-client" || role == "throughput-server" {
		role = role[len("throughput-"):]
		plan, rest, ok := bytes.Cut(input, []byte(" "))
		var steps relaySteps
		if !ok || json.Unmarshal(plan, &steps) != nil {
			return errors.New("missing benchmark workload")
		}
		input = rest
		transfer = steps.timedExchange
	}
	if role == "server" || role == "identity" {
		var region tailcfg.DERPRegion
		if err := json.Unmarshal(input, &region); err != nil {
			return err
		}
		s := &tailcat.Server{Region: &region, Logf: logger.Discard}
		if role == "identity" {
			// Synthetic, clamped bytes shared with the offline Rust fixture.
			if err := s.Key.UnmarshalText([]byte(fmt.Sprintf("privkey:%x", bytes.Repeat([]byte{0x40}, 32)))); err != nil {
				return err
			}
		}
		defer s.Close()
		ln, err := s.Listen(ctx, "tcp", ":1234")
		if err != nil {
			return err
		}
		defer ln.Close()
		fmt.Println(s.TailcatAddr())
		if role == "identity" {
			return nil
		}
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		if path {
			if err := echoPath(ctx, conn); err != nil {
				return err
			}
			ln.Close()
			return s.DrainTCP(ctx)
		}
		if err := transfer(ctx, conn, false); err != nil {
			return err
		}
		for _, peer := range s.Status().Peer {
			if peer.CurAddr != "" {
				return errors.New("unexpected direct path")
			}
		}
		ln.Close()
		return s.DrainTCP(ctx)
	}
	c := &tailcat.Client{Server: tailcat.Addr(input), Logf: logger.Discard}
	defer c.Close()
	conn, err := c.DialTCPPort(ctx, 1234)
	if err != nil {
		return err
	}
	if path {
		if err := echoPath(ctx, conn); err != nil {
			return err
		}
		return c.DrainTCP(ctx)
	}
	if err := transfer(ctx, conn, true); err != nil {
		return err
	}
	if role != "drain-client" {
		return c.DrainTCP(ctx)
	}
	fmt.Println("verified")
	if err := c.DrainTCP(ctx); err != nil {
		return err
	}
	// Keep the endpoint until the parent has seen the server exit, so that it can
	// repeat a lost final acknowledgement.
	if !scan.Scan() || scan.Text() != "close" {
		return errors.New("expected the close command")
	}
	return nil
}

func payload(seed byte, n int) []byte {
	b := make([]byte, n)
	// Absolute offsets make duplicated or reordered windows observable.
	for i := 0; i < len(b); i += 4 {
		b[i], b[i+1], b[i+2], b[i+3] = byte(i), byte(i>>8), byte(i>>16), seed
	}
	return b
}

func exchange(ctx context.Context, conn net.Conn, client bool) error {
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	send := func(seed byte) error {
		if _, err := io.Copy(conn, bytes.NewReader(payload(seed, size))); err != nil {
			return err
		}
		return conn.(interface{ CloseWrite() error }).CloseWrite()
	}
	check := func(seed byte) error {
		got, err := io.ReadAll(io.LimitReader(conn, size+1))
		if err != nil {
			return err
		}
		if !bytes.Equal(got, payload(seed, size)) {
			return errors.New("wrong stream contents")
		}
		return nil
	}
	if client {
		if err := send(53); err != nil {
			return err
		}
		return check(167)
	}
	if err := check(53); err != nil {
		return err
	}
	return send(167)
}
