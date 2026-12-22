package interop

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"testing"
	"time"
)

type measurement struct {
	Role                         string
	Seconds, CPU, Wakes, CloseMs float64
	Payload, PeakKiB, Bytes      int
}

func measure(b *testing.B, role string) measurement {
	b.Helper()
	ctx, cancel := context.WithTimeout(b.Context(), 90*time.Second)
	defer cancel()
	f := localRelay(b)
	region, err := json.Marshal(f.region)
	if err != nil {
		b.Fatal(err)
	}
	server := startPeer(b, ctx, "", "Go", "benchmark-server", string(region))
	input := server.line(b)
	seconds := 60.0
	if testing.Short() {
		input = "short " + input
		seconds = 1
	}
	client := startPeer(b, ctx, os.Getenv("TAILCAT_PROBE"), "Rust", role, input)
	var s measurement
	if err := json.Unmarshal([]byte(client.line(b)), &s); err != nil || s.Role != role || s.Seconds < seconds || s.Bytes != size || s.PeakKiB <= 0 || s.Payload <= 0 || s.CPU <= 0 || s.Wakes <= 0 || s.CloseMs <= 0 {
		b.Fatal("missing or incomplete resource measurement")
	}
	client.finish(b)
	server.finish(b)
	if f.data.Load() < 2*size {
		b.Fatal("missing relay payload")
	}
	boundary := "joined close"
	if role == "reference" {
		boundary = "cancellation signal only"
	}
	b.Logf("%s -> Go: idle %.3fs, %.3f%% core, %.2f wakes/s, %d KiB configured payload cap/stream, %d KiB process peak RSS, %.3f ms %s; %d bytes each way", role, s.Seconds, s.CPU, s.Wakes, s.Payload/1024, s.PeakKiB, s.CloseMs, boundary, s.Bytes)
	return s
}

func BenchmarkTransport(b *testing.B) {
	if b.N != 1 {
		b.Fatal("use -benchtime=1x")
	}
	ref := measure(b, "reference")
	for _, role := range []string{"candidate", "candidate-open-tcp"} {
		s := measure(b, role)
		if !testing.Short() && (s.CPU > 1 || s.Wakes > 10 || s.Wakes >= ref.Wakes || s.CloseMs > 2000) {
			b.Fatalf("%s exceeded a transport budget", role)
		}
	}
	if testing.Short() {
		b.Log("idle smoke: exact relay delivery verified; not a budget run")
		return
	}
	b.Log("transport_09: budgets and exact relay delivery verified")
}

// Measure independent process high-water marks, not the size of the Go driver
// or the sum of the configured stream limits. Neither peer reads before both fill.
func BenchmarkStreamMemory(b *testing.B) {
	if b.N != 1 {
		b.Fatal("use -benchtime=1x; repeat with -count")
	}
	b.StopTimer()
	kib := rustBufferKiB(b)
	bin := buildRustPeer(b, true)
	ctx, cancel := context.WithTimeout(b.Context(), 90*time.Second)
	defer cancel()
	f := localRelay(b)
	f.region.Nodes[0].STUNPort = -1
	region, err := json.Marshal(f.region)
	if err != nil {
		b.Fatal(err)
	}
	prefix := fmt.Sprintf("%d memory ", kib)
	server := startPeer(b, ctx, bin, "Rust", "throughput-server", prefix+string(region))
	client := startPeer(b, ctx, bin, "Rust", "throughput-client", prefix+server.line(b))
	if client.line(b) != "ready" || server.line(b) != "ready" {
		b.Fatal("both peers must fill all streams before reading")
	}
	signal := func(command string) {
		for _, p := range []*peer{client, server} {
			if _, err := io.WriteString(p.in, command+"\n"); err != nil {
				b.Fatal(err)
			}
		}
	}
	signal("measure")
	const streams = 32
	perPeer := streams * 2 * kib * 1024
	for name, p := range map[string]*peer{"client": client, "server": server} {
		var sample struct{ Active, Bytes, BeforeKiB, PeakKiB int }
		if json.Unmarshal([]byte(p.line(b)), &sample) != nil || sample.Active != streams || sample.Bytes != perPeer || sample.BeforeKiB <= 0 || sample.PeakKiB < sample.BeforeKiB {
			b.Fatalf("incomplete %s memory sample", name)
		}
		b.ReportMetric(float64(sample.BeforeKiB), name+"-before-KiB")
		b.ReportMetric(float64(sample.PeakKiB), name+"-peak-KiB")
	}
	signal("read")
	if client.line(b) != "verified" || server.line(b) != "verified" {
		b.Fatal("both peers must verify every stream before closing")
	}
	signal("close")
	client.finish(b)
	server.finish(b)
	if f.data.Load() < int64(2*perPeer) {
		b.Fatal("missing bidirectional relay payload")
	}
	b.ReportMetric(0, "ns/op")
	b.ReportMetric(float64(kib), "rust-buffer-KiB")
	b.ReportMetric(streams, "streams")
}
