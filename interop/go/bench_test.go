package interop

import (
	"context"
	"encoding/json"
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
	client := startPeer(b, ctx, os.Getenv("TAILCAT_PROBE"), "Rust", role, server.line(b))
	var s measurement
	if err := json.Unmarshal([]byte(client.line(b)), &s); err != nil || s.Role != role || s.Seconds < 60 || s.Bytes != size || s.PeakKiB <= 0 || s.Payload <= 0 || s.CPU <= 0 || s.Wakes <= 0 || s.CloseMs <= 0 {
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
	b.Logf("%s -> Go: idle %.3fs, %.3f%% core, %.2f wakes/s, %d KiB payload cap/stream, %d KiB peak RSS, %.3f ms %s; %d bytes each way", role, s.Seconds, s.CPU, s.Wakes, s.Payload/1024, s.PeakKiB, s.CloseMs, boundary, s.Bytes)
	return s
}

func BenchmarkTransport(b *testing.B) {
	if b.N != 1 {
		b.Fatal("use -benchtime=1x")
	}
	ref := measure(b, "reference")
	for _, role := range []string{"candidate", "candidate-open-tcp"} {
		s := measure(b, role)
		if s.CPU > 1 || s.Wakes > 10 || s.Wakes >= ref.Wakes || s.Payload > 256*1024 || s.Payload > ref.Payload || s.CloseMs > 2000 {
			b.Fatalf("%s exceeded a transport budget", role)
		}
	}
	b.Log("transport_09: budgets and exact relay delivery verified")
}
