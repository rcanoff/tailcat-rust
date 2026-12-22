package interop

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"testing"
	"time"
)

const (
	pingCount      = 9
	echoCount      = 3
	echoBytes      = 128 << 10
	sustainedBytes = 8 << 20
)

func rustBufferKiB(b *testing.B) int {
	b.Helper()
	switch os.Getenv("TAILCAT_TCP_BUFFER_KIB") {
	case "", "1024":
		return 1024
	case "256":
		return 256
	case "128":
		return 128
	default:
		b.Fatal("TAILCAT_TCP_BUFFER_KIB must be 128, 256 or 1024")
		return 0
	}
}

// Each pair is {request bytes, response bytes}. Both implementations run
// the same sequence on one warm stream. The first round trip is untimed.
type relaySteps [][2]int

func relayWorkload(bulkBytes int) relaySteps {
	var steps relaySteps
	for range 1 + pingCount {
		steps = append(steps, [2]int{32, 32})
	}
	for range echoCount {
		steps = append(steps, [2]int{echoBytes, echoBytes})
	}
	return append(steps, [2]int{bulkBytes, 1}, [2]int{1, bulkBytes})
}

func (steps relaySteps) timedExchange(ctx context.Context, conn net.Conn, client bool) error {
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	var bulkBytes int
	for _, step := range steps {
		if min(step[0], step[1]) <= 0 {
			return fmt.Errorf("invalid transfer length")
		}
		bulkBytes = max(bulkBytes, step[0], step[1])
	}
	if bulkBytes == 0 || bulkBytes > sustainedBytes || bulkBytes%4 != 0 {
		return fmt.Errorf("invalid benchmark workload")
	}
	var elapsed []time.Duration
	if client {
		elapsed = make([]time.Duration, len(steps))
	}
	data := payload(53, bulkBytes)
	buf := make([]byte, bulkBytes)
	for i, step := range steps {
		up, down := step[0], step[1]
		data[0] = byte(i)
		if client {
			start := time.Now()
			if _, err := conn.Write(data[:up]); err != nil {
				return err
			}
			if _, err := io.ReadFull(conn, buf[:down]); err != nil {
				return err
			}
			elapsed[i] = time.Since(start)
			if !bytes.Equal(buf[:down], data[:down]) {
				return fmt.Errorf("corrupt response at step %d", i)
			}
		} else {
			if _, err := io.ReadFull(conn, buf[:up]); err != nil {
				return err
			}
			if !bytes.Equal(buf[:up], data[:up]) {
				return fmt.Errorf("corrupt request at step %d", i)
			}
			reply := data[:down]
			if down <= up {
				reply = buf[:down]
			}
			if _, err := conn.Write(reply); err != nil {
				return err
			}
		}
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		return err
	}
	if n, err := conn.Read(buf[:1]); n != 0 || err != io.EOF {
		return fmt.Errorf("missing EOF after benchmark")
	}
	if client {
		return json.NewEncoder(os.Stdout).Encode(elapsed)
	}
	return nil
}

func BenchmarkRelayThroughput(b *testing.B) {
	benchmarkRelay(b, 512<<10)
}

func BenchmarkRelaySustained(b *testing.B) {
	benchmarkRelay(b, sustainedBytes)
}

func benchmarkRelay(b *testing.B, bulkBytes int) {
	kib := rustBufferKiB(b)
	bin := buildRustPeer(b, true)
	steps := relayWorkload(bulkBytes)
	encoded, err := json.Marshal(steps)
	if err != nil {
		b.Fatal(err)
	}
	var want int64
	for _, step := range steps {
		want += int64(step[0] + step[1])
	}
	for _, rtt := range []time.Duration{0, 175 * time.Millisecond} {
		for _, pair := range [][2]string{{"Go", "Go"}, {"Rust", "Rust"}, {"Rust", "Go"}, {"Go", "Rust"}} {
			b.Run(fmt.Sprintf("rtt=%s/%sTo%s", rtt, pair[0], pair[1]), func(b *testing.B) {
				if b.N != 1 {
					b.Fatal("use -benchtime=1x; repeat with -count")
				}
				b.StopTimer()
				ctx, cancel := context.WithTimeout(b.Context(), 3*time.Minute)
				defer cancel()
				f := relayWithDelay(b, rtt/2)
				f.region.Nodes[0].STUNPort = -1
				region, err := json.Marshal(f.region)
				if err != nil {
					b.Fatal(err)
				}
				start := func(lang, role, input string) *peer {
					input = string(encoded) + " " + input
					if lang == "Rust" {
						input = fmt.Sprintf("%d %s", kib, input)
					}
					return startPeer(b, ctx, bin, lang, "throughput-"+role, input)
				}
				server := start(pair[1], "server", string(region))
				client := start(pair[0], "client", server.line(b))
				var samples []time.Duration
				if json.Unmarshal([]byte(client.line(b)), &samples) != nil || len(samples) != len(steps) {
					b.Fatal("missing client timings")
				}
				client.finish(b)
				server.finish(b)
				if got := f.data.Load(); got < want {
					b.Fatalf("only %d DERP data bytes for %d payload bytes", got, want)
				}
				if minSample := slices.Min(samples); minSample <= 0 || minSample < rtt {
					b.Fatalf("shortest exchange %s below configured RTT %s", minSample, rtt)
				}
				pings := samples[1 : 1+pingCount]
				slices.Sort(pings)
				var echoes time.Duration
				for _, d := range samples[1+pingCount : 1+pingCount+echoCount] {
					echoes += d
				}
				mbps := func(n int, d time.Duration) float64 { return float64(n*8) / d.Seconds() / 1e6 }
				b.ReportMetric(0, "ns/op")
				b.ReportMetric(float64(bulkBytes>>10), "bulk-KiB")
				if pair[0] == "Rust" || pair[1] == "Rust" {
					b.ReportMetric(float64(kib), "rust-buffer-KiB")
				}
				b.ReportMetric(pings[pingCount/2].Seconds()*1000, "rtt-ms")
				b.ReportMetric(mbps(2*echoBytes*echoCount, echoes), "echo-Mbps")
				b.ReportMetric(mbps(bulkBytes, samples[len(samples)-2]), "upload-Mbps")
				b.ReportMetric(mbps(bulkBytes, samples[len(samples)-1]), "download-Mbps")
			})
		}
	}
}
