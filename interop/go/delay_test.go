package interop

import (
	"bytes"
	"io"
	"testing"
	"testing/synctest"
	"time"
)

type delayedWrite struct {
	due  time.Time
	data []byte
}

type delayWriter struct {
	delay time.Duration
	queue chan delayedWrite
	done  chan struct{}
}

// Timestamp at enqueue, not dequeue: all in-flight DERP frames propagate
// concurrently. Bound the queue, but allow a full bulk transfer in flight.
func newDelayWriter(dst io.Writer, delay time.Duration) *delayWriter {
	w := &delayWriter{delay, make(chan delayedWrite, 1024), make(chan struct{})}
	go func() {
		defer close(w.done)
		for p := range w.queue {
			time.Sleep(time.Until(p.due))
			if _, err := dst.Write(p.data); err != nil {
				return
			}
		}
	}()
	return w
}

func (w *delayWriter) Write(p []byte) (int, error) {
	select {
	case w.queue <- delayedWrite{time.Now().Add(w.delay), bytes.Clone(p)}:
		return len(p), nil
	case <-w.done:
		return 0, io.ErrClosedPipe
	}
}

func (w *delayWriter) drain() {
	close(w.queue)
	<-w.done
}

// A delay per write, rather than propagation delay, would turn the fixture
// itself into the throughput bottleneck. Use virtual time, not host scheduling.
func TestRelayDelayPipelinesWrites(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var dst bytes.Buffer
		start := time.Now()
		w := newDelayWriter(&dst, 10*time.Millisecond)
		p := []byte("a")
		if _, err := w.Write(p); err != nil {
			t.Fatal(err)
		}
		time.Sleep(2 * time.Millisecond)
		p[0] = 'b'
		if _, err := w.Write(p); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if dst.Len() != 0 {
			t.Fatal("forwarded before the propagation delay")
		}
		w.drain()
		if dst.String() != "ab" || time.Since(start) != 12*time.Millisecond {
			t.Fatalf("got %q after %s, want ab after 12ms", dst.String(), time.Since(start))
		}
	})
}
