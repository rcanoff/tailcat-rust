package interop

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// failedCase stands in for a case that has already failed and records its log.
type failedCase struct {
	testing.TB
	cleanups []func()
	log      strings.Builder
}

func (f *failedCase) Failed() bool      { return true }
func (f *failedCase) Cleanup(fn func()) { f.cleanups = append(f.cleanups, fn) }
func (f *failedCase) Logf(format string, args ...any) {
	fmt.Fprintf(&f.log, format+"\n", args...)
}

// One peer exits early while the other still waits for it. The log must explain
// both, and must not repeat stderr that is not a progress line.
func TestFailedCaseReportsBothPeers(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f := &failedCase{TB: t}
	// The shell runs its input as a script.
	server := startPeer(f, ctx, "sh", "Rust", "server", `{
echo '# start 0'
echo 'Error: secret'
echo '# secret 1'
echo '# registered secret'
echo '# registered 2 secret'
echo 'secret # registered 2'
echo '# registered 99999999999999999999999999999999'
printf '# regis'; printf 'tered 12\n'
printf '# listening 13'
} >&2
exit 3`)
	client := startPeer(f, ctx, "sh", "Rust", "client", `echo '# start 0' >&2
echo '# connected 34' >&2
echo waiting
read reply`)
	if server.out.Scan() {
		t.Fatal("the server did not exit early")
	}
	client.line(t)

	cancel()
	for _, cleanup := range slices.Backward(f.cleanups) {
		cleanup()
	}
	want := `Rust client: signal: killed (context canceled); progress in ms: start 0, connected 34
Rust server: exit status 3; progress in ms: start 0, registered 12
`
	if got := f.log.String(); got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
}
