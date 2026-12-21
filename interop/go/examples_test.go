package interop

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Exercise the actual example binaries, including the out-of-band public key
// and invitation exchange. The PSK-bearing file must never reach test output.
func TestExamples(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := exec.CommandContext(t.Context(), "cargo", "build", "--locked", "--examples", "--target-dir", "target/interop")
	build.Dir = root
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building examples: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	f := localRelay(t)
	data, err := json.Marshal(f.region)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "region.json"), data, 0600); err != nil {
		t.Fatal(err)
	}
	launch := func(role string) (*exec.Cmd, *bufio.Scanner, io.WriteCloser) {
		cmd := exec.CommandContext(ctx, filepath.Join(root, "target/interop/debug/examples", role), "region.json")
		cmd.Dir = dir
		pipe, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		})
		output := bufio.NewScanner(stdout)
		if !output.Scan() {
			t.Fatalf("%s did not reach pairing", role)
		}
		return cmd, output, pipe
	}
	client, out, in := launch("client")
	server, reply, _ := launch("server")
	if info, err := os.Stat(filepath.Join(dir, "invitation.tc")); err != nil || info.Mode().Perm()&0077 != 0 {
		t.Fatal("invitation is not private")
	}
	if _, err := fmt.Fprintln(in); err != nil {
		t.Fatal(err)
	}
	for cmd, log := range map[*exec.Cmd]*bufio.Scanner{client: out, server: reply} {
		if !log.Scan() || !strings.Contains(log.Text(), "verified 5 request bytes and 5 response bytes; path=relay") || log.Scan() || log.Err() != nil {
			t.Fatal("example did not verify both messages over DERP")
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	if f.data.Load() == 0 {
		t.Fatal("examples did not use the test relay")
	}
	t.Log("transport_10: client and server verified 5+5 bytes over loopback DERP, both exited cleanly")
}
