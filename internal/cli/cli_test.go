package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestWritePIDWritesPlainPID(t *testing.T) {
	path := filepath.Join(t.TempDir(), "run", "firewall.pid")
	if err := writePID(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		t.Fatalf("PID file isn't a plain integer: %q (%v)", data, err)
	}
	if pid != os.Getpid() {
		t.Fatalf("got PID %d, want %d", pid, os.Getpid())
	}
}
