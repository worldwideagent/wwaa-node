package node

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// CheckFolder must agree with the system at the exact length.
func TestTheLongestDataFolder(t *testing.T) {
	root, err := os.MkdirTemp("", "len")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	last := ""
	for n := 1; n < 120; n++ {
		dir := filepath.Join(root, strings.Repeat("d", n))
		if CheckFolder(dir) != nil {
			break
		}
		last = dir
	}
	for dir, works := range map[string]bool{last: true, last + "d": false} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		l, err := net.Listen("unix", filepath.Join(dir, "control.sock"))
		if (err == nil) != works {
			t.Fatalf("a socket path of %d bytes: %v", len(dir)+len("/control.sock"), err)
		}
		if err == nil {
			_ = l.Close()
		}
	}
}
