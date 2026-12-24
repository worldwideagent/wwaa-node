//go:build unix

package node

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// ErrInUse says that another process has the data folder.
var ErrInUse = errors.New("another wwaa-node process is using this data folder; it may be starting or stopping")

// CheckFolder refuses a data folder whose control socket the system could not open. It allows a socket only a short path:
// 107 bytes on Linux and 103 on macOS.
func CheckFolder(dir string) error {
	most := len(syscall.RawSockaddrUnix{}.Path) - 1
	if long := len(filepath.Join(dir, "control.sock")) - most; long > 0 {
		return fmt.Errorf("the path of the data folder is %d bytes too long: this system allows %d for the control socket in it; choose a folder with a shorter path", long, most)
	}
	return nil
}

// lock keeps the data folder for one process, because two would write over each other's store. The system ends the lock
// together with the process, so nothing is left behind after a power cut.
func lock(dir string) (*os.File, error) {
	f, err := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("the data folder cannot be locked: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrInUse
		}
		return nil, fmt.Errorf("the data folder cannot be locked: %w", err)
	}
	return f, nil
}
