//go:build linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x)

package prompt

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// unlockPTY makes the other side of a new pseudo-terminal usable and names it.
func unlockPTY(master *os.File) (string, error) {
	var number, locked int32
	if err := ioctl(master.Fd(), syscall.TIOCSPTLCK, unsafe.Pointer(&locked)); err != nil {
		return "", err
	}
	if err := ioctl(master.Fd(), syscall.TIOCGPTN, unsafe.Pointer(&number)); err != nil {
		return "", err
	}
	return fmt.Sprintf("/dev/pts/%d", number), nil
}
