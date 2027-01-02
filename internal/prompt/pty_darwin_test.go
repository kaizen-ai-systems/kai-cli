package prompt

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// unlockPTY makes the other side of a new pseudo-terminal usable and names it.
func unlockPTY(master *os.File) (string, error) {
	var name [128]byte
	for _, request := range []uintptr{syscall.TIOCPTYGRANT, syscall.TIOCPTYUNLK, syscall.TIOCPTYGNAME} {
		if err := ioctl(master.Fd(), request, unsafe.Pointer(&name)); err != nil {
			return "", err
		}
	}
	return string(name[:bytes.IndexByte(name[:], 0)]), nil
}
