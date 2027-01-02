//go:build darwin || (linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x))

package prompt

import (
	"os"
	"syscall"
	"unsafe"
)

// tty is a terminal of the operating system.
type tty struct{ *os.File }

func (t tty) get() (state syscall.Termios, err error) {
	err = ioctl(t.Fd(), getState, unsafe.Pointer(&state))
	return state, err
}

func (t tty) hide(state syscall.Termios) error {
	return ioctl(t.Fd(), setState, unsafe.Pointer(&state))
}

// restore discards the rest of a paste, which would otherwise go to the shell
// and be shown there or run as a command.
func (t tty) restore(state syscall.Termios) error {
	return ioctl(t.Fd(), setState, unsafe.Pointer(&state))
}

func ioctl(fd, request uintptr, arg unsafe.Pointer) error {
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, request, uintptr(arg)); errno != 0 {
		return errno
	}
	return nil
}
