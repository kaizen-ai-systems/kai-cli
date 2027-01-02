//go:build linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x)

package prompt

import "syscall"

const (
	getState = syscall.TCGETS
	// TCSETSF, the variant that discards unread input. Package syscall has no
	// name for it. The value is that of the generic Linux ABI, which the
	// architectures above have. Others differ: on MIPS the same number is TCSETAF,
	// which takes another structure and would write a wrong state, and on PowerPC
	// it is no request at all. An architecture that is not in the list has no
	// hidden prompt: prompt_unsupported.go.
	setState = 0x5404
)
