//go:build !darwin && !(linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x))

package prompt

import (
	"context"
	"io"
	"os"
)

func IsTerminal(*os.File) bool { return false }

func ReadSecret(context.Context, *os.File, io.Writer, string, string) (string, error) {
	return "", ErrNotTerminal
}
