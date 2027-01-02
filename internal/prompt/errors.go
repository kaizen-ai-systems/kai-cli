package prompt

import "errors"

// What ReadSecret returns besides read errors and the error of its context. The
// caller writes the sentence for the user, except where a comment says that
// ReadSecret has written one.
var (
	ErrNotTerminal     = errors.New("the input is not a terminal")
	ErrEcho            = errors.New("echo could not be turned off")
	ErrTerminalChanged = errors.New("the terminal changed while the key was being read")

	// ErrNotRestored comes after the warning that names stty sane.
	ErrNotRestored = errors.New("the terminal could not be restored")
	// ErrInterrupted means that a signal is ending the process.
	ErrInterrupted = errors.New("interrupted while reading the key")
)
