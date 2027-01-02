//go:build darwin || (linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x))

// Package prompt reads one secret from a terminal without showing it.
//
// Invariants of ReadSecret and of the login flow in internal/cli that uses it:
//
//   - L1. A key is read from a terminal only with echo off. Nothing typed before
//     echo was off is accepted, and the request for the key is written only by
//     PrintHiddenPrompt, under the guard's mutex, in the state hidden with ECHO
//     confirmed clear at that moment. If the state cannot be read, set or
//     confirmed, ReadSecret returns an error and reads nothing. A line is used
//     only if echo is still confirmed off when it arrives. There is no fallback
//     to a visible read.
//   - L2. A restore is attempted on every way out that the process can react to:
//     normal return, read error, SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP, and a
//     SIGCONT that the watcher handles in hidden. One guard with one mutex does
//     every restore, and the same mutex decides whether the request may be
//     written and whether a line may be used. A restore that fails ends in
//     restore_failed, with one warning that names stty sane and nothing saved. An
//     ending signal that the watcher received decides the exit code, whoever ran
//     the restore. Without one, a failed restore exits 1.
//     Not covered: a SIGCONT that loses the race with a line that is already
//     waiting, bytes typed before echo was off, SIGKILL, a SIGSTOP that is never
//     continued, and every signal that is not named here.
//   - L3. Nothing pasted is ever written: not to standard output, not to standard
//     error, not to a file other than the profile, not into a URL, not into an
//     error. That holds for the raw paste and for the cleaned one. No text of the
//     API's answer is written either.
//   - L4. The interactive flow saves a key only for an endpoint that passed the
//     base URL rule before anything was shown, and only after the API at that
//     endpoint gave an owner answer or a mint-only answer. The checked endpoint
//     and the saved endpoint are compared under the file lock.
//   - L5. The only URL that the CLI hands to a browser is one compile-time
//     constant, and only when the endpoint is the default API and a terminal was
//     proven.
//   - L6. The login paths that are not interactive behave as before, byte for
//     byte on standard output and in their exit codes. They never read a visible
//     terminal.
package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/kaizen-ai-systems/kai-cli/internal/output"
)

// ReadSecret turns echo off on the terminal in, discards what was typed before
// that, writes intro and label to w, reads one line, and restores the terminal
// on every way out. It returns an error and reads nothing when echo cannot be
// turned off, and it returns no line when the terminal changed under the read.
//
// While it runs it owns SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP and SIGCONT,
// and it ends the process on them. A terminal read cannot be cancelled, and main
// restores the default action after its first SIGINT, so a second one would
// otherwise kill the process with echo off.
func ReadSecret(ctx context.Context, in *os.File, w io.Writer, intro, label string) (string, error) {
	return readSecret(ctx, system{
		terminal: tty{in},
		notify: func(c chan<- os.Signal) {
			signal.Notify(c, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP, syscall.SIGCONT)
		},
		stop: signal.Stop,
		exit: os.Exit,
	}, w, intro+label)
}

// IsTerminal reports whether f has a terminal state. A character device such as
// /dev/null has none.
func IsTerminal(f *os.File) bool {
	_, err := tty{f}.get()
	return err == nil
}

// system is what ReadSecret needs from the operating system.
type system struct {
	terminal terminal
	notify   func(chan<- os.Signal)
	stop     func(chan<- os.Signal) // after it returns, nothing is sent
	exit     func(int)
}

type terminal interface {
	io.Reader
	get() (syscall.Termios, error)
	// hide and restore also discard the input that nobody has read yet.
	hide(syscall.Termios) error
	restore(syscall.Termios) error
}

func readSecret(ctx context.Context, sys system, w io.Writer, text string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	saved, err := sys.terminal.get()
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrNotTerminal, err)
	}
	g := &guard{terminal: sys.terminal, w: w, saved: saved}
	// Room for more values than there are kinds of signal. Signals of one kind
	// can still be merged before they get here, so nothing depends on a count.
	signals := make(chan os.Signal, 8)
	sys.notify(signals)
	ended := make(chan bool, 1)
	go func() { ended <- g.watch(signals, sys.exit) }()

	line, err := g.read(ctx, text)
	if _, restoreErr := g.finish(); restoreErr != nil {
		err = restoreErr
	}
	sys.stop(signals)
	close(signals) // the watcher still acts on what is in the channel
	if <-ended {
		// Only a test gets here: exit does not return.
		return "", ErrInterrupted
	}
	if err != nil {
		return "", err
	}
	return line, nil
}

type state int

// A state is only ever passed in the direction of this list:
//
//	idle    hide                               hidden
//	idle    finish (nothing changed, no call)  restored
//	idle    hide failed, restoreLocked ok      restored
//	idle    hide failed, restoreLocked failed  restore_failed
//	hidden  finish, restoreLocked ok           restored
//	hidden  finish, restoreLocked failed       restore_failed
const (
	idle          state = iota // the saved state was read, and nothing was changed
	hidden                     // echo was turned off here and confirmed
	restored                   // final: no line is accepted and no request is written
	restoreFailed              // final, with the same refusals. Echo may still be off
)

// guard owns the terminal while a key is read. The reader and the signal watcher
// touch the terminal and w only through hide, PrintHiddenPrompt, accept and
// finish, each of which holds mu from its first check to its end.
type guard struct {
	terminal terminal
	w        io.Writer
	saved    syscall.Termios

	mu    sync.Mutex
	state state
}

// read is the reader's part between the start of the watcher and finish.
func (g *guard) read(ctx context.Context, text string) (string, error) {
	if err := g.hide(); err != nil {
		return "", err
	}
	// An interrupt just before the watcher started has reached main alone.
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := g.PrintHiddenPrompt(g.w, text); err != nil {
		return "", err
	}
	line, readErr := readLine(g.terminal)
	line, err := g.accept(line)
	if err != nil {
		return "", err
	}
	if readErr != nil {
		return "", readErr
	}
	return line, nil
}

// readLine takes one byte at a time, so it never reads past the line. A line
// that no newline ends is not a line.
func readLine(r io.Reader) (string, error) {
	var line []byte
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		if n == 1 && b[0] == '\n' {
			return string(line), nil
		}
		line = append(line, b[:n]...)
		if err != nil {
			return "", err
		}
	}
}

// hide turns echo off and confirms it.
func (g *guard) hide() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != idle {
		return ErrInterrupted
	}
	off := g.saved
	off.Lflag &^= syscall.ECHO
	off.Lflag |= syscall.ICANON | syscall.ISIG
	err := g.terminal.hide(off)
	if err == nil {
		err = g.confirmLocked()
	}
	if err == nil {
		g.state = hidden
		return nil
	}
	if restoreErr := g.restoreLocked(); restoreErr != nil {
		g.warnLocked(restoreErr)
		return restoreErr
	}
	return fmt.Errorf("%w: %v", ErrEcho, err) // not ErrTerminalChanged: nothing was asked for
}

// PrintHiddenPrompt writes the request for the key. A restore is either complete
// before the check, and then nothing is written, or it starts after the flush.
func (g *guard) PrintHiddenPrompt(w io.Writer, text string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != hidden {
		return ErrInterrupted
	}
	if err := g.confirmLocked(); err != nil {
		return err
	}
	if _, err := io.WriteString(w, text); err != nil {
		return err
	}
	if f, ok := w.(interface{ Flush() error }); ok {
		return f.Flush()
	}
	return nil
}

// accept decides whether a line that arrived may be used.
func (g *guard) accept(line string) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.state != hidden {
		return "", ErrInterrupted
	}
	if err := g.confirmLocked(); err != nil {
		return "", err
	}
	return line, nil
}

// finish ends the guard's work. done is false when an earlier call, or a failed
// hide, has done it. An error means that this call could not restore the
// terminal, and the warning is written.
func (g *guard) finish() (done bool, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.finishLocked()
}

func (g *guard) finishLocked() (done bool, err error) {
	switch g.state {
	case idle:
		g.state = restored
		return true, nil
	case hidden:
		err := g.restoreLocked()
		io.WriteString(g.w, "\n") // the one that was typed was not shown
		if err != nil {
			g.warnLocked(err)
		}
		return err == nil, err
	}
	return false, nil
}

// confirmLocked reads the terminal state again and requires that echo is off. A
// state that cannot be read counts as changed.
func (g *guard) confirmLocked() error {
	now, err := g.terminal.get()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrTerminalChanged, err)
	}
	if now.Lflag&syscall.ECHO != 0 {
		return ErrTerminalChanged
	}
	return nil
}

// restoreLocked is the only code that writes the saved state back, and the only
// code that sets a final state once the terminal may have been changed.
func (g *guard) restoreLocked() error {
	var err error
	for range 8 {
		if err = g.terminal.restore(g.saved); !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		g.state = restoreFailed
		return fmt.Errorf("%w: %w", ErrNotRestored, err)
	}
	g.state = restored
	return nil
}

// warnLocked follows the one step into restore_failed. It runs under the same
// lock as that step, so an exit on the other goroutine cannot come between.
func (g *guard) warnLocked(err error) {
	fmt.Fprintf(g.w, "Warning: kai could not restore the terminal (%s). If it does not show what you type, run: stty sane   (or: reset)\n", output.ErrnoName(err))
}

// watch acts on every value that it receives, in every state, until the channel
// is closed and empty. It reports whether a signal ended the process.
func (g *guard) watch(signals <-chan os.Signal, exit func(int)) (ended bool) {
	for sig := range signals {
		if code := g.signaled(sig); code != 0 {
			exit(code)
			return true
		}
	}
	return false
}

// signaled does the watcher's finish for one signal and returns the exit code,
// or 0 when the process goes on.
func (g *guard) signaled(sig os.Signal) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if sig == syscall.SIGCONT && g.state != hidden {
		return 0
	}
	g.finishLocked()
	switch sig {
	case syscall.SIGQUIT:
		return 131 // Ctrl-\. The runtime's own answer is a dump of every goroutine
	case syscall.SIGTERM:
		return 143
	case syscall.SIGHUP:
		return 129
	case syscall.SIGTSTP:
		// A process that stopped here would leave the shell without echo.
		io.WriteString(g.w, "kai login was interrupted. Nothing was saved.\n")
	case syscall.SIGCONT:
		// Nobody knows what was typed with echo on during the stop.
		io.WriteString(g.w, "kai login was stopped and continued while it was reading the key. Nothing was saved. Run the same command again.\n")
		return 1
	}
	return 130 // SIGINT and SIGTSTP
}
