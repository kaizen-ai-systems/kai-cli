//go:build darwin || (linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x))

package prompt

import (
	"context"
	"errors"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	request   = "Paste it.\nAPI key: "
	stopped   = "kai login was stopped and continued while it was reading the key. Nothing was saved. Run the same command again.\n"
	suspended = "kai login was interrupted. Nothing was saved.\n"
	warning   = "Warning: kai could not restore the terminal (EIO). If it does not show what you type, run: stty sane   (or: reset)\n"
)

// Only a system whose terminal requests were checked gets a prompt. Every other
// one, also of another compiler than gc, gets prompt_unsupported.go.
func TestSystemsWithAPrompt(t *testing.T) {
	checked := "darwin/amd64 darwin/arm64 linux/386 linux/amd64 linux/arm linux/arm64 linux/loong64 linux/riscv64 linux/s390x"
	for _, goos := range []string{"darwin", "linux", "windows", "freebsd", "aix"} {
		for _, goarch := range strings.Fields("386 alpha amd64 arm arm64 armbe hppa loong64 m68k mips mipsle mips64 mips64le mips64p32 ppc ppc64 ppc64le riscv riscv64 s390 s390x sh sparc sparc64 wasm") {
			if goos == "darwin" && goarch != "amd64" && goarch != "arm64" {
				continue
			}
			target := build.Context{GOOS: goos, GOARCH: goarch, Compiler: "gccgo"}
			supported := slices.Contains(strings.Fields(checked), goos+"/"+goarch)
			for name, want := range map[string]bool{
				"prompt.go": supported, "term.go": supported, "prompt_unsupported.go": !supported,
				"term_linux.go": supported && goos == "linux", "term_darwin.go": goos == "darwin",
			} {
				if got, err := target.MatchFile(".", name); err != nil || got != want {
					t.Errorf("%s/%s has %s: %t %v", goos, goarch, name, got, err)
				}
			}
		}
	}
}

// fake is the terminal, the signal registration, the writer and the exit of one
// ReadSecret. It records every call in one list.
type fake struct {
	mu     sync.Mutex
	events []string
	echo   bool
	text   strings.Builder // what was written
	exits  []int

	input   chan string // lines for the reader. A closed channel is the end of input
	line    string
	signals chan<- os.Signal

	hideErr, readErr error
	getErrs          []error // by call
	restoreErrs      []error // by call
	keepEcho         bool
	onRead, onFlush  func()
	onStop, onExit   func()
}

func newFake() *fake { return &fake{echo: true, input: make(chan string, 4)} }

func (f *fake) record(event string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, event)
}

func (f *fake) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.events)
}

func (f *fake) count(event string) (n int) {
	for _, e := range f.recorded() {
		if e == event {
			n++
		}
	}
	return n
}

func (f *fake) written() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.text.String()
}

func (f *fake) setEcho(on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.echo = on
}

func call(errs *[]error) error {
	if len(*errs) == 0 {
		return nil
	}
	err := (*errs)[0]
	*errs = (*errs)[1:]
	return err
}

func (f *fake) get() (state syscall.Termios, err error) {
	f.record("get")
	f.mu.Lock()
	defer f.mu.Unlock()
	state.Lflag = syscall.ICANON | syscall.ISIG
	if f.echo {
		state.Lflag |= syscall.ECHO
	}
	return state, call(&f.getErrs)
}

func (f *fake) hide(state syscall.Termios) error {
	if state.Lflag&syscall.ECHO != 0 || state.Lflag&syscall.ICANON == 0 || state.Lflag&syscall.ISIG == 0 {
		f.record("hide with wrong flags")
	}
	f.record("hide")
	if f.hideErr == nil {
		f.setEcho(f.keepEcho)
	}
	return f.hideErr
}

func (f *fake) restore(state syscall.Termios) error {
	f.record("restore")
	f.mu.Lock()
	defer f.mu.Unlock()
	err := call(&f.restoreErrs)
	if err == nil {
		f.echo = state.Lflag&syscall.ECHO != 0
	}
	return err
}

func (f *fake) Read(p []byte) (int, error) {
	if f.line == "" {
		f.record("read")
		if f.onRead != nil {
			f.onRead()
		}
		if f.readErr != nil {
			return 0, f.readErr
		}
		line, ok := <-f.input
		if !ok {
			return 0, io.EOF
		}
		f.line = line
	}
	n := copy(p, f.line)
	f.line = f.line[n:]
	return n, nil
}

func (f *fake) Write(p []byte) (int, error) {
	event := "write " + string(p)
	f.mu.Lock()
	if f.echo && strings.Contains(string(p), "Paste") {
		event = "request shown with echo on"
	}
	f.text.Write(p)
	f.mu.Unlock()
	f.record(event)
	return len(p), nil
}

func (f *fake) Flush() error {
	f.record("flush")
	if f.onFlush != nil {
		f.onFlush()
	}
	return nil
}

func (f *fake) system() system {
	return system{
		terminal: f,
		notify:   func(c chan<- os.Signal) { f.signals = c; f.record("notify") },
		stop: func(chan<- os.Signal) {
			f.record("stop")
			if f.onStop != nil {
				f.onStop()
			}
		},
		exit: func(code int) {
			f.mu.Lock()
			f.exits = append(f.exits, code)
			f.mu.Unlock()
			if f.onExit != nil {
				f.onExit()
			}
		},
	}
}

// send gives the channel one value without blocking, as signal.Notify does.
func (f *fake) send(sigs ...syscall.Signal) {
	for _, sig := range sigs {
		select {
		case f.signals <- sig:
		default:
		}
	}
}

// run fails the test instead of hanging when ReadSecret does not return.
func (f *fake) run(t *testing.T, ctx context.Context) (string, error) {
	t.Helper()
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		line, err := readSecret(ctx, f.system(), f, request)
		done <- result{line, err}
	}()
	select {
	case r := <-done:
		if r.err != nil && r.line != "" {
			t.Fatalf("returned %q with %v", r.line, r.err)
		}
		return r.line, r.err
	case <-time.After(10 * time.Second):
		t.Fatalf("still running after %q", f.recorded())
		return "", nil
	}
}

func (f *fake) wantExits(t *testing.T, want ...int) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Equal(f.exits, want) {
		t.Fatalf("exit codes %v, want %v", f.exits, want)
	}
}

func (f *fake) wantEvents(t *testing.T, want ...string) {
	t.Helper()
	if got := f.recorded(); !slices.Equal(got, want) {
		t.Fatalf("events\n%q\nwant\n%q", got, want)
	}
}

func TestReadSecretOrder(t *testing.T) {
	f := newFake()
	f.input <- "the key\r\n"
	var notified chan<- os.Signal
	f.onStop = func() { notified = f.signals }
	line, err := f.run(t, t.Context())
	if err != nil || line != "the key\r" {
		t.Fatalf("%q %v", line, err)
	}
	f.wantEvents(t, "get", "notify", "hide", "get", "get", "write "+request, "flush", "read", "get", "restore", "write \n", "stop")
	f.wantExits(t)
	// The registration was given back, and the closed channel has ended the
	// watcher: readSecret returns only after it.
	defer func() {
		if recover() == nil {
			t.Fatal("the signal channel is still open")
		}
	}()
	notified <- syscall.SIGINT
}

func TestReadSecretStopsBeforeReading(t *testing.T) {
	t.Run("no terminal state", func(t *testing.T) {
		f := newFake()
		f.getErrs = []error{syscall.ENOTTY}
		if _, err := f.run(t, t.Context()); !errors.Is(err, ErrNotTerminal) || !errors.Is(err, syscall.ENOTTY) {
			t.Fatal(err)
		}
		f.wantEvents(t, "get")
	})
	t.Run("cancelled before", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		f := newFake()
		if _, err := f.run(t, ctx); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		f.wantEvents(t)
	})
	// The four ways a failed hide can end. Only a failed restore warns.
	for _, tc := range []struct {
		name  string
		setup func(*fake)
		want  []string
		is    error
	}{
		{"set fails", func(f *fake) { f.hideErr = syscall.EIO }, []string{"get", "notify", "hide", "restore", "stop"}, ErrEcho},
		{"read-back fails", func(f *fake) { f.getErrs = []error{nil, syscall.EIO} }, []string{"get", "notify", "hide", "get", "restore", "stop"}, ErrEcho},
		{"echo still on", func(f *fake) { f.keepEcho = true }, []string{"get", "notify", "hide", "get", "restore", "stop"}, ErrEcho},
		{"read-back and restore fail", func(f *fake) {
			f.getErrs = []error{nil, syscall.EIO}
			f.restoreErrs = []error{syscall.EIO}
		}, []string{"get", "notify", "hide", "get", "restore", "write " + warning, "stop"}, ErrNotRestored},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			_, err := f.run(t, t.Context())
			if !errors.Is(err, tc.is) || errors.Is(err, ErrTerminalChanged) {
				t.Fatal(err)
			}
			f.wantEvents(t, tc.want...)
			f.wantExits(t)
		})
	}
}

func hiddenGuard(t *testing.T, f *fake) *guard {
	t.Helper()
	saved, _ := f.get()
	g := &guard{terminal: f, w: f, saved: saved}
	if err := g.hide(); err != nil || g.state != hidden {
		t.Fatalf("hide: %v, state %d", err, g.state)
	}
	return g
}

func TestGuardStates(t *testing.T) {
	refused := func(t *testing.T, f *fake, g *guard, final state) {
		t.Helper()
		before, text := f.recorded(), f.written()
		if line, err := g.accept("line"); line != "" || !errors.Is(err, ErrInterrupted) {
			t.Errorf("accept: %q %v", line, err)
		}
		if err := g.PrintHiddenPrompt(f, request); !errors.Is(err, ErrInterrupted) {
			t.Errorf("print: %v", err)
		}
		if err := g.hide(); !errors.Is(err, ErrInterrupted) {
			t.Errorf("hide: %v", err)
		}
		if done, err := g.finish(); done || err != nil {
			t.Errorf("finish: %t %v", done, err)
		}
		if g.signaled(syscall.SIGCONT) != 0 {
			t.Error("a continue ended the process")
		}
		if g.state != final || !slices.Equal(f.recorded(), before) || f.written() != text {
			t.Fatalf("state %d, new calls %q", g.state, f.recorded()[len(before):])
		}
	}
	t.Run("finish in idle", func(t *testing.T) {
		f := newFake()
		g := &guard{terminal: f, w: f}
		if done, err := g.finish(); !done || err != nil {
			t.Fatal(done, err)
		}
		f.wantEvents(t)
		refused(t, f, g, restored)
	})
	t.Run("nothing but hide in idle", func(t *testing.T) {
		f := newFake()
		g := &guard{terminal: f, w: f}
		if _, err := g.accept("line"); !errors.Is(err, ErrInterrupted) {
			t.Fatal(err)
		}
		if err := g.PrintHiddenPrompt(f, request); !errors.Is(err, ErrInterrupted) {
			t.Fatal(err)
		}
		if g.signaled(syscall.SIGCONT) != 0 || g.state != idle {
			t.Fatal("a continue changed the state")
		}
		f.wantEvents(t)
	})
	t.Run("restored", func(t *testing.T) {
		f := newFake()
		g := hiddenGuard(t, f)
		if err := g.hide(); !errors.Is(err, ErrInterrupted) || f.count("hide") != 1 {
			t.Fatal("hidden twice")
		}
		if done, err := g.finish(); !done || err != nil {
			t.Fatal(done, err)
		}
		refused(t, f, g, restored)
	})
	t.Run("restore failed", func(t *testing.T) {
		f := newFake()
		g := hiddenGuard(t, f)
		f.restoreErrs = []error{syscall.EIO}
		if done, err := g.finish(); done || !errors.Is(err, ErrNotRestored) || !errors.Is(err, syscall.EIO) {
			t.Fatal(done, err)
		}
		if f.written() != "\n"+warning {
			t.Fatalf("wrote %q", f.written())
		}
		refused(t, f, g, restoreFailed)
	})
	t.Run("hide and restore failed", func(t *testing.T) {
		f := newFake()
		f.getErrs, f.restoreErrs = []error{syscall.EIO}, []error{syscall.EIO}
		g := &guard{terminal: f, w: f}
		if err := g.hide(); !errors.Is(err, ErrNotRestored) || f.written() != warning {
			t.Fatalf("%v, wrote %q", err, f.written())
		}
		refused(t, f, g, restoreFailed)
	})
	for tries, want := range map[int]state{7: restored, 8: restoreFailed} {
		f := newFake()
		g := hiddenGuard(t, f)
		for range tries {
			f.restoreErrs = append(f.restoreErrs, syscall.EINTR)
		}
		g.finish()
		if g.state != want || f.count("restore") != 8 {
			t.Errorf("EINTR %d times: state %d after %d calls", tries, g.state, f.count("restore"))
		}
	}
}

func TestAcceptNeedsEchoOff(t *testing.T) {
	for name, change := range map[string]func(*fake){
		"echo on":        func(f *fake) { f.setEcho(true) },
		"no state again": func(f *fake) { f.mu.Lock(); f.getErrs = []error{syscall.EIO}; f.mu.Unlock() },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.onRead = func() { change(f); f.input <- "canary\n" }
			line, err := f.run(t, t.Context())
			if line != "" || !errors.Is(err, ErrTerminalChanged) || strings.Contains(err.Error(), "canary") {
				t.Fatalf("%q %v", line, err)
			}
			if f.count("restore") != 1 || f.written() != request+"\n" {
				t.Fatalf("%q", f.recorded())
			}
			f.wantExits(t)
		})
		t.Run(name+" before the request", func(t *testing.T) {
			f := newFake()
			g := hiddenGuard(t, f)
			change(f)
			if err := g.PrintHiddenPrompt(f, request); !errors.Is(err, ErrTerminalChanged) || f.written() != "" {
				t.Fatalf("%v, wrote %q", err, f.written())
			}
		})
	}
}

func TestReadErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		input string
		err   error
		want  error
	}{
		"end of input":     {"", nil, io.EOF},
		"no newline":       {"kz_partial", nil, io.EOF},
		"terminal is gone": {"", syscall.EIO, syscall.EIO},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			f.readErr = tc.err
			if tc.input != "" {
				f.input <- tc.input
			}
			close(f.input)
			if _, err := f.run(t, t.Context()); !errors.Is(err, tc.want) || strings.Contains(err.Error(), "partial") {
				t.Fatal(err)
			}
			if f.count("restore") != 1 {
				t.Fatalf("%q", f.recorded())
			}
		})
	}
}

var endings = []struct {
	sig     syscall.Signal
	code    int
	message string
}{
	{syscall.SIGINT, 130, ""},
	{syscall.SIGQUIT, 131, ""},
	{syscall.SIGTERM, 143, ""},
	{syscall.SIGHUP, 129, ""},
	{syscall.SIGTSTP, 130, suspended},
	{syscall.SIGCONT, 1, stopped},
}

// The signal comes while the read is blocked. The line that arrives afterwards
// is not used.
func TestSignalsWhileReading(t *testing.T) {
	for _, tc := range endings {
		for _, failure := range []error{nil, syscall.EIO} {
			f := newFake()
			want := request + "\n" + tc.message
			if failure != nil {
				f.restoreErrs = []error{failure}
				want = request + "\n" + warning + tc.message
			}
			f.onRead = func() { f.send(tc.sig) }
			f.onExit = func() { f.input <- "canary\n" }
			if _, err := f.run(t, t.Context()); !errors.Is(err, ErrInterrupted) {
				t.Fatalf("%v: %v", tc.sig, err)
			}
			f.wantExits(t, tc.code)
			if f.written() != want || f.count("restore") != 1 {
				t.Fatalf("%v: wrote %q, want %q", tc.sig, f.written(), want)
			}
		}
	}
}

// A signal can reach the channel after the reader has finished. onStop runs
// after finish and before the channel is closed.
func TestSignalsDuringTeardown(t *testing.T) {
	for _, failure := range []error{nil, syscall.EIO} {
		for _, tc := range append(slices.Clone(endings), endings[0]) {
			f := newFake()
			f.input <- "canary\n"
			f.onStop = func() { f.send(tc.sig) }
			wantErr, exits, want := ErrInterrupted, []int{tc.code}, request+"\n"
			if failure != nil {
				f.restoreErrs = []error{failure}
				want += warning
			}
			if tc.sig == syscall.SIGCONT { // changes nothing in a final state
				exits, wantErr = nil, nil
				if failure != nil {
					wantErr = ErrNotRestored
				}
			} else {
				want += tc.message
			}
			line, err := f.run(t, t.Context())
			if !errors.Is(err, wantErr) || (line != "") != (wantErr == nil) {
				t.Fatalf("%v: %q %v", tc.sig, line, err)
			}
			f.wantExits(t, exits...)
			if f.count("restore") != 1 || f.written() != want {
				t.Fatalf("%v: wrote %q, want %q", tc.sig, f.written(), want)
			}
			if events := f.recorded(); slices.Contains(events[slices.Index(events, "restore")+1:], "get") {
				t.Fatalf("%v: terminal call after the restore: %q", tc.sig, events)
			}
		}
	}
	f := newFake() // the reader's failed restore, and no signal
	f.input <- "canary\n"
	f.restoreErrs = []error{syscall.EIO}
	if _, err := f.run(t, t.Context()); !errors.Is(err, ErrNotRestored) || f.written() != request+"\n"+warning {
		t.Fatalf("%v, wrote %q", err, f.written())
	}
	f.wantExits(t)
}

// However many values arrive, the first one received ends the process.
func TestSignalBursts(t *testing.T) {
	repeat := func(n int) []syscall.Signal { return slices.Repeat([]syscall.Signal{syscall.SIGINT}, n) }
	for _, tc := range []struct {
		sigs []syscall.Signal
		code int
	}{
		{repeat(1), 130},
		{repeat(2), 130},
		{repeat(8), 130},
		{repeat(12), 130},
		{[]syscall.Signal{syscall.SIGTERM, syscall.SIGINT}, 143},
		{[]syscall.Signal{syscall.SIGINT, syscall.SIGTERM}, 130},
		{[]syscall.Signal{syscall.SIGQUIT, syscall.SIGINT}, 131},
	} {
		f := newFake()
		// Under the guard's lock, so that the watcher acts on none of them yet.
		f.onFlush = func() { f.send(tc.sigs...) }
		f.onExit = func() { f.input <- "canary\n" }
		if _, err := f.run(t, t.Context()); !errors.Is(err, ErrInterrupted) {
			t.Fatalf("%v: %v", tc.sigs, err)
		}
		f.wantExits(t, tc.code)
		if f.count("restore") != 1 {
			t.Fatalf("%v: %q", tc.sigs, f.recorded())
		}
	}
}

// hookContext runs hook at the read of the context between hide and the request.
type hookContext struct {
	context.Context
	hook  func()
	calls int
}

func (c *hookContext) Err() error {
	if c.calls++; c.calls == 2 {
		c.hook()
	}
	return c.Context.Err()
}

func TestRequestIsNeverShownWithEchoOn(t *testing.T) {
	t.Run("signal after hide", func(t *testing.T) {
		f := newFake()
		exited := make(chan struct{})
		f.onExit = func() { close(exited) }
		ctx := &hookContext{Context: t.Context(), hook: func() { f.send(syscall.SIGINT); <-exited }}
		if _, err := f.run(t, ctx); !errors.Is(err, ErrInterrupted) {
			t.Fatal(err)
		}
		f.wantEvents(t, "get", "notify", "hide", "get", "restore", "write \n", "stop")
		f.wantExits(t, 130)
	})
	t.Run("cancelled after hide", func(t *testing.T) {
		parent, cancel := context.WithCancel(t.Context())
		f := newFake()
		if _, err := f.run(t, &hookContext{Context: parent, hook: cancel}); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		f.wantEvents(t, "get", "notify", "hide", "get", "restore", "write \n", "stop")
	})
	t.Run("signal after the flush", func(t *testing.T) {
		f := newFake()
		f.onFlush = func() {
			f.send(syscall.SIGINT)
			time.Sleep(20 * time.Millisecond) // time for a watcher that does not wait for the lock
			f.record("print ends")
		}
		f.onExit = func() { f.input <- "canary\n" }
		if _, err := f.run(t, t.Context()); !errors.Is(err, ErrInterrupted) {
			t.Fatal(err)
		}
		events := f.recorded()
		if i := slices.Index(events, "print ends"); i < 0 || slices.Index(events, "restore") < i || events[i-2] != "write "+request {
			t.Fatalf("%q", events)
		}
	})
}

// The reader and the watcher race for the restore. Run it with -race.
func TestOneRestoreForAllCallers(t *testing.T) {
	for i := range 1000 {
		f := newFake()
		sent := make(chan struct{})
		f.onRead = func() {
			f.input <- "line\n"
			go func() { f.send(syscall.SIGTERM); close(sent) }()
		}
		f.onStop = func() { <-sent } // signal.Stop gives the same guarantee
		line, err := f.run(t, t.Context())
		if line != "" || !errors.Is(err, ErrInterrupted) {
			t.Fatalf("run %d: %q %v", i, line, err)
		}
		f.wantExits(t, 143)
		if f.count("restore") != 1 || f.count("request shown with echo on") != 0 {
			t.Fatalf("run %d: %q", i, f.recorded())
		}
	}
	f := newFake()
	g := hiddenGuard(t, f)
	var wg sync.WaitGroup
	var mu sync.Mutex
	finished := 0
	for range 50 {
		wg.Go(func() {
			if done, _ := g.finish(); done {
				mu.Lock()
				finished++
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if finished != 1 || f.count("restore") != 1 {
		t.Fatalf("%d callers finished, %d restores", finished, f.count("restore"))
	}
}

// restoreLocked is the single owner of the restore, and it alone sets
// restore_failed. The request is written in one function.
func TestSingleOwners(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "prompt.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	owners := map[string][]string{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				if sel, ok := n.Fun.(*ast.SelectorExpr); ok {
					if on, ok := sel.X.(*ast.SelectorExpr); ok && on.Sel.Name == "terminal" {
						owners["terminal."+sel.Sel.Name] = append(owners["terminal."+sel.Sel.Name], fn.Name.Name)
					}
				}
			case *ast.AssignStmt:
				if sel, ok := n.Lhs[0].(*ast.SelectorExpr); ok && sel.Sel.Name == "state" {
					value := n.Rhs[0].(*ast.Ident).Name
					owners[value] = append(owners[value], fn.Name.Name)
				}
			}
			return true
		})
	}
	for name, want := range map[string][]string{
		"terminal.restore": {"restoreLocked"},
		"terminal.hide":    {"hide"},
		"terminal.get":     {"readSecret", "confirmLocked"},
		"hidden":           {"hide"},
		"restored":         {"finishLocked", "restoreLocked"}, // in idle nothing was changed
		"restoreFailed":    {"restoreLocked"},
	} {
		if !slices.Equal(owners[name], want) {
			t.Errorf("%s is in %v, want %v", name, owners[name], want)
		}
	}
}
