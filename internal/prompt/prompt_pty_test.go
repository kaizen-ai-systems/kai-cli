//go:build darwin || (linux && (386 || amd64 || arm || arm64 || loong64 || riscv64 || s390x))

package prompt

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// These tests run the built program at a real terminal. Three processes take
// part: the test holds the master side, a leader (this test binary again) owns
// the terminal as its session, as a shell does, and kai is its foreground job.
// The leader stays until the test is done, because a terminal loses its state
// and its last output with its session.

const (
	leaderVariable = "KAI_TEST_PTY_LEADER" // the path of kai
	stderrVariable = "KAI_TEST_PTY_STDERR" // a file for its stderr, instead of the terminal
)

func TestMain(m *testing.M) {
	if kai := os.Getenv(leaderVariable); kai != "" {
		lead(kai)
		return
	}
	code := m.Run()
	if built.dir != "" {
		os.RemoveAll(built.dir)
	}
	os.Exit(code)
}

// lead starts kai with its stdout on file 5, reports what becomes of it on file
// 3, and ends when file 4 is closed.
func lead(kai string) {
	events, control, stdout := os.NewFile(3, "events"), os.NewFile(4, "control"), os.NewFile(5, "stdout")
	stderr := os.Stderr
	if name := os.Getenv(stderrVariable); name != "" {
		var err error
		if stderr, err = os.OpenFile(name, os.O_WRONLY, 0); err != nil {
			fmt.Fprintln(events, "error", err)
			return
		}
	}
	os.Unsetenv(leaderVariable)
	os.Unsetenv(stderrVariable)
	p, err := os.StartProcess(kai, append([]string{"kai"}, os.Args[1:]...), &os.ProcAttr{
		Files: []*os.File{os.Stdin, stdout, stderr},
		Sys:   &syscall.SysProcAttr{Foreground: true, Ctty: 0},
	})
	if err != nil {
		fmt.Fprintln(events, "error", err)
		return
	}
	fmt.Fprintln(events, "pid", p.Pid)
	go func() {
		for {
			var status syscall.WaitStatus
			_, err := syscall.Wait4(p.Pid, &status, syscall.WUNTRACED, nil)
			switch {
			case err == syscall.EINTR:
			case err != nil:
				return
			case status&0xff == 0x7f: // on macOS, Stopped leaves out SIGSTOP
				fmt.Fprintln(events, "stopped")
			case status.Signaled():
				fmt.Fprintln(events, "signal", int(status.Signal()))
			case status.Exited():
				fmt.Fprintln(events, "exit", status.ExitStatus())
			}
		}
	}()
	io.Copy(io.Discard, control)
	syscall.Kill(p.Pid, syscall.SIGKILL)
}

var built struct {
	once sync.Once
	dir  string
	path string
	err  error
}

// buildKai builds the program once for all cases.
func buildKai(t *testing.T) string {
	t.Helper()
	built.once.Do(func() {
		if built.dir, built.err = os.MkdirTemp("", "kai-pty-"); built.err != nil {
			return
		}
		built.path = filepath.Join(built.dir, "kai")
		if out, err := exec.Command("go", "build", "-o", built.path, "../../cmd/kai").CombinedOutput(); err != nil {
			built.err = fmt.Errorf("%w: %s", err, out)
		}
	})
	if built.err != nil {
		t.Fatal(built.err)
	}
	return built.path
}

func openPTY() (master, slave *os.File, err error) {
	open := func(name string) (*os.File, error) {
		fd, err := syscall.Open(name, syscall.O_RDWR|syscall.O_NOCTTY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", name, err)
		}
		return os.NewFile(uintptr(fd), name), nil
	}
	if master, err = open("/dev/ptmx"); err != nil {
		return nil, nil, err
	}
	name, err := unlockPTY(master)
	if err == nil {
		slave, err = open(name)
	}
	if err != nil {
		master.Close()
		return nil, nil, err
	}
	return master, slave, nil
}

const wait = 10 * time.Second

// mustHavePTY reports whether CI is set, also to nothing. Then a test that has no
// pseudo-terminal fails, so that it cannot pass by not running.
func mustHavePTY() bool {
	_, set := os.LookupEnv("CI")
	return set
}

func TestEmptyCINeedsATerminal(t *testing.T) {
	for _, value := range []string{"", "1"} {
		t.Setenv("CI", value)
		if !mustHavePTY() {
			t.Errorf("CI=%q counts as not set", value)
		}
	}
	os.Unsetenv("CI") // t.Setenv puts the old value back
	if mustHavePTY() {
		t.Error("CI counts as set")
	}
}

// session is one "kai login" at a terminal, with a fake API.
type session struct {
	t             *testing.T
	master, slave *os.File
	url, file     string   // of the API and of the profile file
	stdout        string   // the file that holds it
	args, env     []string // of kai. The environment is added to the one of start
	events        chan string
	pid           int

	mu     sync.Mutex
	screen strings.Builder
	keys   []string      // that the API received
	held   chan struct{} // when set, the API tells of a request here and does not answer
	grown  chan struct{} // the screen has more text
}

func newSession(t *testing.T) *session {
	t.Helper()
	master, slave, err := openPTY()
	if err != nil {
		if mustHavePTY() {
			t.Fatalf("no pseudo-terminal: %v", err)
		}
		t.Skipf("no pseudo-terminal: %v", err)
	}
	dir := t.TempDir()
	s := &session{
		t: t, master: master, slave: slave,
		file: filepath.Join(dir, "kai", "config.json"), stdout: filepath.Join(dir, "stdout"),
		events: make(chan string, 16), grown: make(chan struct{}, 1),
	}
	release := make(chan struct{})
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.keys = append(s.keys, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		held := s.held
		s.mu.Unlock()
		if held != nil {
			held <- struct{}{}
			<-release
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"sampleAvailable":false,"sources":[]}`)
	}))
	s.url = api.URL
	s.args = []string{"login", "--no-browser", "--base-url", s.url}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := master.Read(buf)
			s.mu.Lock()
			s.screen.Write(buf[:n])
			s.mu.Unlock()
			select {
			case s.grown <- struct{}{}:
			default:
			}
			if err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(release)
		api.Close()
		slave.Close()
		master.Close()
		if t.Failed() {
			t.Logf("the screen:\n%q", s.shown())
		}
	})
	return s
}

// start runs kai login. The leader ends before the terminal is closed.
func (s *session) start() {
	s.t.Helper()
	kai := buildKai(s.t)
	stdout, err := os.Create(s.stdout)
	if err != nil {
		s.t.Fatal(err)
	}
	defer stdout.Close()
	eventsOut, eventsIn, err := os.Pipe()
	if err != nil {
		s.t.Fatal(err)
	}
	controlOut, controlIn, err := os.Pipe()
	if err != nil {
		s.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	leader := exec.CommandContext(ctx, os.Args[0], s.args...)
	dir := filepath.Dir(filepath.Dir(s.file))
	leader.Env = append([]string{
		leaderVariable + "=" + kai, "HOME=" + dir, "XDG_CONFIG_HOME=" + dir,
		"GORACE=atexit_sleep_ms=0", // otherwise each leader takes a second to end under -race
	}, s.env...)
	leader.Stdin, leader.Stdout, leader.Stderr = s.slave, s.slave, s.slave
	leader.ExtraFiles = []*os.File{eventsIn, controlOut, stdout}
	leader.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := leader.Start(); err != nil {
		s.t.Fatal(err)
	}
	eventsIn.Close()
	controlOut.Close()
	go func() {
		lines := bufio.NewScanner(eventsOut)
		for lines.Scan() {
			s.events <- lines.Text()
		}
		eventsOut.Close()
	}()
	s.t.Cleanup(func() {
		controlIn.Close()
		leader.Wait()
		cancel()
	})
	if _, err := fmt.Sscanf(s.event(), "pid %d", &s.pid); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) event() string {
	s.t.Helper()
	select {
	case e := <-s.events:
		return e
	case <-time.After(wait):
		s.t.Fatal("kai is still running")
		return ""
	}
}

func (s *session) ends(want string) {
	s.t.Helper()
	if got := s.event(); got != want {
		s.t.Fatalf("kai ended with %q, want %q", got, want)
	}
}

func (s *session) shown() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.ReplaceAll(s.screen.String(), "\r\n", "\n")
}

func (s *session) waitFor(text string) {
	s.t.Helper()
	deadline := time.After(wait)
	for !strings.Contains(s.shown(), text) {
		select {
		case <-s.grown:
		case <-deadline:
			s.t.Fatalf("the terminal does not show %q", text)
		}
	}
}

// screenEnds waits for everything that kai has written, and requires that it ends
// with text. Call it after the end of kai.
func (s *session) screenEnds(text string) {
	s.t.Helper()
	const mark = "the end of the output\n"
	if _, err := io.WriteString(s.slave, mark); err != nil {
		s.t.Fatal(err)
	}
	s.waitFor(mark)
	if got := s.shown(); !strings.HasSuffix(got, text+mark) {
		s.t.Errorf("the screen:\n%q\ndoes not end with %q", got, text)
	}
}

// shellReads types a line and returns what the shell would read first.
func (s *session) shellReads() string {
	s.t.Helper()
	s.typed("next\n")
	line := make(chan string, 1)
	go func() {
		buf := make([]byte, 1024)
		n, _ := s.slave.Read(buf) // one line, as the terminal is in canonical mode
		line <- string(buf[:n])
	}()
	select {
	case l := <-line:
		return l
	case <-time.After(wait):
		s.t.Fatal("the terminal has no line")
		return ""
	}
}

func (s *session) echo() bool {
	s.t.Helper()
	state, err := tty{s.slave}.get()
	if err != nil {
		s.t.Fatal(err)
	}
	return state.Lflag&syscall.ECHO != 0
}

// turnEchoOn is what a shell, or another program at the terminal, can do.
func (s *session) turnEchoOn() {
	s.t.Helper()
	state, err := tty{s.slave}.get()
	if err != nil {
		s.t.Fatal(err)
	}
	state.Lflag |= syscall.ECHO
	if err := (tty{s.slave}).restore(state); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) typed(text string) {
	s.t.Helper()
	if _, err := io.WriteString(s.master, text); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) send(sig syscall.Signal) {
	s.t.Helper()
	if err := syscall.Kill(s.pid, sig); err != nil {
		s.t.Fatal(err)
	}
}

func (s *session) requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

// savedNothing also requires a usable terminal.
func (s *session) savedNothing(requests int) {
	s.t.Helper()
	if !s.echo() {
		s.t.Error("the terminal does not show what is typed")
	}
	if _, err := os.Stat(s.file); !os.IsNotExist(err) {
		s.t.Errorf("there is a profile file: %v", err)
	}
	if got := s.requests(); len(got) != requests {
		s.t.Errorf("requests %q, want %d", got, requests)
	}
	if out, err := os.ReadFile(s.stdout); err != nil || len(out) != 0 {
		s.t.Errorf("stdout %q %v", out, err)
	}
}

func issued(digit string) string { return "kz_live_" + strings.Repeat(digit, 64) }

const lastPrompt = "API key: "

// Cases 1 and 2 are one login: a key that was typed too early, and the real one.
func TestPTY1TypedAheadIsNotAccepted(t *testing.T) {
	s := newSession(t)
	early, key := issued("a"), issued("b")
	s.typed(early + "\n" + early) // a whole line and a part of one, with echo on
	s.start()
	s.waitFor(lastPrompt)
	s.typed(key + "\n")
	s.ends("exit 0")
	want := "GET /v1/akuma/sources Bearer " + key
	if got := s.requests(); len(got) != 1 || got[0] != want {
		t.Fatalf("requests %q", got)
	}
	if saved, err := os.ReadFile(s.file); err != nil || !strings.Contains(string(saved), key) || strings.Contains(string(saved), early) {
		t.Fatalf("saved %s %v", saved, err)
	}
}

func TestPTY2KeyIsNotShown(t *testing.T) {
	s := newSession(t)
	key := issued("c")
	s.start()
	s.waitFor("Paste the key here")
	if s.echo() {
		t.Fatal("the request is on the screen and echo is on")
	}
	s.waitFor(lastPrompt)
	s.typed(key + "\n")
	s.ends("exit 0")
	s.waitFor("Remove it with: kai auth logout\n")
	want := "This profile uses " + s.url + ".\nCreate an API key in the dashboard of that environment and copy it.\n\n" +
		"Paste the key here and press Enter. What you paste is not shown.\nAPI key: \n" +
		"Checking the key with " + s.url + "\nThe key works (owner key " + key[:16] + "…).\n\n" +
		"The key is stored as plain text in " + s.file + ", readable only by your user.\nRemove it with: kai auth logout\n"
	if got := s.shown(); got != want {
		t.Fatalf("the screen:\n%s\nwant:\n%s", got, want)
	}
	if out, err := os.ReadFile(s.stdout); err != nil || string(out) != "Saved profile default\n" {
		t.Fatalf("stdout %q %v", out, err)
	}
	if !s.echo() {
		t.Fatal("echo is still off")
	}
	s.typed("visible\n")
	s.waitFor("visible")
}

func TestPTY3Signals(t *testing.T) {
	for _, tc := range endings {
		if tc.sig == syscall.SIGCONT {
			continue // case 6
		}
		t.Run(tc.sig.String(), func(t *testing.T) {
			s := newSession(t)
			s.start()
			s.waitFor(lastPrompt)
			s.typed("kz_live_partial")
			s.send(tc.sig)
			s.ends(fmt.Sprintf("exit %d", tc.code))
			s.screenEnds(lastPrompt + "\n" + tc.message)
			s.savedNothing(0)
			if strings.Contains(s.shown(), "partial") {
				t.Error("the terminal shows what was typed")
			}
			if got := s.shellReads(); got != "next\n" {
				t.Errorf("the shell reads %q", got)
			}
		})
	}
}

// The terminal turns these bytes into SIGINT and SIGQUIT, because ISIG was kept.
func TestPTY4ControlKeys(t *testing.T) {
	for _, tc := range []struct{ name, key, end string }{
		{"Ctrl-C", "\x03", "exit 130"},
		{"Ctrl-Backslash", "\x1c", "exit 131"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSession(t)
			s.start()
			s.waitFor(lastPrompt)
			s.typed(tc.key)
			s.ends(tc.end)
			s.screenEnds(lastPrompt + "\n") // and no dump of the goroutines
			s.savedNothing(0)
		})
	}
}

func TestPTY5SecondInterrupt(t *testing.T) {
	s := newSession(t)
	s.start()
	s.waitFor(lastPrompt)
	s.send(syscall.SIGINT)
	time.Sleep(time.Millisecond)
	syscall.Kill(s.pid, syscall.SIGINT) // kai may have ended
	s.ends("exit 130")
	s.savedNothing(0)
}

func TestPTY6StopAndContinue(t *testing.T) {
	s := newSession(t)
	s.start()
	s.waitFor(lastPrompt)
	s.send(syscall.SIGSTOP)
	s.ends("stopped")
	s.turnEchoOn()
	s.send(syscall.SIGCONT)
	s.ends("exit 1")
	s.waitFor(lastPrompt + "\n" + stopped)
	s.savedNothing(0)
}

func TestPTY7EchoTurnedOn(t *testing.T) {
	s := newSession(t)
	s.start()
	s.waitFor(lastPrompt)
	s.turnEchoOn()
	s.typed(issued("d") + "\n")
	s.ends("exit 1")
	s.waitFor("kai: The terminal changed while the key was being read, so what you typed may have been shown. Nothing was saved. If the key was visible, revoke it in the dashboard and create a new one.\n")
	s.savedNothing(0)
}

func TestPTY8SignalDuringTheCheck(t *testing.T) {
	s := newSession(t)
	s.held = make(chan struct{}, 1)
	s.start()
	s.waitFor(lastPrompt)
	s.typed(issued("e") + "\n")
	select {
	case <-s.held:
	case <-time.After(wait):
		t.Fatal("the API got no request")
	}
	s.send(syscall.SIGTERM)
	s.ends(fmt.Sprintf("signal %d", int(syscall.SIGTERM)))
	s.savedNothing(1)
}

// Somebody who cannot see the prompt is not asked. The first run shows that the
// second one would otherwise start a browser and hide the input.
func TestPTY9OutputIsNoTerminal(t *testing.T) {
	programs := t.TempDir()
	opened := filepath.Join(programs, "opened")
	for _, name := range []string{"open", "xdg-open"} {
		if err := os.WriteFile(filepath.Join(programs, name), []byte("#!/bin/sh\n: >'"+opened+"'\n"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	login := func(env ...string) *session {
		s := newSession(t)
		s.args = []string{"login"} // for the default API, which gets no request without a key
		s.env = append(env, "PATH="+programs, "DISPLAY=:0")
		s.typed("early\n")
		s.start()
		return s
	}

	s := login()
	s.waitFor(lastPrompt)
	for deadline := time.Now().Add(wait); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(opened); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no browser was started at a terminal")
		}
	}
	s.typed("\x03")
	s.ends("exit 130")
	if got := s.shellReads(); got != "next\n" {
		t.Errorf("the prompt left %q", got)
	}
	if err := os.Remove(opened); err != nil {
		t.Fatal(err)
	}

	s = login(stderrVariable + "=" + os.DevNull)
	s.ends("exit 2")
	s.screenEnds("early\n") // the echo of what was typed
	s.savedNothing(0)
	if got := s.shellReads(); got != "early\n" {
		t.Errorf("kai touched the input: %q", got)
	}
	if _, err := os.Stat(opened); !os.IsNotExist(err) {
		t.Errorf("a browser was started: %v", err)
	}
}

// What follows the first line of a paste does not reach the shell, which would
// show it or run it.
func TestPTY10RestOfAPasteIsDiscarded(t *testing.T) {
	s := newSession(t)
	key := issued("f")
	s.start()
	s.waitFor(lastPrompt)
	s.typed(key + "\npaste-line-two-discarded\npaste-line-three-discarded")
	s.ends("exit 0")
	if got := s.shellReads(); got != "next\n" {
		t.Errorf("the shell reads %q", got)
	}
	if screen := s.shown(); strings.Contains(screen, "paste-line-two-discarded") || strings.Contains(screen, "paste-line-three-discarded") {
		t.Errorf("the rest of the paste is on the screen: %q", screen)
	}
	if saved, err := os.ReadFile(s.file); err != nil || !strings.Contains(string(saved), key) {
		t.Errorf("saved %s %v", saved, err)
	}
}
