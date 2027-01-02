//go:build darwin || linux

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	_ "unsafe" // for go:linkname

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/prompt"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func swap[T any](t *testing.T, variable *T, value T) {
	t.Helper()
	old := *variable
	t.Cleanup(func() { *variable = old })
	*variable = value
}

func issued(kind, digit string) string { return "kz_" + kind + "_" + strings.Repeat(digit, 64) }

const (
	emptyList   = `{"sampleAvailable": false, "sources": []}`
	notShown    = "Paste the key here and press Enter. What you paste is not shown.\nAPI key: "
	badKey      = "That is not a Kaizen API key (kz_live_ or kz_mint_ and 64 hex characters). Nothing was saved."
	defaultPage = "Create an API key there and copy it.\n\n"
)

func jsonResponse(status int, body string) (*http.Response, error) {
	resp, err := response(status, body)
	resp.Header.Set("Content-Type", "application/json; charset=utf-8")
	return resp, err
}

// person is somebody at a terminal who answers the prompt with lines, in order.
type person struct {
	t        *testing.T
	path     string // of the profile file
	in       *os.File
	lines    []any // a string that is typed, or an error of ReadSecret
	prompts  int
	atPrompt []string // the diagnostic stream when each prompt began
	opened   []string // what the browser got
	requests []string
	answer   func(*http.Request) (*http.Response, error)
	out      strings.Builder
	diag     strings.Builder
}

func atTerminal(t *testing.T, lines ...any) *person {
	t.Helper()
	p := &person{t: t, path: setup(t), lines: lines}
	for _, name := range []string{"KAIZEN_API_KEY", "KAIZEN_API_BASE_URL", "KAIZEN_DASHBOARD_URL", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY", "CI"} {
		t.Setenv(name, "") // which puts the old value back after the test
		unsetenv(t, name)
	}
	t.Setenv("DISPLAY", ":0")
	var err error
	if p.in, err = os.Open(os.DevNull); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.in.Close() })
	swap(t, &terminalSession, func(*command) bool { return true })
	swap(t, &hasTerminal, func(stream any) bool { return stream == p.in || stream == &p.diag })
	swap(t, &launchBrowser, func(url string) error {
		if !strings.Contains(p.diag.String(), url) {
			t.Error("the browser started before its address was shown")
		}
		p.opened = append(p.opened, url)
		return errors.New("no browser") // which does not matter
	})
	swap(t, &readSecret, func(_ context.Context, in *os.File, w io.Writer, intro, label string) (string, error) {
		if in != p.in || intro+label != notShown {
			t.Errorf("asked with %q", intro+label)
		}
		p.atPrompt = append(p.atPrompt, p.diag.String())
		io.WriteString(w, intro+label+"\n")
		if p.prompts++; p.prompts > len(p.lines) {
			t.Fatal("asked again")
		}
		switch line := p.lines[p.prompts-1].(type) {
		case string:
			return line, nil
		default:
			return "", line.(error)
		}
	})
	p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(200, emptyList) }
	http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
		p.requests = append(p.requests, req.Method+" "+req.URL.String()+" "+req.Header.Get("Authorization"))
		return p.answer(req)
	})
	return p
}

// runs also requires that a failure leaves stdout empty.
func (p *person) runs(code int, args ...string) {
	p.t.Helper()
	p.out.Reset()
	p.diag.Reset()
	if got := Run(p.t.Context(), args, p.in, &p.out, &p.diag, "dev"); got != code || code != 0 && p.out.Len() != 0 {
		p.t.Fatalf("%v: exit %d, want %d, stdout %q, stderr %q", args, got, code, &p.out, &p.diag)
	}
}

func (p *person) saved(name string) config.Profile {
	p.t.Helper()
	c, err := config.Load()
	if err != nil {
		p.t.Fatal(err)
	}
	return c.Profiles[name]
}

func (p *person) savedNothing() {
	p.t.Helper()
	if _, err := os.Stat(p.path); !os.IsNotExist(err) {
		p.t.Fatalf("there is a profile file: %v", err)
	}
	if p.out.Len() != 0 {
		p.t.Fatalf("stdout %q", &p.out)
	}
}

func (p *person) save(name, key, base string) {
	p.t.Helper()
	c, err := config.Load()
	if err != nil {
		p.t.Fatal(err)
	}
	if err := c.Login(p.t.Context(), name, config.Profile{APIKey: key, BaseURL: base}); err != nil {
		p.t.Fatal(err)
	}
}

// writeFile stands for a person with an editor, or for another process.
func (p *person) writeFile(name, key, base string) {
	p.t.Helper()
	if err := os.MkdirAll(filepath.Dir(p.path), 0700); err != nil {
		p.t.Fatal(err)
	}
	data := fmt.Sprintf(`{"active_profile":%q,"profiles":{%q:{"api_key":%q,"base_url":%q}}}`, name, name, key, base)
	if err := os.WriteFile(p.path, []byte(data), 0600); err != nil {
		p.t.Fatal(err)
	}
}

func TestInteractiveLoginOutput(t *testing.T) {
	key := issued("live", "3f9a1b2c")[:8+64]
	for _, name := range [][]string{{"login"}, {"auth", "login"}} {
		p := atTerminal(t, key)
		p.runs(0, append(name, "--no-browser")...)
		before := "Open https://www.kaizenaisystems.com/dashboard/keys in a browser.\n" + defaultPage
		want := before + notShown + "\n" +
			"Checking the key with https://api.kaizenaisystems.com\n" +
			"The key works (owner key kz_live_3f9a1b2c…).\n\n" +
			"The key is stored as plain text in " + p.path + ", readable only by your user.\n" +
			"Remove it with: kai auth logout\n"
		if p.out.String() != "Saved profile default\n" || p.diag.String() != want {
			t.Fatalf("stdout %q\nstderr\n%s\nwant\n%s", &p.out, &p.diag, want)
		}
		// Every line before the prompt is on the screen when the prompt starts.
		if p.atPrompt[0] != before {
			t.Fatalf("at the prompt: %q", p.atPrompt)
		}
		if p.saved("default") != (config.Profile{APIKey: key}) {
			t.Fatalf("saved %+v", p.saved("default"))
		}
	}
}

func TestInteractiveLoginJSONAndNotes(t *testing.T) {
	old, key := issued("mint", "a"), issued("live", "b")
	p := atTerminal(t, key, key)
	p.save("work", old, "")
	p.runs(0, "--json", "--profile", "work", "login")
	if p.out.String() != "\"Saved profile work\"\n" {
		t.Fatalf("stdout %q", &p.out)
	}
	if !strings.Contains(p.diag.String(), "\nReplaced the key of profile work (was kz_mint_aaaaaaaa…).\n") {
		t.Fatalf("no notice: %s", &p.diag)
	}
	for _, secret := range []string{old[16:], key[16:]} {
		if strings.Contains(p.diag.String()+p.out.String(), secret) {
			t.Fatal("a key was printed")
		}
	}
	p.runs(0, "--profile", "work", "login") // the same key again
	if strings.Contains(p.diag.String(), "Replaced") {
		t.Fatalf("notice without a change: %s", &p.diag)
	}
}

// The rows that ask nobody. TestAuth and its neighbors hold what these print
// and save, and they passed before there was a terminal path.
func TestLoginPathSelection(t *testing.T) {
	for _, name := range []string{"login", "auth login"} {
		for _, extra := range []string{"", " --no-browser"} {
			p := atTerminal(t)
			http.DefaultTransport = transport(func(req *http.Request) (*http.Response, error) {
				t.Errorf("request to %s", req.URL)
				return nil, errors.New("unexpected HTTP")
			})
			args := func(more string) []string { return strings.Fields(name + extra + more) }
			p.runs(2, args(" --api-key a --api-key-stdin")...)
			if p.diag.String() != "kai: choose --api-key or --api-key-stdin\n" {
				t.Error(p.diag.String())
			}
			p.runs(2, args(" --api-key-stdin")...) // /dev/null is a character device
			if p.diag.String() != "kai: refusing to read an API key from a terminal where it could be echoed. Pipe the key to 'kai auth login --api-key-stdin' or redirect a file. At a terminal, run 'kai login' and paste the key at the hidden prompt.\n" {
				t.Error(p.diag.String())
			}
			p.savedNothing()
			p.runs(0, args(" --api-key flag --profile a")...)
			if p.out.String() != "Saved profile a\n" || p.diag.Len() != 0 || p.saved("a").APIKey != "flag" {
				t.Errorf("%q %q", &p.out, &p.diag)
			}
			t.Setenv("KAIZEN_API_KEY", "saved")
			p.runs(0, args(" --profile b")...)
			if p.out.String() != "Saved profile b\n" || p.diag.Len() != 0 || p.saved("b").APIKey != "saved" {
				t.Errorf("%q %q", &p.out, &p.diag)
			}
			out, diag := run(t, 0, " piped \n", args(" --api-key-stdin --profile c")...)
			if out != "Saved profile c\n" || diag != "" || p.saved("c").APIKey != "piped" {
				t.Errorf("%q %q", out, diag)
			}
			nothing := func(when string) {
				t.Helper()
				p.runs(2, args("")...)
				if p.diag.String() != "kai: provide --api-key-stdin or KAIZEN_API_KEY\n" {
					t.Errorf("%s: %s", when, &p.diag)
				}
			}
			// White space in the variable is a key that was given, so nobody is asked.
			for _, blank := range []string{" \t", "   \t", "\n"} {
				t.Setenv("KAIZEN_API_KEY", blank)
				nothing("at a terminal")
			}
			swap(t, &terminalSession, func(*command) bool { return false })
			nothing("white space, no terminal")
			t.Setenv("KAIZEN_API_KEY", "")
			nothing("empty, no terminal")
			unsetenv(t, "KAIZEN_API_KEY")
			nothing("unset, no terminal")
			if p.prompts != 0 || len(p.opened) != 0 {
				t.Errorf("%d prompts, browser %q", p.prompts, p.opened)
			}
		}
	}
}

// An empty variable is no key, as an unset one is.
func TestLoginAsksWithoutAKey(t *testing.T) {
	key := issued("live", "7")
	for _, name := range [][]string{{"login"}, {"auth", "login"}} {
		p := atTerminal(t, key, key)
		p.runs(0, name...)
		t.Setenv("KAIZEN_API_KEY", "")
		p.runs(0, name...)
		if p.prompts != 2 || p.saved("default").APIKey != key {
			t.Errorf("%v: %d prompts", name, p.prompts)
		}
	}
}

// /dev/null is a character device, which is all that terminalSession asks for.
// TestPTY9OutputIsNoTerminal has the second case with a real terminal.
func TestLoginNeedsARealTerminal(t *testing.T) {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	for _, name := range [][]string{{"login"}, {"auth", "login"}} {
		for _, stream := range []string{"stdin", "stderr"} {
			p := atTerminal(t)
			// Everything but that stream is a terminal.
			swap(t, &hasTerminal, func(of any) bool { return of != null || provenTerminal(of) })
			in, diag := p.in, io.Writer(&p.diag)
			if stream == "stdin" {
				in = null
			} else {
				diag = null
			}
			if code := Run(t.Context(), name, in, &p.out, diag, "dev"); code != 2 {
				t.Errorf("%v with /dev/null as %s: exit %d", name, stream, code)
			}
			if stream == "stdin" && p.diag.String() != "kai: kai login needs a terminal. In scripts, pipe the key to 'kai auth login --api-key-stdin'.\n" {
				t.Error(p.diag.String())
			}
			if p.prompts != 0 || len(p.opened) != 0 || len(p.requests) != 0 {
				t.Errorf("%d prompts, browser %q, requests %q", p.prompts, p.opened, p.requests)
			}
			p.savedNothing()
		}
	}
	if provenTerminal(nil) || provenTerminal(&strings.Builder{}) {
		t.Error("something that is no file is a terminal")
	}
}

func TestLoginRefusesEndpointBeforeAnything(t *testing.T) {
	const rule = "base URL must use HTTPS (HTTP only for localhost, 127.0.0.1 or [::1]) without credentials, query or fragment"
	for _, base := range []string{
		"http://canary.example", "https://user:canary@host", "https://host/?canary=1", "https://host/#canary",
		"https://host/canary canary", "https://canary:0", "https:///canary",
	} {
		for _, from := range []string{"flag", "profile"} {
			p := atTerminal(t)
			args, want := []string{"--profile", "work", "login"}, "kai: The base URL saved in profile work is not valid: "+rule+". Replace it with: kai login --base-url <url>\n"
			if from == "flag" {
				args, want = append(args, "--base-url", base), "kai: --base-url: "+rule+"\n"
			} else {
				p.writeFile("work", "old", base)
			}
			p.runs(2, args...)
			if p.diag.String() != want || p.out.Len() != 0 {
				t.Errorf("%s from the %s: %q %q", base, from, &p.out, &p.diag)
			}
			if p.prompts != 0 || len(p.opened) != 0 || len(p.requests) != 0 {
				t.Errorf("%s: %d prompts, browser %q, requests %q", base, p.prompts, p.opened, p.requests)
			}
		}
	}
	// The profile file cannot keep this byte.
	for _, name := range [][]string{{"login"}, {"auth", "login"}} {
		p := atTerminal(t)
		p.runs(2, append(name, "--base-url", "https://host/canary\xff/v2")...)
		if p.diag.String() != "kai: --base-url: base URL must be valid UTF-8\n" {
			t.Errorf("%q", p.diag.String())
		}
		if p.prompts != 0 || len(p.opened) != 0 || len(p.requests) != 0 {
			t.Errorf("%d prompts, browser %q, requests %q", p.prompts, p.opened, p.requests)
		}
		p.savedNothing()
	}
	p := atTerminal(t, issued("live", "1")) // the flag replaces a broken value
	p.writeFile("work", "old", "http://canary.example")
	p.runs(0, "login", "--base-url", "https://work.example")
	if got := p.saved("work").BaseURL; got != "https://work.example" {
		t.Fatal(got)
	}
}

// asksNobody requires an error of step 0: nothing else shown, opened, asked, sent
// or saved.
func (p *person) asksNobody(want string, args ...string) {
	p.t.Helper()
	before, _ := os.ReadFile(p.path)
	p.runs(2, args...)
	if p.diag.String() != want {
		p.t.Errorf("%q: %q, want %q", args, &p.diag, want)
	}
	if p.prompts != 0 || len(p.opened) != 0 || len(p.requests) != 0 {
		p.t.Errorf("%q: %d prompts, browser %q, requests %q", args, p.prompts, p.opened, p.requests)
	}
	if after, _ := os.ReadFile(p.path); string(after) != string(before) {
		p.t.Errorf("%q: the file changed to %q", args, after)
	}
}

// writeRaw writes the profile file byte for byte.
func (p *person) writeRaw(data string) {
	p.t.Helper()
	p.writeFile("", "", "") // for the directory and the mode
	if err := os.WriteFile(p.path, []byte(data), 0600); err != nil {
		p.t.Fatal(err)
	}
}

// encoding/json reads bytes that are not UTF-8 as U+FFFD, which makes another
// endpoint of the one in the file.
func TestLoginRefusesDamagedSavedEndpoint(t *testing.T) {
	const wrong = "kai: The base URL saved in profile work is not valid: base URL must be valid UTF-8. Replace it with: kai login --base-url <url>\n"
	key := issued("live", "7")
	for _, base := range []string{
		"\"base_url\":\"https://host/\xff\"", "\"base_url\":\"https://host/v2\xc3/x\"", `"base_url":"https://host/\ud800"`,
		// The last one counts, and a null is none.
		"\"base_url\":\"https://good.example\",\"base_url\":\"https://host/\xff\"", `"base_url":"https://host/\ud800","base_url":null`,
	} {
		file := `{"active_profile":"work","profiles":{"other":{"api_key":"o"},"work":{"api_key":"old",` + base + `}}}`
		for _, args := range [][]string{{"login"}, {"auth", "login"}, {"--json", "--profile", "work", "login", "--no-browser"}} {
			p := atTerminal(t)
			p.writeRaw(file)
			p.asksNobody(wrong, args...)
		}
		// Another profile does not use it, and --base-url replaces it.
		p := atTerminal(t, key, key)
		p.writeRaw(file)
		p.runs(0, "--profile", "other", "login")
		p.writeRaw(file)
		p.runs(0, "login", "--base-url", "https://work.example")
		if got := p.saved("work"); got != (config.Profile{APIKey: key, BaseURL: "https://work.example"}) {
			t.Errorf("saved %+v", got)
		}
		// The logins that ask nobody take the file as they always have.
		p.writeRaw(file)
		if out, diag := run(t, 0, "piped\n", "login", "--api-key-stdin"); out != "Saved profile work\n" || diag != "" || p.saved("work").APIKey != "piped" {
			t.Errorf("--api-key-stdin: %q %q", out, diag)
		}
	}
	// U+FFFD itself is a character like any other.
	for base, want := range map[string]string{
		"\"base_url\":\"https://host/\ufffd\"":                                     "https://host/\ufffd",
		`"base_url":"https://host/\ufffd"`:                                         "https://host/\ufffd",
		"\"base_url\":\"https://host/\xff\",\"base_url\":\"https://good.example\"": "https://good.example",
	} {
		p := atTerminal(t, key)
		p.writeRaw(`{"active_profile":"work","profiles":{"work":{"api_key":"old",` + base + `}}}`)
		p.runs(0, "login")
		if got := p.saved("work"); got != (config.Profile{APIKey: key, BaseURL: want}) {
			t.Errorf("%q: saved %+v", base, got)
		}
	}
	p := atTerminal(t, key)
	p.writeRaw(`{"active_profile":"work","profiles":{"work":{"api_key":"old","base_url":null}}}`) // is no base URL
	p.runs(0, "login")
}

// The file would keep a name with such a byte under another name, which can be
// that of another profile.
func TestLoginRefusesProfileNameThatIsNotUTF8(t *testing.T) {
	const wrong = "kai: the profile name must be valid UTF-8\n"
	const valid, base = "wo\ufffdrk", "https://s.example"
	for _, name := range []string{"wo\xffrk", "\xc3", "a\xed\xa0\x80"} {
		for _, saved := range []bool{false, true} {
			for _, login := range [][]string{{"login"}, {"auth", "login"}, {"--json", "login", "--base-url", "https://host/\xff"}} {
				p := atTerminal(t)
				if saved {
					p.save(valid, "old", base)
				}
				p.asksNobody(wrong, append([]string{"--profile", name}, login...)...)
				t.Setenv("KAIZEN_PROFILE", name)
				p.asksNobody(wrong, login...)
			}
		}
	}
	// A valid --profile wins over the variable, and U+FFFD itself is valid.
	key := issued("live", "7")
	p := atTerminal(t, key)
	p.save(valid, "old", base)
	t.Setenv("KAIZEN_PROFILE", "wo\xffrk")
	p.runs(0, "--profile", valid, "login")
	if got := p.saved(valid); got != (config.Profile{APIKey: key, BaseURL: base}) {
		t.Errorf("saved %+v", got)
	}
	// The logins that ask nobody take such a name as they always have.
	if out, diag := run(t, 0, "piped\n", "--profile", "x\xff", "login", "--api-key-stdin"); out != "Saved profile x\xff\n" || diag != "" || p.saved("x\ufffd").APIKey != "piped" {
		t.Errorf("--api-key-stdin: %q %q", out, diag)
	}
}

// The same for the name that a login without --profile and KAIZEN_PROFILE takes
// from the file. Each file here also has a profile under the name that
// encoding/json makes of the damaged one.
func TestLoginRefusesDamagedActiveProfile(t *testing.T) {
	const valid = "wo\ufffdrk"
	key := issued("live", "7")
	file := func(active, base string) string {
		return `{` + active + `,"profiles":{"wo\ufffdrk":{"api_key":"old"` + base + `},"work":{"api_key":"w"}}}`
	}
	for _, active := range []string{
		`"active_profile":"wo\ud800rk"`, "\"active_profile\":\"wo\xffrk\"",
		`"active_profile":"work","active_profile":"wo\ud800rk"`, `"active_profile":"wo\ud800rk","active_profile":null`,
	} {
		for _, blank := range []string{"", " \t"} { // which chooses nothing
			for _, args := range [][]string{{"login"}, {"auth", "login"}, {"--json", "login", "--no-browser"}, {"login", "--base-url", "https://s.example"}} {
				for _, base := range []string{"", `,"base_url":"https://host/\ud800"`} {
					p := atTerminal(t)
					t.Setenv("KAIZEN_PROFILE", blank)
					p.writeRaw(file(active, base))
					flag := ""
					if slices.Contains(args, "--base-url") {
						flag = " --base-url <url>"
					}
					p.asksNobody("kai: The name of the active profile in "+p.path+" is not valid UTF-8. Choose a profile with: kai login --profile <name>"+flag+"\n", args...)
				}
			}
		}
		// A name that the user gives counts, and the save replaces the damaged one.
		for _, name := range []string{"work", valid} {
			for _, from := range []string{"flag", "environment"} {
				p := atTerminal(t, key, key)
				p.writeRaw(file(active, ""))
				args := []string{"login", "--profile", name}
				if from == "environment" {
					t.Setenv("KAIZEN_PROFILE", name)
					args = args[:1]
				}
				p.runs(0, args...)
				if p.out.String() != "Saved profile "+name+"\n" || p.saved(name).APIKey != key || p.saved("work").APIKey == p.saved(valid).APIKey {
					t.Errorf("%s by %s: stdout %q, saved %+v and %+v", name, from, &p.out, p.saved("work"), p.saved(valid))
				}
				t.Setenv("KAIZEN_PROFILE", "")
				p.runs(0, "login")
				if p.out.String() != "Saved profile "+name+"\n" {
					t.Errorf("the next login: %q", &p.out)
				}
			}
		}
		// The logins that ask nobody take the file as they always have.
		p := atTerminal(t)
		p.writeRaw(file(active, ""))
		if out, diag := run(t, 0, "piped\n", "login", "--api-key-stdin"); out != "Saved profile "+valid+"\n" || diag != "" || p.saved(valid).APIKey != "piped" {
			t.Errorf("--api-key-stdin: %q %q", out, diag)
		}

		// Another process can damage the name while the key is being checked.
		meanwhile := func(code int, args ...string) *person {
			t.Helper()
			p := atTerminal(t, key)
			p.save("work", "w", "")
			p.answer = func(*http.Request) (*http.Response, error) {
				p.writeRaw(file(active, ""))
				return jsonResponse(200, emptyList)
			}
			p.runs(code, args...)
			return p
		}
		p = meanwhile(1, "login")
		if !strings.HasSuffix(p.diag.String(), "\nkai: Profile work changed while the key was being checked. Nothing was saved. Run kai --profile work login again.\n") {
			t.Error(p.diag.String())
		}
		if after, err := os.ReadFile(p.path); err != nil || string(after) != file(active, "") {
			t.Errorf("the file changed to %q, %v", after, err)
		}
		if got := meanwhile(0, "login", "--profile", "work").saved("work").APIKey; got != key { // did not take its name from the file
			t.Errorf("saved %q", got)
		}
	}
	// Each of these gives a name that is the one in the file.
	for active, want := range map[string]string{
		`"active_profile":"wo\ufffdrk"`: valid, "\"active_profile\":\"wo\ufffdrk\"": valid, `"active_profile":null`: "default", `"active_profile":""`: "default",
		`"active_profile":"wo\ud800rk","active_profile":"work"`: "work", `"active_profile":"wo\ud800rk","active_profile":""`: "default",
	} {
		p := atTerminal(t, key)
		p.writeRaw(file(active, ""))
		p.runs(0, "login")
		if p.out.String() != "Saved profile "+want+"\n" || p.saved(want).APIKey != key {
			t.Errorf("%q: stdout %q", active, &p.out)
		}
	}
}

func TestLoginEndpointPin(t *testing.T) {
	const s, u, other = "https://s.example", "https://u.example/v2", "https://other.example"
	key := issued("live", "7")
	for name, tc := range map[string]struct {
		saved, flag, env string
		endpoint, after  string
		notice           bool
	}{
		"flag":                {s, u + "//", "", u, u, false},
		"saved":               {s, "", "", s, s, false},
		"neither":             {"", "", "", config.DefaultBaseURL, "", false},
		"default by flag":     {"", config.DefaultBaseURL + "/", "", config.DefaultBaseURL, config.DefaultBaseURL, false},
		"another environment": {"", "", other, config.DefaultBaseURL, "", true},
		"environment, saved":  {s, "", other, s, s, true},
		"same environment":    {s, "", s + "/", s, s, false},
		"broken environment":  {"", "", "https://user:canary@other.example", config.DefaultBaseURL, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			p := atTerminal(t, key)
			t.Setenv("KAIZEN_API_BASE_URL", tc.env)
			kai := "kai --profile work"
			if tc.saved != "" {
				p.save("work", "old", tc.saved)
				kai = "kai" // it is the active profile
			}
			notice := "KAIZEN_API_BASE_URL is set, but a saved profile does not use it. To save a profile for that API, run " + kai + " login with --base-url.\n"
			args := []string{"--profile", "work", "login"}
			if tc.flag != "" {
				args = append(args, "--base-url", tc.flag)
			}
			p.runs(0, args...)
			if want := "GET " + tc.endpoint + "/v1/akuma/sources Bearer " + key; len(p.requests) != 1 || p.requests[0] != want {
				t.Fatalf("requests %q, want %q", p.requests, want)
			}
			if got := p.saved("work"); got != (config.Profile{APIKey: key, BaseURL: tc.after}) {
				t.Fatalf("saved %+v", got)
			}
			diag := p.diag.String()
			if !strings.Contains(diag, "Checking the key with "+tc.endpoint+"\n") || strings.HasPrefix(diag, notice) != tc.notice || strings.Contains(diag, "other.example") {
				t.Fatal(diag)
			}
			if own := tc.endpoint != config.DefaultBaseURL; own != strings.Contains(diag, "This profile uses "+tc.endpoint+".\nCreate an API key in the dashboard of that environment and copy it.\n") ||
				own == strings.Contains(diag, keyPage) {
				t.Fatal(diag)
			}
		})
	}
	// The SDK sends a key with no base URL to the same place.
	client := kaizen.ClientConfig{}
	if kaizen.NewClient(&client); client.BaseURL != config.DefaultBaseURL {
		t.Fatalf("the SDK's default is %s", client.BaseURL)
	}
}

func TestLoginEndpointRace(t *testing.T) {
	p := atTerminal(t, issued("live", "7"))
	p.save("work", "old", "https://s.example")
	var before []byte
	p.answer = func(*http.Request) (*http.Response, error) {
		p.writeFile("work", "theirs", "https://moved.example")
		before, _ = os.ReadFile(p.path)
		return jsonResponse(200, emptyList)
	}
	p.runs(1, "login")
	if !strings.HasSuffix(p.diag.String(), "\nkai: Profile work changed while the key was being checked. Nothing was saved. Run kai login again.\n") || p.out.Len() != 0 {
		t.Fatalf("%q %s", &p.out, &p.diag)
	}
	if after, err := os.ReadFile(p.path); err != nil || string(after) != string(before) {
		t.Fatalf("the file changed: %s %v", after, err)
	}
}

func TestLoginBrowser(t *testing.T) {
	key := issued("live", "7")
	run := func(change func(*person), args ...string) *person {
		t.Helper()
		p := atTerminal(t, key)
		if change != nil {
			change(p)
		}
		p.runs(0, append([]string{"login"}, args...)...)
		return p
	}
	if browserPrograms[runtime.GOOS] == "" {
		t.Fatalf("no browser program for %s", runtime.GOOS)
	}
	p := run(nil)
	if len(p.opened) != 1 || p.opened[0] != "https://www.kaizenaisystems.com/dashboard/keys" || strings.ContainsAny(keyPage, "?#") {
		t.Fatalf("opened %q", p.opened)
	}
	if p.atPrompt[0] != "Opening https://www.kaizenaisystems.com/dashboard/keys in your browser.\n"+defaultPage {
		t.Fatal(p.atPrompt[0])
	}
	with := func(name, value string) *person {
		t.Helper()
		return run(func(*person) { t.Setenv(name, value) })
	}
	for name, p := range map[string]*person{
		"--no-browser":     run(nil, "--no-browser"),
		"SSH_CONNECTION":   with("SSH_CONNECTION", "10.0.0.1 1 10.0.0.2 22"),
		"SSH_CLIENT":       with("SSH_CLIENT", "10.0.0.1 1 22"),
		"SSH_TTY":          with("SSH_TTY", "/dev/pts/1"),
		"CI":               with("CI", "true"),
		"empty SSH_TTY":    with("SSH_TTY", ""),
		"empty CI":         with("CI", ""),
		"another endpoint": run(func(*person) { t.Setenv("KAIZEN_DASHBOARD_URL", "https://dashboard.example") }, "--base-url", "https://s.example"),
	} {
		if len(p.opened) != 0 || strings.Contains(p.atPrompt[0], "Opening") || strings.Contains(p.atPrompt[0], "dashboard.example") {
			t.Errorf("%s: opened %q, showed %q", name, p.opened, p.atPrompt[0])
		}
		if name != "another endpoint" && !strings.HasPrefix(p.atPrompt[0], "Open "+keyPage+" in a browser.\n") {
			t.Errorf("%s: %q", name, p.atPrompt[0])
		}
	}
	for _, tc := range []struct {
		goos, env string
		want      bool
	}{
		{"darwin", "", true}, {"linux", "", false}, {"linux", "DISPLAY=:0", true}, {"linux", "WAYLAND_DISPLAY=wayland-0", true},
		{"linux", "DISPLAY= WAYLAND_DISPLAY=", false}, {"windows", "DISPLAY=:0", false}, {"freebsd", "DISPLAY=:0", false},
		{"linux", "DISPLAY=:0 CI=1", false}, {"linux", "DISPLAY=:0 CI=", false}, {"darwin", "CI=", false},
		{"darwin", "SSH_CONNECTION=", false}, {"darwin", "SSH_CLIENT=", false}, {"darwin", "SSH_TTY=", false},
	} {
		env := map[string]string{}
		for _, pair := range strings.Fields(tc.env) {
			name, value, _ := strings.Cut(pair, "=")
			env[name] = value
		}
		if got := canOpenBrowser(tc.goos, func(name string) (string, bool) { value, set := env[name]; return value, set }); got != tc.want {
			t.Errorf("%s with %q: %t", tc.goos, tc.env, got)
		}
	}
}

// The real launcher passes one argument and does not wait.
func TestStartBrowser(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	if err := startBrowser(keyPage); err == nil {
		t.Fatal("started a program that does not exist")
	}
	fifo, out := filepath.Join(dir, "fifo"), filepath.Join(dir, "out")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	// The program ends when somebody opens the pipe, which the test does after
	// startBrowser has returned.
	script := "#!/bin/sh\nprintf '%s %s\\n' \"$#\" \"$1\" >'" + out + "'\necho done >'" + fifo + "'\n"
	if err := os.WriteFile(filepath.Join(dir, browserPrograms[runtime.GOOS]), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	if err := startBrowser(keyPage); err != nil {
		t.Fatal(err)
	}
	if done, err := os.ReadFile(fifo); err != nil || string(done) != "done\n" {
		t.Fatalf("%q %v", done, err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "1 "+keyPage+"\n" {
		t.Fatalf("%q %v", got, err)
	}
}

// The words that ask for the key are the prompt's argument and nothing else, so
// that no line can ask while echo is on.
func TestLoginAsksOnlyThroughThePrompt(t *testing.T) {
	src, err := os.ReadFile("login.go")
	if err != nil {
		t.Fatal(err)
	}
	// Twice in keyIntro and once in the refusal of --api-key-stdin.
	if n := strings.Count(strings.ToLower(string(src)), "paste"); n != 3 {
		t.Errorf("login.go has the word %d times, want 3", n)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "login.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	var uses []string
	ast.Inspect(file, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			for _, arg := range call.Args {
				if id, ok := arg.(*ast.Ident); ok && (id.Name == "keyIntro" || id.Name == "keyLabel") {
					uses = append(uses, fmt.Sprint(call.Fun, " ", id.Name))
				}
			}
		}
		return true
	})
	total := 0
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && (id.Name == "keyIntro" || id.Name == "keyLabel") {
			total++
		}
		return true
	})
	if strings.Join(uses, ", ") != "readSecret keyIntro, readSecret keyLabel" || total != 4 { // with the declarations
		t.Errorf("uses %q, %d in all", uses, total)
	}
	p := atTerminal(t, issued("live", "7"))
	p.runs(0, "login")
	if strings.Contains(strings.ToLower(p.atPrompt[0]), "paste") || strings.Contains(p.atPrompt[0], "API key:") {
		t.Fatalf("asked before the prompt: %q", p.atPrompt[0])
	}
}

func TestLoginCleansThePaste(t *testing.T) {
	key := issued("live", "7")
	for _, line := range []string{
		key, "  " + key + "\t ", key + "\r", "\x1b[200~" + key + "\x1b[201~", " \x1b[200~ " + key + " \x1b[201~ \r", "\x1b[200~" + key,
	} {
		p := atTerminal(t, line)
		p.runs(0, "login")
		if p.saved("default").APIKey != key {
			t.Errorf("%q saved %+v", line, p.saved("default"))
		}
	}
	for _, line := range []string{
		"", " ", key[:20] + " " + key[20:], key + "0", key[:71], "\x1b[200~\x1b[200~" + key, strings.ToUpper(key),
		"kz_test_" + key[8:], "x" + key, `"` + key + `"`,
	} {
		p := atTerminal(t, line, line, line)
		p.runs(2, "login")
		p.savedNothing()
		if len(p.requests) != 0 || p.prompts != 3 {
			t.Errorf("%q: %d prompts, requests %q", line, p.prompts, p.requests)
		}
	}
}

func TestLoginKeepsThePasteSecret(t *testing.T) {
	const canary = "Qw7ZpX4vJk"
	raw := "\x1b[200~  " + canary + " \x1b[201~  "
	p := atTerminal(t, raw, raw, raw)
	var registered [][]string
	swap(t, &readSecret, wrapSecrets(readSecret, &registered))
	p.runs(2, "login")
	p.savedNothing()
	all := p.out.String() + p.diag.String()
	for i := range len(canary) - 3 {
		if strings.Contains(all, canary[i:i+4]) {
			t.Fatalf("a piece of the canary was printed: %s", all)
		}
	}
	// The first two answers are followed by another prompt, the last by the error.
	want := "\n" + badKey + "\n" + notShown + "\n" + badKey + "\n" + notShown + "\nkai: " + badKey + "\n"
	if !strings.HasSuffix(p.diag.String(), want) {
		t.Fatalf("%q", p.diag.String())
	}
	if len(registered) != 3 || strings.Join(registered[1], "|") != raw+"|"+canary {
		t.Fatalf("registered before the second prompt: %q", registered)
	}

	// A word of kai's own text does not cut holes into it.
	key := issued("live", "7")
	p = atTerminal(t, "e", "kai login", key)
	p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(401, `{}`) }
	p.runs(1, "login")
	if strings.Contains(p.diag.String(), "REDACTED") || !strings.HasSuffix(p.diag.String(), "\nkai: The API at https://api.kaizenaisystems.com did not accept this key. Nothing was saved.\n") {
		t.Fatal(p.diag.String())
	}
	// Nor into an endpoint, a profile name or a path.
	p = atTerminal(t, "e", "w", key)
	p.runs(0, "--profile", "work", "login", "--base-url", "https://s.example/v2")
	if diag := p.diag.String(); strings.Contains(diag, "REDACTED") || !strings.Contains(diag, "Checking the key with https://s.example/v2\n") || !strings.Contains(diag, " in "+p.path+", readable") {
		t.Fatal(diag)
	}
}

// What was typed at the prompt does not change how an endpoint is shown. The
// first line that shows it comes before the prompt, when no secret is registered.
func TestLoginShowsAnEndpointTheSameTwice(t *testing.T) {
	key := issued("live", "7")
	for base, want := range map[string]string{
		"https://api.example.com/workz_123/@team/v2":         "https://api.example.com/workz_123/@team/v2",
		"https://api.example.com/foo_" + issued("mint", "5"): "https://api.example.com/foo_[REDACTED]",
		"https://api.example.com/foo" + key + "/v2":          "https://api.example.com/foo[REDACTED]",
	} {
		// Some of these stand in an endpoint, and the last three look like a key.
		for _, wrong := range []string{"", "e", "https://api.example.com", "nothing in it", "kz_123", "kz_123/@team", issued("mint", "5") + "0"} {
			p := atTerminal(t, wrong, key)
			p.runs(0, "login", "--base-url", base)
			if want := "This profile uses " + want + ".\n"; !strings.HasPrefix(p.atPrompt[0], want) {
				t.Errorf("before the prompt no %q in %q", want, p.atPrompt[0])
			}
			if want := "\nChecking the key with " + want + "\n"; !strings.Contains(p.diag.String(), want) {
				t.Errorf("after %q no %q in %q", wrong, want, &p.diag)
			}
			if got := p.saved("default").BaseURL; got != base {
				t.Errorf("saved %q", got)
			}
		}
	}
}

// failingOutput is a standard output on a full disk.
type failingOutput struct{}

func (failingOutput) Write([]byte) (int, error) {
	return 0, &os.PathError{Op: "write", Path: "/dev/stdout", Err: syscall.ENOSPC}
}

// No error after the prompt has a gap where a wrong answer stands in it.
func TestLoginErrorsKeepThePasteSecret(t *testing.T) {
	key := issued("live", "7")
	full := func(t *testing.T, p *person) {
		swap(t, &saveKey, func(*config.Config, context.Context, string, bool, config.Profile, string) (string, error) {
			return "", &os.PathError{Op: "write", Path: filepath.Join(filepath.Dir(p.path), ".kai-TEMPORARY"), Err: syscall.ENOSPC}
		})
	}
	wide := func(t *testing.T, p *person) {
		p.answer = func(*http.Request) (*http.Response, error) {
			if err := os.Chmod(p.path, 0644); err != nil {
				t.Error(err)
			}
			return jsonResponse(200, emptyList)
		}
	}
	// The names of the subtests are in the paths, so a wrong answer is not in them.
	for i, wrong := range []string{"", "e", "config", "kai", "kz_123"} {
		for name, tc := range map[string]struct {
			fail      func(*testing.T, *person)
			dir, want string // the directory of the configuration, and the error with %s for its parent
		}{
			"disk full":         {full, "workz_123", "write %s/workz_123/kai/.kai-TEMPORARY: no space left on device"},
			"mode":              {wide, "workz_123", `insecure config permissions: run chmod 600 "%s/workz_123/kai/config.json"`},
			"disk full, masked": {full, "foo_kz_live_secret", "write %s/foo_[REDACTED] no space left on device"},
			"mode, masked":      {wide, "foo_kz_live_secret", `insecure config permissions: run chmod 600 "%s/foo_[REDACTED]`},
		} {
			t.Run(fmt.Sprint(name, " ", i), func(t *testing.T) {
				p := atTerminal(t, wrong, key)
				parent := t.TempDir()
				t.Setenv("XDG_CONFIG_HOME", filepath.Join(parent, tc.dir))
				p.path = filepath.Join(parent, tc.dir, "kai", "config.json")
				p.save("default", "old", "")
				tc.fail(t, p)
				p.runs(1, "login")
				if want := "\nkai: " + fmt.Sprintf(tc.want, parent) + "\n"; !strings.HasSuffix(p.diag.String(), want) {
					t.Errorf("no %q in\n%s", want, &p.diag)
				}
				if saved, err := os.ReadFile(p.path); err != nil || !strings.Contains(string(saved), `"old"`) {
					t.Errorf("saved %s %v", saved, err)
				}
			})
		}
		// Standard output can fail too, after the key was saved.
		t.Run(fmt.Sprint("stdout ", i), func(t *testing.T) {
			p := atTerminal(t, wrong, key)
			if code := Run(t.Context(), []string{"login"}, p.in, failingOutput{}, &p.diag, "dev"); code != 1 || p.saved("default").APIKey != key {
				t.Errorf("exit %d", code)
			}
			if !strings.Contains(p.diag.String(), "\nkai: write /dev/stdout: no space left on device\n") {
				t.Error(p.diag.String())
			}
		})
		// So can the terminal, between two prompts.
		t.Run(fmt.Sprint("terminal ", i), func(t *testing.T) {
			p := atTerminal(t, wrong, prompt.ErrNotTerminal)
			p.runs(2, "login")
			if !strings.HasSuffix(p.diag.String(), "\nkai: kai login needs a terminal. In scripts, pipe the key to 'kai auth login --api-key-stdin'.\n") {
				t.Error(p.diag.String())
			}
			p.savedNothing()
		})
	}
}

// An endpoint, a profile name and a path can each hold a credential, also inside
// a longer word. Every line that names one masks it, and nothing else of the line.
func TestLoginMasksCredentialsInValues(t *testing.T) {
	const (
		secret  = "foo_kz_live_0000000000000000"
		base    = "https://api.example.com/" + secret
		masked  = "https://api.example.com/foo_[REDACTED]"
		profile = "foo_kzt_v1.0000000000000000"
	)
	key, old := issued("live", "7"), issued("mint", "6")
	login := func(lines ...any) *person {
		p := atTerminal(t, lines...)
		dir := filepath.Join(t.TempDir(), secret)
		t.Setenv("XDG_CONFIG_HOME", dir)
		p.path = filepath.Join(dir, "kai", "config.json")
		return p
	}
	check := func(p *person, want string) {
		t.Helper()
		if strings.Contains(p.out.String()+p.diag.String(), "0000000000000000") || !strings.HasSuffix(p.diag.String(), want) {
			t.Errorf("stdout %q, no %q in\n%s", &p.out, want, &p.diag)
		}
	}
	args := []string{"--profile", profile, "login", "--base-url", base}

	swap(t, &saveKey, func(c *config.Config, ctx context.Context, name string, inherited bool, profile config.Profile, checked string) (string, error) {
		replaced, err := (*config.Config).LoginChecked(c, ctx, name, inherited, profile, checked)
		if err == nil {
			err = fmt.Errorf("%w: %w", config.ErrNotSynced, syscall.EIO)
		}
		return replaced, err
	})
	for _, mode := range []struct{ flag, out string }{
		{"--json=false", "Saved profile foo_[REDACTED]\n"}, {"--json", "\"Saved profile foo_[REDACTED]\"\n"},
	} {
		p := login("x", key) // the first answer is a registered secret too
		p.save(profile, old, "")
		p.runs(0, append([]string{mode.flag}, args...)...)
		path := filepath.Dir(filepath.Dir(filepath.Dir(p.path))) + "/foo_[REDACTED]"
		check(p, "This profile uses "+masked+".\nCreate an API key in the dashboard of that environment and copy it.\n\n"+
			notShown+"\n"+badKey+"\n"+notShown+"\n"+
			"Checking the key with "+masked+"\nThe key works (owner key kz_live_77777777…).\n\n"+
			"Replaced the key of profile foo_[REDACTED] (was kz_mint_66666666…).\n"+
			"The key is stored as plain text in "+path+", readable only by your user.\nRemove it with: kai auth logout\n"+
			"Warning: the key is saved in "+path+", but kai could not confirm that the change is on disk (EIO). After a crash or a power loss the previous file could come back. Check with: kai auth status\n")
		if p.out.String() != mode.out {
			t.Errorf("%s: stdout %q", mode.flag, &p.out)
		}
		if got := p.saved(profile); got != (config.Profile{APIKey: key, BaseURL: base}) { // masked on the screen only
			t.Errorf("saved %+v", got)
		}
		if len(p.requests) != 1 || !strings.HasPrefix(p.requests[0], "GET "+base+"/v1/akuma/sources ") {
			t.Errorf("requests %q", p.requests)
		}

		// The logins that ask nobody print the name as they always have.
		raw := strings.Replace(mode.out, "foo_[REDACTED]", profile, 1)
		if out, diag := run(t, 0, "piped\n", mode.flag, "--profile", profile, "login", "--api-key-stdin"); out != raw || diag != "" {
			t.Errorf("--api-key-stdin: %q %q", out, diag)
		}
		if out, diag := run(t, 0, "", mode.flag, "--profile", profile, "login", "--api-key", "flag"); out != raw || diag != "" {
			t.Errorf("--api-key: %q %q", out, diag)
		}
		t.Setenv("KAIZEN_API_KEY", "environment")
		if out, diag := run(t, 0, "", mode.flag, "--profile", profile, "login"); out != raw || diag != "" {
			t.Errorf("KAIZEN_API_KEY: %q %q", out, diag)
		}
	}

	for status, want := range map[int]string{
		401: "\nkai: The API at " + masked + " did not accept this key. Nothing was saved.\n",
		403: "\nkai: The API at " + masked + " refused this key (403). Nothing was saved.\n",
		404: "\nkai: " + masked + " did not answer like the Kaizen API. Nothing was saved.\n",
		500: "\nkai: Could not check the key with " + masked + ": server error. Nothing was saved. Try again, or pipe the key to 'kai --profile <name> auth login --api-key-stdin --base-url <url>', which saves without a check.\n",
	} {
		p := login(key)
		p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(status, `{}`) }
		p.runs(1, args...)
		check(p, want)
	}

	p := login(key)
	p.save(profile, old, "https://s.example")
	p.answer = func(*http.Request) (*http.Response, error) {
		p.writeFile(profile, old, base)
		return jsonResponse(200, emptyList)
	}
	p.runs(1, "--profile", profile, "login")
	check(p, "\nkai: Profile foo_[REDACTED] changed while the key was being checked. Nothing was saved. Run kai login again.\n")

	p = login()
	p.writeFile(profile, old, "http://"+secret)
	p.runs(2, "--profile", profile, "login")
	check(p, "kai: The base URL saved in profile foo_[REDACTED] is not valid: "+config.ErrBaseURL.Error()+". Replace it with: kai login --base-url <url>\n")

	p = login()
	p.writeRaw(`{"active_profile":"wo\ud800rk","profiles":{}}`)
	p.runs(2, "login")
	check(p, "kai: The name of the active profile in "+filepath.Dir(filepath.Dir(filepath.Dir(p.path)))+"/foo_[REDACTED] is not valid UTF-8. Choose a profile with: kai login --profile <name>\n")

	// When the profile file cannot be read, nobody knows yet whether the login will
	// ask. So that error goes through Write, which finds a complete key in the path.
	p = login()
	dir := filepath.Join(t.TempDir(), "foo_"+issued("live", "9"))
	t.Setenv("XDG_CONFIG_HOME", dir)
	p.path = filepath.Join(dir, "kai", "config.json")
	p.save(profile, old, "")
	if err := os.Chmod(p.path, 0644); err != nil {
		t.Fatal(err)
	}
	p.runs(1, "--profile", profile, "login")
	check(p, "kai: insecure config permissions: run chmod 600 \""+filepath.Dir(dir)+"/foo_[REDACTED]\n")
}

// A key inside a password does not hide the end of the credential around it.
func TestLoginMasksOverlappingCredentials(t *testing.T) {
	key, old := issued("live", "7"), issued("mint", "6")
	for profile, masked := range map[string]string{
		"https://alice:private_kz_live_example@api.example.com/v2": "https[REDACTED]api.example.com/v2",
		"alice:private_kz_live_example@tcp(db)/app":                "[REDACTED]",
		"https://api.example.com/@team/v2":                         "https://api.example.com/@team/v2",
		"workz_123":                                                "workz_123",
	} {
		for flag, out := range map[string]string{"--json=false": "Saved profile " + masked + "\n", "--json": `"Saved profile ` + masked + "\"\n"} {
			p := atTerminal(t, key)
			p.save(profile, old, "")
			p.runs(0, flag, "--profile", profile, "login")
			if p.out.String() != out || !strings.Contains(p.diag.String(), "\nReplaced the key of profile "+masked+" (was kz_mint_66666666…).\n") {
				t.Errorf("%s %s: stdout %q, stderr\n%s", flag, profile, &p.out, &p.diag)
			}
			if p.saved(profile).APIKey != key {
				t.Errorf("%s: not saved", profile)
			}
		}
	}
}

// The unmasked way to the terminal takes constants and the public prefix of a
// key. The compiler refuses a string variable as words, but not a conversion.
func TestOnlyWordsAreNotMasked(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	var plain, conversions []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			fn, _ := decl.(*ast.FuncDecl)
			ast.Inspect(decl, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				switch of := call.Fun.(type) {
				case *ast.SelectorExpr:
					if of.Sel.Name == "Plain" {
						plain = append(plain, fn.Name.Name)
					}
				case *ast.Ident:
					if of.Name == "words" {
						conversions = append(conversions, fn.Name.Name)
					}
				}
				return true
			})
		}
	}
	// Write is that of plainDiag, for the fixed text of ReadSecret.
	if strings.Join(plain, " ") != "tell tell Write" || strings.Join(conversions, " ") != "publicPrefix" {
		t.Errorf("Plain in %q, words in %q", plain, conversions)
	}
}

// wrapSecrets notes what the redacting writer knows when each prompt starts.
func wrapSecrets(next func(context.Context, *os.File, io.Writer, string, string) (string, error), seen *[][]string) func(context.Context, *os.File, io.Writer, string, string) (string, error) {
	return func(ctx context.Context, in *os.File, w io.Writer, intro, label string) (string, error) {
		*seen = append(*seen, append([]string(nil), w.(plainDiag).c.diag.Secrets...))
		return next(ctx, in, w, intro, label)
	}
}

func TestLoginPromptErrors(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
		text string
	}{
		{prompt.ErrTerminalChanged, 1, "kai: The terminal changed while the key was being read, so what you typed may have been shown. Nothing was saved. If the key was visible, revoke it in the dashboard and create a new one.\n"},
		{prompt.ErrInterrupted, 130, ""},
		{prompt.ErrNotTerminal, 2, "kai: kai login needs a terminal. In scripts, pipe the key to 'kai auth login --api-key-stdin'.\n"},
		{prompt.ErrNotRestored, 1, "kai: Nothing was saved. Run kai login again.\n"},
		{prompt.ErrEcho, 1, "kai: kai could not turn off echo on this terminal, so it did not ask for the key. Nothing was saved. You can pipe the key to 'kai auth login --api-key-stdin' instead.\n"},
		{io.EOF, 1, "kai: The key was not read to the end of the line. Nothing was saved. Run kai login again.\n"},
	} {
		p := atTerminal(t, fmt.Errorf("%w: %w", tc.err, syscall.EIO))
		p.runs(tc.code, "login")
		if !strings.HasSuffix(p.diag.String(), notShown+"\n"+tc.text) {
			t.Errorf("%v: %q", tc.err, p.diag.String())
		}
		p.savedNothing()
		if len(p.requests) != 0 {
			t.Errorf("%v: requests %q", tc.err, p.requests)
		}
	}
}

// The new file is in place, and only its directory could not be synced.
func TestInteractiveLoginNotSynced(t *testing.T) {
	key := issued("live", "7")
	p := atTerminal(t, key)
	p.save("work", issued("live", "6"), "")
	swap(t, &saveKey, func(c *config.Config, ctx context.Context, name string, inherited bool, profile config.Profile, checked string) (string, error) {
		replaced, err := (*config.Config).LoginChecked(c, ctx, name, inherited, profile, checked)
		if err != nil {
			t.Error(err)
		}
		return replaced, fmt.Errorf("%w: %w", config.ErrNotSynced, &os.PathError{Op: "sync", Path: "kai", Err: syscall.EIO})
	})
	p.runs(0, "login")
	if p.out.String() != "Saved profile work\n" || p.saved("work").APIKey != key {
		t.Fatalf("stdout %q", &p.out)
	}
	for _, want := range []string{
		"\nReplaced the key of profile work (was kz_live_66666666…).\n",
		"\nWarning: the key is saved in " + p.path + ", but kai could not confirm that the change is on disk (EIO). After a crash or a power loss the previous file could come back. Check with: kai auth status\n",
	} {
		if !strings.Contains(p.diag.String(), want) {
			t.Errorf("no %q in %s", want, &p.diag)
		}
	}
}

// KAIZEN_PROFILE goes before the active profile. So while it names another one, a
// command without --profile would not act on the profile that was just saved.
func TestLoginNamesCommandsForTheSavedProfile(t *testing.T) {
	const plain, targeted, neutral = ": kai %s", ": kai --profile NAME %s", ": kai --profile <name> %s"
	key := issued("live", "7")
	for _, tc := range []struct{ environment, profile, want string }{
		{"", "work", plain}, {" \t", "work", plain}, {"work", "work", plain}, {" work ", "work", plain}, {"my work", "my work", plain},
		{"personal", "work", targeted}, {"Work", "work", targeted}, {"wo\xffrk", "work", targeted}, {"personal", "a.B_c-9", targeted}, {"personal", "-x", targeted},
		{"personal", "workz_123", targeted},
		{"personal", "bad;rm -rf /", neutral}, {"personal", "my work", neutral}, {"personal", "$(id)", neutral}, {"personal", "it's", neutral},
		{"personal", "work\nkai", neutral}, {"personal", "w\u00f6rk", neutral}, {"personal", "a/b", neutral},
		{"personal", "kz_live_secret1234567890", neutral}, {"personal", "foo_kzt_v1.secret1234567890", neutral}, {"personal", "user:secret1234567890@tcp(db)/app", neutral},
	} {
		p := atTerminal(t, key)
		p.save("personal", "p", "")
		t.Setenv("KAIZEN_PROFILE", tc.environment)
		swap(t, &saveKey, func(c *config.Config, ctx context.Context, name string, inherited bool, profile config.Profile, checked string) (string, error) {
			replaced, err := (*config.Config).LoginChecked(c, ctx, name, inherited, profile, checked)
			return replaced, errors.Join(err, config.ErrNotSynced, syscall.EIO)
		})
		p.runs(0, "--profile", tc.profile, "login")
		end := func(command string) string {
			return strings.Replace(fmt.Sprintf(tc.want, command), "NAME", tc.profile, 1) + "\n"
		}
		want := "\nThe key is stored as plain text in " + p.path + ", readable only by your user.\nRemove it with" + end("auth logout") +
			"Warning: the key is saved in " + p.path + ", but kai could not confirm that the change is on disk (EIO). After a crash or a power loss the previous file could come back. Check with" + end("auth status")
		if !strings.HasSuffix(p.diag.String(), want) || strings.Contains(p.out.String()+p.diag.String(), "secret1234567890") {
			t.Errorf("%q with KAIZEN_PROFILE=%q: stdout %q, no %q in\n%s", tc.profile, tc.environment, &p.out, want, &p.diag)
		}
		if tc.want == neutral {
			continue
		}
		// The commands do what they are for.
		arguments := func(command string) []string {
			line := strings.Replace(fmt.Sprintf(tc.want, command), "NAME", tc.profile, 1)
			return strings.Fields(strings.TrimPrefix(line, ": kai "))
		}
		p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(200, `{"status":"ok"}`) }
		if out, _ := run(t, 0, "", arguments("auth status")...); !strings.Contains(out, fmt.Sprintf(`"profile": %q`, tc.profile)) || !strings.Contains(out, `"keyPrefix": "kz_live_77777777…"`) {
			t.Errorf("%q with KAIZEN_PROFILE=%q: status %s", tc.profile, tc.environment, out)
		}
		run(t, 0, "", arguments("auth logout")...)
		if p.saved(tc.profile) != (config.Profile{}) || p.saved("personal").APIKey != "p" {
			t.Errorf("%q with KAIZEN_PROFILE=%q: left %+v and %+v", tc.profile, tc.environment, p.saved(tc.profile), p.saved("personal"))
		}
	}
}

// hintFile is a profile file with the profile of a login and one called personal.
func hintFile(t *testing.T, active, profile, base string) string {
	t.Helper()
	data, err := json.Marshal(config.Config{ActiveProfile: active, Profiles: map[string]config.Profile{
		"personal": {APIKey: "p", BaseURL: "https://personal.example"}, profile: {APIKey: "old", BaseURL: base},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Replace(string(data), "DAMAGED", "\xff", 1)
}

// A command that a login suggests acts on the profile of that login, also when
// another one is active or in KAIZEN_PROFILE. Followed as it stands, it would
// otherwise replace or remove the key of that other profile.
func TestLoginHintsKeepTheProfile(t *testing.T) {
	const good, moved = "https://s.example", "https://moved.example"
	const plain, neutral = "kai", "kai --profile <name>"
	failing := func(err error) func(*testing.T, *person) {
		return func(_ *testing.T, p *person) { p.lines = []any{err} }
	}
	answering := func(status int) func(*testing.T, *person) {
		return func(_ *testing.T, p *person) {
			p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(status, `{}`) }
		}
	}
	for _, tc := range []struct{ active, environment, profile, kai string }{
		{"personal", "", "work", "kai --profile work"}, {"personal", " \t", "work", "kai --profile work"},
		{"work", "personal", "work", "kai --profile work"}, {"personal", "personal", "work", "kai --profile work"},
		{"", "", "work", "kai --profile work"}, {"work", "", "default", "kai --profile default"},
		{"personal", "", "bearer", "kai --profile bearer"}, {"personal", "", "workz_123", "kai --profile workz_123"},

		{"work", "", "work", plain}, {"personal", "work", "work", plain}, {"personal", " work ", "work", plain},
		{"", "", "default", plain}, {"my work", "", "my work", plain},

		{"personal", "", "my work", neutral}, {"my work", "personal", "my work", neutral}, {"personal", "", "$(id)", neutral},
		{"personal", "", "a;rm -rf b", neutral}, {"personal", "", "it's", neutral}, {"personal", "", "work\nkai", neutral},
		{"personal", "", "w\u00f6rk", neutral}, {"personal", "", "%k%s", neutral},
		{"personal", "", "kz_live_secret1234567890", neutral}, {"work", "personal", "foo_kzt_v1.secret1234567890", neutral},
		{"personal", "", "user:secret1234567890@tcp(db)/app", neutral},
	} {
		for name, hint := range map[string]struct {
			base  string // of the profile
			with  func(*testing.T, *person)
			flags string
			code  int
			want  string // the end of the diagnostic stream, with KAI for the command
		}{
			"bad base URL":     {"http://canary.example", nil, "", 2, " is not valid: " + config.ErrBaseURL.Error() + ". Replace it with: KAI login --base-url <url>\n"},
			"damaged base URL": {"https://host/DAMAGED", nil, "", 2, " is not valid: base URL must be valid UTF-8. Replace it with: KAI login --base-url <url>\n"},
			"no terminal": {good, func(t *testing.T, _ *person) {
				swap(t, &hasTerminal, func(any) bool { return false })
			}, "", 2, "kai: kai login needs a terminal. In scripts, pipe the key to 'KAI auth login --api-key-stdin'.\n"},
			"key from a terminal": {good, nil, "--api-key-stdin", 2, "kai: refusing to read an API key from a terminal where it could be echoed. Pipe the key to 'KAI auth login --api-key-stdin' or redirect a file. At a terminal, run 'KAI login' and paste the key at the hidden prompt.\n"},
			"terminal gone":       {good, failing(prompt.ErrNotTerminal), "", 2, "\nkai: kai login needs a terminal. In scripts, pipe the key to 'KAI auth login --api-key-stdin'.\n"},
			"not restored":        {good, failing(prompt.ErrNotRestored), "", 1, "\nkai: Nothing was saved. Run KAI login again.\n"},
			"echo":                {good, failing(prompt.ErrEcho), "", 1, " Nothing was saved. You can pipe the key to 'KAI auth login --api-key-stdin' instead.\n"},
			"end of input":        {good, failing(io.EOF), "", 1, " Nothing was saved. Run KAI login again.\n"},
			"not checked":         {good, answering(429), "", 1, ": rate limited. Nothing was saved. Try again, or pipe the key to 'KAI auth login --api-key-stdin', which saves without a check.\n"},
			"moved": {good, func(t *testing.T, p *person) {
				p.answer = func(*http.Request) (*http.Response, error) {
					p.writeRaw(hintFile(t, tc.active, tc.profile, moved))
					return jsonResponse(200, emptyList)
				}
			}, "", 1, " changed while the key was being checked. Nothing was saved. Run KAI login again.\n"},
			// Another process chooses another active profile while this one waits.
			"switched": {good, func(t *testing.T, p *person) {
				p.answer = func(*http.Request) (*http.Response, error) {
					p.writeRaw(hintFile(t, "switched", tc.profile, good))
					return jsonResponse(500, `{}`)
				}
			}, "", 1, ": server error. Nothing was saved. Try again, or pipe the key to 'KAI auth login --api-key-stdin', which saves without a check.\n"},
		} {
			p := atTerminal(t, issued("live", "7"))
			t.Setenv("KAIZEN_PROFILE", tc.environment)
			p.writeRaw(hintFile(t, tc.active, tc.profile, hint.base))
			if hint.with != nil {
				hint.with(t, p)
			}
			p.runs(hint.code, append([]string{"--profile", tc.profile, "login"}, strings.Fields(hint.flags)...)...)
			kai := tc.kai
			if name == "switched" && kai == plain && strings.TrimSpace(tc.environment) == "" {
				if kai = "kai --profile " + tc.profile; tc.profile == "my work" {
					kai = neutral
				}
			}
			if want := strings.ReplaceAll(hint.want, "KAI", kai); !strings.HasSuffix(p.diag.String(), want) || strings.Contains(p.diag.String(), "secret1234567890") {
				t.Errorf("%s, %+v: no %q in\n%s", name, tc, want, &p.diag)
			}
			if p.saved(tc.profile).APIKey != "old" || p.saved("personal").APIKey != "p" {
				t.Errorf("%s, %+v: a key was saved", name, tc)
			}
		}

		// The suggested command, with the placeholders filled in and nothing else.
		p := atTerminal(t, issued("live", "7"), issued("live", "7"))
		t.Setenv("KAIZEN_PROFILE", tc.environment)
		t.Setenv("KAIZEN_API_BASE_URL", moved)
		p.writeRaw(hintFile(t, tc.active, tc.profile, "http://canary.example"))
		p.runs(2, "--profile", tc.profile, "login")
		_, command, _ := strings.Cut(strings.TrimSpace(p.diag.String()), ". Replace it with: kai ")
		args := strings.Fields(command)
		for i, arg := range args {
			args[i] = strings.NewReplacer("<url>", good, "<name>", tc.profile).Replace(arg)
		}
		p.runs(0, args...)
		if p.saved(tc.profile) != (config.Profile{APIKey: issued("live", "7"), BaseURL: good}) || p.saved("personal") != (config.Profile{APIKey: "p", BaseURL: "https://personal.example"}) {
			t.Errorf("%+v: %q left %+v and %+v", tc, args, p.saved(tc.profile), p.saved("personal"))
		}

		// The notice before the prompt, in a run that saves.
		p.writeRaw(hintFile(t, tc.active, tc.profile, good))
		p.runs(0, "--profile", tc.profile, "login")
		if want := "KAIZEN_API_BASE_URL is set, but a saved profile does not use it. To save a profile for that API, run " + tc.kai + " login with --base-url.\n"; !strings.HasPrefix(p.diag.String(), want) {
			t.Errorf("%+v: no %q in\n%s", tc, want, &p.diag)
		}
	}
}

// syncDir is that of config. Nothing else makes only the sync of the directory fail.
//
//go:linkname syncDir github.com/kaizen-ai-systems/kai-cli/internal/config.syncDir
var syncDir func(*os.File) error

// After a save that was not synced, the file that it replaced can come back, and
// with it the profile that was active in it. That is the file under the lock, and
// not the one that the login read at its start: another process can choose another
// active profile while the key is being checked.
func TestLoginHintsAfterASaveThatWasNotSynced(t *testing.T) {
	const s = "https://s.example"
	for _, tc := range []struct{ active, during, environment, flag, profile, kai string }{
		{"personal", "personal", "", "work", "work", "kai --profile work"}, {"work", "work", "", "work", "work", "kai"},
		{"personal", "personal", "", "my work", "my work", "kai --profile <name>"},
		// The login takes its profile from the file, or from the flag.
		{"work", "personal", "", "", "work", "kai --profile work"}, {"work", "personal", "", "work", "work", "kai --profile work"},
		{"my work", "personal", "", "", "my work", "kai --profile <name>"}, {"work", "", "", "", "work", "kai --profile work"},
		{"personal", "work", "", "work", "work", "kai"}, {"", "personal", "", "", "default", "kai --profile default"}, {"personal", "", "", "default", "default", "kai"},
		// KAIZEN_PROFILE goes before the active profile in both files.
		{"work", "personal", "work", "", "work", "kai"}, {"work", "work", "personal", "work", "work", "kai --profile work"},
	} {
		p := atTerminal(t, issued("live", "7"))
		t.Setenv("KAIZEN_PROFILE", tc.environment)
		p.writeRaw(hintFile(t, tc.active, tc.profile, s))
		replaced := hintFile(t, tc.during, tc.profile, s)
		p.answer = func(*http.Request) (*http.Response, error) {
			p.writeRaw(replaced)
			return jsonResponse(200, emptyList)
		}
		broken := true
		swap(t, &syncDir, func(dir *os.File) error {
			if broken {
				return syscall.EIO
			}
			return dir.Sync()
		})
		args := []string{"login"}
		if tc.flag != "" {
			args = append(args, "--profile", tc.flag)
		}
		p.runs(0, args...)
		broken = false
		if p.out.String() != "Saved profile "+tc.profile+"\n" || p.saved(tc.profile).APIKey != issued("live", "7") {
			t.Errorf("%+v: stdout %q, saved %+v", tc, &p.out, p.saved(tc.profile))
		}
		want := "\nRemove it with: " + tc.kai + " auth logout\n" +
			"Warning: the key is saved in " + p.path + ", but kai could not confirm that the change is on disk (EIO). After a crash or a power loss the previous file could come back. Check with: " + tc.kai + " auth status\n"
		if !strings.HasSuffix(p.diag.String(), want) {
			t.Errorf("%+v: no %q in\n%s", tc, want, &p.diag)
			continue
		}
		// Both commands are for the profile of this login, whichever file is there.
		saved, err := os.ReadFile(p.path)
		if err != nil {
			t.Fatal(err)
		}
		p.answer = func(*http.Request) (*http.Response, error) { return jsonResponse(200, `{"status":"ok"}`) }
		_, hints, _ := strings.Cut(p.diag.String(), "\nRemove it with: kai")
		logout, _, _ := strings.Cut(hints, "\n")
		_, status, _ := strings.Cut(hints, " Check with: kai")
		for _, file := range []string{string(saved), replaced} {
			p.writeRaw(file)
			if out, _ := run(t, 0, "", follow(status, tc.profile, "")...); !strings.Contains(out, fmt.Sprintf(`"profile": %q`, tc.profile)) {
				t.Errorf("%+v: status %s", tc, out)
			}
			run(t, 0, "", follow(logout, tc.profile, "")...)
			if p.saved(tc.profile) != (config.Profile{}) || p.saved("personal").APIKey != "p" {
				t.Errorf("%+v: left %+v and %+v", tc, p.saved(tc.profile), p.saved("personal"))
			}
		}
	}
}

// follow gives the arguments of a suggested command, with the placeholders filled in
// and nothing else.
func follow(command, name, url string) []string {
	args := strings.Fields(command)
	for i, arg := range args {
		args[i] = strings.NewReplacer("<url>", url, "<name>", name).Replace(arg)
	}
	return args
}

// suggested finds the commands that save a key in an error of the login.
var suggested = regexp.MustCompile(`(?:'|Run )(kai (?:--profile \S+ )?(?:auth )?login.*?)(?:'| again\.)`)

// A command that a login suggests saves the key for the endpoint of that login.
// Without --base-url it would go to the endpoint that the profile has: a key for
// staging would replace that of production.
func TestLoginHintsKeepTheBaseURL(t *testing.T) {
	const production, staging, flag = "https://production.example", "https://staging.example", " --base-url <url>"
	key := issued("live", "7")
	failing := func(err error) func(*testing.T, *person) {
		return func(_ *testing.T, p *person) { p.lines[0] = err }
	}
	answering := func(answer func(*http.Request) (*http.Response, error)) func(*testing.T, *person) {
		return func(_ *testing.T, p *person) { p.answer = answer }
	}
	const pipe, again = "KAI auth login --api-key-stdin", "KAI login"
	for name, tc := range map[string]struct {
		with     func(*testing.T, *person)
		flags    string
		code     int
		commands string // that are suggested, with KAI for the command and its profile
	}{
		"503":     {answering(func(*http.Request) (*http.Response, error) { return jsonResponse(503, `{}`) }), "", 1, pipe},
		"429":     {answering(func(*http.Request) (*http.Response, error) { return jsonResponse(429, `{}`) }), "", 1, pipe},
		"network": {answering(func(*http.Request) (*http.Response, error) { return nil, errors.New("refused") }), "", 1, pipe},
		"timeout": {answering(func(*http.Request) (*http.Response, error) { return nil, context.DeadlineExceeded }), "", 1, pipe},
		"no terminal": {func(t *testing.T, _ *person) {
			swap(t, &hasTerminal, func(any) bool { return false })
		}, "", 2, pipe},
		"terminal gone":       {failing(prompt.ErrNotTerminal), "", 2, pipe},
		"echo":                {failing(prompt.ErrEcho), "", 1, pipe},
		"not restored":        {failing(prompt.ErrNotRestored), "", 1, again},
		"end of input":        {failing(io.EOF), "", 1, again},
		"key from a terminal": {nil, "--api-key-stdin", 2, pipe + "|" + again},
		"key from a terminal, KAIZEN_API_KEY": {func(t *testing.T, _ *person) {
			t.Setenv("KAIZEN_API_KEY", "environment")
		}, "--api-key-stdin", 2, pipe},
	} {
		for _, from := range []struct{ active, profile, kai string }{
			{"work", "work", "kai"}, {"personal", "work", "kai --profile work"}, {"personal", "my work", "kai --profile <name>"},
		} {
			for _, url := range []string{"", staging} {
				p := atTerminal(t, key)
				file := hintFile(t, from.active, from.profile, production)
				p.writeRaw(file)
				if tc.with != nil {
					tc.with(t, p)
				}
				args, want := append([]string{"--profile", from.profile, "login"}, strings.Fields(tc.flags)...), tc.commands
				if url != "" {
					args = append(args, "--base-url", url)
					want = strings.ReplaceAll(want, "|", flag+"|") + flag
				}
				p.runs(tc.code, args...)
				if now, err := os.ReadFile(p.path); err != nil || string(now) != file {
					t.Fatalf("%s, %+v: the file changed to %s, %v", name, from, now, err)
				}
				_, text, _ := strings.Cut("\n"+p.diag.String(), "\nkai: ")
				var commands []string
				for _, match := range suggested.FindAllStringSubmatch(text, -1) {
					commands = append(commands, match[1])
				}
				if got := strings.Join(commands, "|"); got != strings.ReplaceAll(want, "KAI", from.kai) {
					t.Errorf("%s, %+v, --base-url %q: suggests %q in %q", name, from, url, got, text)
				}

				// Followed, each of them saves the key for the endpoint of this login.
				for _, command := range commands {
					p := atTerminal(t, key)
					p.writeRaw(file)
					args := follow(strings.TrimPrefix(command, "kai "), from.profile, url)
					if strings.Contains(command, "--api-key-stdin") {
						run(t, 0, key+"\n", args...)
					} else {
						p.runs(0, args...)
					}
					if got, want := p.saved(from.profile), (config.Profile{APIKey: key, BaseURL: cmp.Or(url, production)}); got != want || p.saved("personal") != (config.Profile{APIKey: "p", BaseURL: "https://personal.example"}) {
						t.Errorf("%s, %+v: %q left %+v and %+v", name, from, args, got, p.saved("personal"))
					}
				}
			}
		}
	}

	// Another process can damage the name of the active profile during the check.
	p := atTerminal(t, key)
	p.save("work", "old", production)
	p.answer = func(*http.Request) (*http.Response, error) {
		p.writeRaw(`{"active_profile":"wo\ud800rk","profiles":{"work":{"api_key":"old","base_url":"` + production + `"}}}`)
		return jsonResponse(200, emptyList)
	}
	p.runs(1, "login", "--base-url", staging)
	if !strings.HasSuffix(p.diag.String(), " Nothing was saved. Run kai --profile work login --base-url <url> again.\n") {
		t.Error(p.diag.String())
	}
}

// A login at a terminal saves the key in KAIZEN_API_KEY and asks nobody. So while
// there is one, the refusal of --api-key-stdin does not send the user there.
func TestLoginRefusalWithAKeyInTheEnvironment(t *testing.T) {
	const refusal = "kai: refusing to read an API key from a terminal where it could be echoed. Pipe the key to '"
	const prompted, unset = "' or redirect a file. At a terminal, run '%s' and paste the key at the hidden prompt.\n", "' or redirect a file. KAIZEN_API_KEY is set. To use the hidden prompt, unset it first.\n"
	for _, login := range []string{"login", "auth login"} {
		for _, tc := range []struct{ flags, pipe, login string }{
			{"", "kai auth login --api-key-stdin", "kai login"},
			{"--profile work", "kai --profile work auth login --api-key-stdin", "kai --profile work login"},
			{"--profile work --base-url https://user:canary@host", "kai --profile work auth login --api-key-stdin --base-url <url>", "kai --profile work login --base-url <url>"},
		} {
			for _, environment := range []string{"unset", "", " \t", "canary", " canary\n"} {
				p := atTerminal(t)
				p.save("personal", "p", "")
				if environment != "unset" {
					t.Setenv("KAIZEN_API_KEY", environment)
				}
				want := refusal + tc.pipe + fmt.Sprintf(prompted, tc.login)
				if strings.Contains(environment, "canary") {
					want = refusal + tc.pipe + unset
				}
				p.asksNobody(want, strings.Fields(login+" --api-key-stdin "+tc.flags)...)
			}
		}
	}

	// What the text says: the variable would be saved unchecked, and without it there
	// is a prompt.
	key := issued("live", "7")
	p := atTerminal(t, key)
	t.Setenv("KAIZEN_API_KEY", "environment")
	p.runs(0, "login")
	if p.prompts != 0 || len(p.requests) != 0 || p.saved("default").APIKey != "environment" {
		t.Errorf("%d prompts, requests %q, saved %+v", p.prompts, p.requests, p.saved("default"))
	}
	unsetenv(t, "KAIZEN_API_KEY")
	p.runs(0, "login")
	if p.prompts != 1 || len(p.requests) != 1 || p.saved("default").APIKey != key {
		t.Errorf("%d prompts, requests %q, saved %+v", p.prompts, p.requests, p.saved("default"))
	}
}

func TestLoginInterruptedDuringTheCheck(t *testing.T) {
	p := atTerminal(t, issued("live", "7"))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p.answer = func(req *http.Request) (*http.Response, error) {
		cancel()
		<-req.Context().Done()
		return nil, req.Context().Err()
	}
	if code := Run(ctx, []string{"login"}, p.in, &p.out, &p.diag, "dev"); code != 130 {
		t.Fatalf("exit %d", code)
	}
	p.savedNothing()
}
