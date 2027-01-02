package cli

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/kai-cli/internal/prompt"
)

// The interactive login keeps the invariants L1 to L6 at the top of
// internal/prompt/prompt.go. The words that ask for the key are only in keyIntro
// and keyLabel, which only prompt.ReadSecret writes.

// keyPage is the only address that kai gives to a browser.
const keyPage = "https://www.kaizenaisystems.com/dashboard/keys"

const (
	keyIntro = "Paste the key here and press Enter. What you paste is not shown.\n"
	keyLabel = "API key: "

	maxKeyTries = 3
	notAKey     = "That is not a Kaizen API key (kz_live_ or kz_mint_ and 64 hex characters). Nothing was saved."
	pipeTheKey  = "pipe the key to '%k auth login --api-key-stdin%u'"
)

// Tests replace these.
var (
	readSecret    = prompt.ReadSecret
	hasTerminal   = provenTerminal
	launchBrowser = startBrowser
	saveKey       = (*config.Config).LoginChecked
)

// provenTerminal asks the system for the terminal state of stream. isTerminal
// takes every character device for a terminal, /dev/null too.
func provenTerminal(stream any) bool {
	file, ok := stream.(*os.File)
	return ok && prompt.IsTerminal(file)
}

// words is a text of the flow, with %s where a value goes, %k where a command that
// the user can run begins, see target, and %u where a command that saves a key
// takes its base URL, see sameBaseURL. A constant becomes one by itself. Everything
// else needs a conversion, and the only one is for the public prefix of a key. So no
// value gets into the words, which are not masked.
type words string

// loginResult is a key that the interactive flow has saved.
type loginResult struct {
	saved string // the one line for stdout
	notes func() // writes to the diagnostic stream, after that line
}

// loginError ends the interactive flow. Its text is empty when ReadSecret has
// written one.
type loginError struct {
	exit   int
	text   words
	values []string
}

func loginFailure(exit int, text words, values ...string) error {
	return loginError{exit, text, values}
}

// Error masks nothing. The user gets this error from tell.
func (e loginError) Error() string {
	text := strings.NewReplacer("%k", "kai", "%u", "").Replace(string(e.text))
	for _, value := range e.values {
		text = strings.Replace(text, "%s", value, 1)
	}
	return text
}

// login serves both "kai login" and "kai auth login".
func (c *command) login(args []string) (any, error) {
	var stdin, noBrowser bool
	c.flags.BoolVar(&stdin, "api-key-stdin", false, "read one API key from a pipe or redirected file")
	c.flags.BoolVar(&noBrowser, "no-browser", false, "print the address of the key page and start no browser")
	if err := c.parse(args, 0); err != nil {
		return nil, err
	}
	if stdin {
		if c.has("api-key") {
			return nil, usageError("choose --api-key or --api-key-stdin")
		}
		var atTerminal words = "At a terminal, run '%k login%u' and paste the key at the hidden prompt."
		if strings.TrimSpace(os.Getenv("KAIZEN_API_KEY")) != "" { // which that command would save, and ask nobody
			atTerminal = "KAIZEN_API_KEY is set. To use the hidden prompt, unset it first."
		}
		key, err := c.readSecretLine(loginFailure(2, "refusing to read an API key from a terminal where it could be echoed. Pipe the key to '%k auth login --api-key-stdin%u' or redirect a file. "+atTerminal))
		if err != nil {
			return nil, err
		}
		if key == "" {
			return nil, usageError("empty API key on stdin")
		}
		c.settings.APIKey = key
	} else if !c.has("api-key") {
		c.settings.APIKey = os.Getenv("KAIZEN_API_KEY")
	}
	given := c.settings.APIKey != "" // a key of white space was given, and is none
	c.settings.APIKey = strings.TrimSpace(c.settings.APIKey)
	if c.settings.APIKey == "" {
		if !given && terminalSession(c) {
			return c.interactiveLogin(noBrowser)
		}
		return nil, usageError("provide --api-key-stdin or KAIZEN_API_KEY")
	}
	c.diag.Secrets = append(c.diag.Secrets, c.settings.APIKey)
	return "Saved profile " + c.profile, c.cfg.Login(c.ctx, c.profile, c.settings)
}

func (c *command) interactiveLogin(noBrowser bool) (any, error) {
	// The profile file would keep the key under another name, which can be that of
	// another profile.
	if !utf8.ValidString(c.profile) {
		return nil, usageError("the profile name must be valid UTF-8")
	}
	// encoding/json makes a valid name of every one in the file, also of a damaged
	// one.
	if c.inherited && c.cfg.ActiveProfileDamaged() {
		return nil, loginFailure(2, "The name of the active profile in %s is not valid UTF-8. Choose a profile with: kai login --profile <name>%u", c.cfg.Path())
	}
	endpoint, err := c.loginEndpoint()
	if err != nil {
		return nil, err
	}
	// Without a terminal behind the diagnostic stream nobody would see the prompt.
	in, _ := c.in.(*os.File)
	if !hasTerminal(c.in) || !hasTerminal(c.diag.W) {
		return nil, loginFailure(2, needsTerminal)
	}
	c.showKeyPage(endpoint, noBrowser)
	key, err := c.askForKey(in)
	if err != nil {
		return nil, err
	}
	c.tell("Checking the key with %s", endpoint)
	mintOnly, err := checkKey(c.ctx, endpoint, key)
	if err != nil {
		return nil, err
	}
	if mintOnly {
		c.tell("The key works (mint-only key " + publicPrefix(key) + "). It can mint tenant tokens. Most kai commands need an owner key.\n")
	} else {
		c.tell("The key works (owner key " + publicPrefix(key) + ").\n")
	}

	// Without --base-url the profile keeps the base URL that it has, or none.
	profile := config.Profile{APIKey: key}
	if c.has("base-url") {
		profile.BaseURL = endpoint
	}
	replaced, err := saveKey(c.cfg, c.ctx, c.profile, c.inherited, profile, endpoint)
	notSynced := errors.Is(err, config.ErrNotSynced)
	if errors.Is(err, config.ErrProfileChanged) {
		return nil, loginFailure(1, "Profile %s changed while the key was being checked. Nothing was saved. Run %k login%u again.", c.profile)
	}
	if err != nil && !notSynced {
		return nil, err
	}

	return &loginResult{saved: "Saved profile " + output.MaskCredentials(c.profile), notes: func() {
		if replaced != "" && replaced != key {
			c.tell("Replaced the key of profile %s (was "+publicPrefix(replaced)+").", c.profile)
		}
		c.tell("The key is stored as plain text in %s, readable only by your user.", c.cfg.Path())
		c.tell("Remove it with: %k auth logout")
		if notSynced {
			c.tell("Warning: the key is saved in %s, but kai could not confirm that the change is on disk (%s). After a crash or a power loss the previous file could come back. Check with: %k auth status", c.cfg.Path(), output.ErrnoName(err))
		}
	}}, nil
}

const needsTerminal = "kai login needs a terminal. In scripts, " + pipeTheKey + "."

// plainName is a profile name that every shell takes as it is.
var plainName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// target begins a command that acts on the profile of this login, and gives the
// name that follows. Without --profile a command takes the one in KAIZEN_PROFILE or
// else the active one, so when that is another one the command needs the flag. A
// name that a shell would change, or that is not shown in full, is not put into it.
// The command then has a placeholder, because without one it would be a command for
// that other profile.
//
// After a save that was not synced, c.cfg is the file that the save replaced, as it
// was under the lock. So the command still works when that file comes back.
func (c *command) target() (command, name string) {
	if selected, _ := c.cfg.NameForUpdate(""); selected == c.profile {
		return "kai", ""
	}
	if plainName.MatchString(c.profile) && output.MaskCredentials(c.profile) == c.profile {
		return "kai --profile ", c.profile
	}
	return "kai --profile <name>", ""
}

// sameBaseURL is the flag that a command needs to save a key for the endpoint of
// this login. Without it the key would go to the endpoint that the profile has. It
// never repeats the value, which may hold credentials.
func (c *command) sameBaseURL() string {
	if c.has("base-url") {
		return " --base-url <url>"
	}
	return ""
}

// publicPrefix is the one value that may be part of the words.
func publicPrefix(key string) words { return words(output.KeyPrefix(key)) }

// tell writes one line of the flow. The words go out as they are, and each value
// loses what has the form of a credential: an endpoint, a profile name and the
// path of the profile file can each hold one.
func (c *command) tell(line words, values ...string) {
	text := strings.ReplaceAll(string(line)+"\n", "%u", c.sameBaseURL())
	for i, part := range strings.Split(text, "%s") {
		if i > 0 {
			c.diag.Value(values[i-1])
		}
		for j, text := range strings.Split(part, "%k") {
			if j > 0 {
				command, name := c.target()
				c.diag.Plain(command)
				c.diag.Value(name)
			}
			c.diag.Plain(text)
		}
	}
}

// plainDiag lets ReadSecret write its fixed text. A short word that was typed at
// an earlier try is a registered secret. Write would cut it out of that text, and
// the gaps would show what it was.
type plainDiag struct{ c *command }

func (w plainDiag) Write(p []byte) (int, error) { return len(p), w.c.diag.Plain(string(p)) }

// loginEndpoint gives the endpoint that the key is checked with and saved for,
// the one that later commands use with this profile. Nothing was shown yet, and
// an error does not repeat the value, which may hold credentials.
func (c *command) loginEndpoint() (string, error) {
	endpoint, err := c.cfg.LoginEndpoint(c.profile, c.settings.BaseURL)
	if err != nil && c.has("base-url") {
		return "", usageError("--base-url: " + err.Error())
	}
	if err != nil {
		return "", loginFailure(2, "The base URL saved in profile %s is not valid: %s. Replace it with: %k login --base-url <url>", c.profile, err.Error())
	}
	return endpoint, nil
}

// showKeyPage says where to get a key. No line of it asks for input, because
// echo is still on.
func (c *command) showKeyPage(endpoint string, noBrowser bool) {
	if env := os.Getenv("KAIZEN_API_BASE_URL"); env != "" {
		if other, err := config.NormalizeBaseURL(env); err != nil || other != endpoint {
			c.tell("KAIZEN_API_BASE_URL is set, but a saved profile does not use it. To save a profile for that API, run %k login with --base-url.")
		}
	}
	if endpoint != config.DefaultBaseURL {
		c.tell("This profile uses %s.", endpoint)
		c.tell("Create an API key in the dashboard of that environment and copy it.\n")
		return
	}
	open := !noBrowser && canOpenBrowser(runtime.GOOS, os.LookupEnv)
	if open {
		c.tell("Opening " + keyPage + " in your browser.")
	} else {
		c.tell("Open " + keyPage + " in a browser.")
	}
	c.tell("Create an API key there and copy it.\n")
	if open {
		launchBrowser(keyPage) // the address is on the screen if this fails
	}
}

var browserPrograms = map[string]string{"darwin": "open", "linux": "xdg-open"}

// canOpenBrowser reports whether a browser would open in front of the user. CI
// and the SSH variables count when they are set, also to nothing. An empty
// display is none.
func canOpenBrowser(goos string, lookup func(string) (string, bool)) bool {
	if browserPrograms[goos] == "" {
		return false
	}
	for _, name := range []string{"CI", "SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if _, set := lookup(name); set {
			return false
		}
	}
	x11, _ := lookup("DISPLAY")
	wayland, _ := lookup("WAYLAND_DISPLAY")
	return goos != "linux" || x11 != "" || wayland != ""
}

// startBrowser does not wait for the program and gives it no standard stream.
func startBrowser(url string) error {
	path, err := exec.LookPath(browserPrograms[runtime.GOOS])
	if err != nil {
		return err
	}
	cmd := exec.Command(path, url)
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// askForKey returns a key of the issued form.
func (c *command) askForKey(in *os.File) (string, error) {
	for try := 1; ; try++ {
		line, err := readSecret(c.ctx, in, plainDiag{c}, keyIntro, keyLabel)
		if err != nil {
			return "", promptError(err)
		}
		// Before anything else is written. A clipboard can hold another secret.
		key := cleanKey(line)
		c.diag.Secrets, c.typed = append(c.diag.Secrets, line, key), true
		if output.IsIssuedKey(key) {
			return key, nil
		}
		if try == maxKeyTries {
			return "", loginFailure(2, notAKey)
		}
		c.tell(notAKey)
	}
}

func promptError(err error) error {
	switch {
	case errors.Is(err, context.Canceled):
		return err // Run answers it
	case errors.Is(err, prompt.ErrInterrupted):
		return loginFailure(130, "")
	case errors.Is(err, prompt.ErrNotTerminal):
		return loginFailure(2, needsTerminal)
	case errors.Is(err, prompt.ErrTerminalChanged):
		return loginFailure(1, "The terminal changed while the key was being read, so what you typed may have been shown. Nothing was saved. If the key was visible, revoke it in the dashboard and create a new one.")
	case errors.Is(err, prompt.ErrNotRestored):
		return loginFailure(1, "Nothing was saved. Run %k login%u again.")
	case errors.Is(err, prompt.ErrEcho):
		return loginFailure(1, "kai could not turn off echo on this terminal, so it did not ask for the key. Nothing was saved. You can "+pipeTheKey+" instead.")
	}
	return loginFailure(1, "The key was not read to the end of the line. Nothing was saved. Run %k login%u again.")
}

// cleanKey removes white space around the key and the marks that a terminal can
// put around text from the clipboard. Nothing else.
func cleanKey(line string) string {
	line = strings.TrimPrefix(strings.TrimSpace(line), "\x1b[200~")
	return strings.TrimSpace(strings.TrimSuffix(line, "\x1b[201~"))
}
