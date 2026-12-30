// Package cli runs one invocation of kai.
//
// Invariants:
//  1. Only readLine's stdin goroutine may outlive Run on cancellation. Its
//     one buffered send cannot block, and it never writes config or output.
//  2. Run waits for command execution and deferred cleanup before returning
//     an interrupt status. Only main exits the process.
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const usage = `Usage: kai [global flags] <command> [arguments] [flags]
  auth login | status | logout
  sources list | create | sample | sync | delete
  schema export [--dialect postgres|mysql|mariadb] (--name NAME | --source-id ID [--name NAME]) (--db DSN | --db-env NAME | --db-stdin) [--tables LIST | --schemas LIST] [--dry-run]
  query "prompt" (--source ID | --tenant-token-env NAME)
  explain "sql" | --file FILE
  ticket "question" --tenant ID [--schema FILE | --db-env NAME] [--tenant-col NAME] [--out FILE]
  meanings list | suggest | check | confirm | revoke
  tenant-policy get | set | delete
  mint-token SOURCE
  unanswered SOURCE
  metrics list | forget
Use kai <command> [subcommand] --help to list flags.
Avoid secrets in command arguments. They can appear in shell history and process listings.`

type usageError string

func (e usageError) Error() string { return string(e) }

var errVersion = errors.New("show version")

type command struct {
	ctx      context.Context
	in       io.Reader
	out      io.Writer // stdout. Only render and fail write to it
	diag     output.RedactingWriter
	flags    *flag.FlagSet
	supplied map[string]bool
	name     string
	args     []string

	profile       string
	settings      config.Profile
	json, version bool
	schemaDryRun  bool
	timeout       time.Duration

	cfg    *config.Config
	client *kaizen.Client
}

// Run buffers the result until its exit status is known. Only validated API
// responses can reach stdout on a nonzero exit, and only in JSON mode.
func Run(ctx context.Context, args []string, in io.Reader, stdout, stderr io.Writer, version string) (code int) {
	c := &command{ctx: ctx, in: in, out: stdout, diag: output.RedactingWriter{W: stderr}}
	defer func() {
		if err := c.diag.Flush(); err != nil && code == 0 {
			code = 1
		}
	}()
	f := flag.NewFlagSet("kai", flag.ContinueOnError)
	c.flags = f
	f.SetOutput(io.Discard)
	f.StringVar(&c.settings.APIKey, "api-key", "", "API key (prefer KAIZEN_API_KEY or auth login --api-key-stdin)")
	f.StringVar(&c.settings.BaseURL, "base-url", "", "API base URL")
	f.StringVar(&c.profile, "profile", "", "configuration profile")
	f.BoolVar(&c.json, "json", false, "write one JSON value to stdout")
	f.DurationVar(&c.timeout, "timeout", 30*time.Second, "HTTP request timeout")
	f.BoolVar(&c.version, "version", false, "show version")
	result, err := c.execute(args)
	if ctx.Err() != nil {
		return 130
	}
	if errors.Is(err, errVersion) {
		return c.render(stdout, "kai "+version)
	}
	if errors.Is(err, flag.ErrHelp) {
		var help strings.Builder
		if c.name == "ticket" {
			fmt.Fprintln(&help, ticketHelp)
		} else {
			fmt.Fprintln(&help, usage)
		}
		f.SetOutput(&help)
		f.PrintDefaults()
		if c.json {
			return c.render(stdout, map[string]string{"help": help.String()})
		}
		return c.render(stdout, strings.TrimSuffix(help.String(), "\n"))
	}
	if err != nil {
		return c.fail(stdout, err)
	}
	return c.render(stdout, result)
}

func (c *command) execute(args []string) (any, error) {
	if err := c.parseFlags(args); err != nil {
		return nil, err
	}
	args = c.flags.Args()
	if len(args) == 0 {
		return nil, usageError(usage)
	}
	c.name, args = args[0], args[1:]
	switch c.name {
	case "auth", "sources", "schema", "meanings", "tenant-policy", "metrics":
		if err := c.parseFlags(args); err != nil {
			return nil, err
		}
		args = c.flags.Args()
		if len(args) == 0 {
			return nil, usageError(usage)
		}
		c.name += " " + args[0]
		args = args[1:]
	}
	switch c.name {
	case "auth login", "auth status", "auth logout":
		return c.auth(args)
	case "sources list", "sources create", "sources sample", "sources sync", "sources delete":
		return c.sources(args)
	case "schema export":
		return c.schemaExport(args)
	case "query":
		return c.query(args)
	case "explain":
		return c.explain(args)
	case "ticket":
		return c.ticket(args)
	case "meanings list", "meanings suggest", "meanings check", "meanings confirm", "meanings revoke":
		return c.meanings(args)
	case "tenant-policy get", "tenant-policy set", "tenant-policy delete", "mint-token", "unanswered":
		return c.tenant(args)
	case "metrics list", "metrics forget":
		if err := c.parse(args, 1); err != nil {
			return nil, err
		}
		if c.name == "metrics list" {
			return c.client.Akuma.ListMetricDefinitions(c.ctx, c.args[0])
		}
		return c.client.Akuma.ForgetMetricDefinition(c.ctx, c.args[0])
	default:
		return nil, usageError(usage)
	}
}

func (c *command) has(name string) bool { return c.supplied[name] }

func (c *command) parseFlags(args []string) error {
	if err := c.flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError(err.Error())
	}
	if c.version {
		return errVersion
	}
	return nil
}

// parse reads the arguments and, unless the run is local, connects.
func (c *command) parse(args []string, n int) error {
	if err := c.parseArgs(args, n); err != nil || c.schemaDryRun {
		return err
	}
	return c.connect()
}

// FlagSet stops at the first positional. Resume after each positional so both
// "query --source id prompt" and "query prompt --source id" work.
func (c *command) parseArgs(args []string, n int) error {
	for len(args) > 0 {
		if err := c.parseFlags(args); err != nil {
			return err
		}
		rest := c.flags.Args()
		if len(rest) == 0 {
			break
		}
		if i := len(args) - len(rest); i > 0 && args[i-1] == "--" {
			c.args = append(c.args, rest...)
			break
		}
		c.args = append(c.args, rest[0])
		args = rest[1:]
	}
	if n >= 0 && len(c.args) != n {
		return usageError(fmt.Sprintf("kai %s expects %d positional argument(s)", c.name, n))
	}
	for _, v := range c.args {
		if strings.TrimSpace(v) == "" {
			return usageError("empty argument")
		}
		if c.name != "query" && c.name != "explain" && c.name != "ticket" && (v == "." || v == ".." || strings.ContainsAny(v, "/%?# \n\r\t")) {
			return usageError("invalid ID")
		}
	}
	var empty string
	c.supplied = make(map[string]bool)
	c.flags.Visit(func(f *flag.Flag) {
		c.supplied[f.Name] = true
		if v, ok := f.Value.(flag.Getter); ok {
			if s, ok := v.Get().(string); ok && strings.TrimSpace(s) == "" {
				empty = f.Name
			}
		}
	})
	if empty != "" {
		return usageError("--" + empty + " requires a nonempty value")
	}
	if c.timeout <= 0 {
		return usageError("--timeout must be positive")
	}
	return nil
}

// connect resolves the credential and the endpoint and creates the client. It
// makes no request.
func (c *command) connect() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	c.cfg = cfg
	if c.name == "auth login" || c.name == "auth logout" {
		c.profile = cfg.NameForUpdate(c.profile)
		return nil
	}
	c.profile, c.settings, err = cfg.Resolve(c.profile, c.settings)
	if err != nil {
		return err
	}
	c.diag.Secrets = append(c.diag.Secrets, c.settings.APIKey)
	// Queries can authenticate with a tenant token alone.
	tenantQuery := c.name == "query" && (c.has("tenant-token") || c.has("tenant-token-env"))
	if c.settings.APIKey == "" && c.name != "auth status" && !tenantQuery {
		return errors.New("no API key configured; set KAIZEN_API_KEY or run 'kai auth login --api-key-stdin'")
	}
	opts := kaizen.ClientConfig{APIKey: c.settings.APIKey, BaseURL: c.settings.BaseURL, Timeout: c.timeout}
	c.client = kaizen.NewClient(&opts)
	if c.name == "auth status" || c.name == "ticket" { // NewClient has filled in the default
		c.settings.BaseURL = opts.BaseURL
	}
	return nil
}

func (c *command) fail(stdout io.Writer, err error) int {
	fmt.Fprintln(&c.diag, "kai:", err)
	var ticketErr *ticketError
	if errors.As(err, &ticketErr) {
		if c.json && ticketErr.body != nil {
			if err := json.NewEncoder(stdout).Encode(ticketErr.body); err != nil {
				fmt.Fprintln(&c.diag, err)
			}
		}
		return ticketErr.exit
	}
	var usageErr usageError
	if errors.As(err, &usageErr) || errors.Is(err, config.ErrBaseURL) || errors.Is(err, config.ErrDatabaseDSN) {
		return 2
	}
	var api *kaizen.KaizenError
	var auth *kaizen.AuthError
	var rate *kaizen.RateLimitError
	switch {
	case errors.As(err, &auth):
		api = &auth.KaizenError
	case errors.As(err, &rate):
		api = &rate.KaizenError
	case errors.As(err, &api):
	default:
		return 1
	}
	if api.Code == "INVALID_REQUEST" {
		return 2
	}
	if c.json && api.Status >= 400 {
		// Never echo an unvalidated server body, including INVALID_RESPONSE data.
		body := map[string]any{"error": c.diag.Redact(api.Message), "status": api.Status}
		if code, ok := api.Data["code"].(string); ok {
			body["code"] = c.diag.Redact(code)
		}
		if err := json.NewEncoder(stdout).Encode(body); err != nil {
			fmt.Fprintln(&c.diag, err)
		}
	}
	return 1
}

var mintedToken = regexp.MustCompile(`^kzt_v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)

// rawControls are the control characters that encoding/json does not escape. In
// JSON they are only in strings, where the escape has the same value.
var rawControls = regexp.MustCompile(`[\x7f-\x{9f}]`)

func (c *command) render(stdout io.Writer, result any) int {
	code := 0
	var text string
	switch r := result.(type) {
	case *ticketResult:
		if code = r.exit; !c.json {
			if code == 0 {
				text = r.text
			}
			break
		}
		if r.body == nil { // no valid reply
			return code
		}
		result = r.body
	case string:
		text = output.Terminal(r) + "\n"
	case *kaizen.AkumaInteractiveQueryResponse:
		code, text = queryResult(r)
		if c.json {
			if err := c.redactQueryErrors(r.RawResponse); err != nil {
				return c.fail(stdout, err)
			}
		} else if code == 0 {
			// The SDK's typed rows decode numbers as float64. Re-read the
			// validated original bytes so large identifiers stay exact.
			if len(r.Result.Rows) > 0 {
				dec := json.NewDecoder(bytes.NewReader(r.RawResponse["result"]))
				dec.UseNumber()
				var rows struct{ Rows []map[string]any }
				if err := dec.Decode(&rows); err != nil {
					return c.fail(stdout, err)
				}
				r.Result.Rows = rows.Rows
			}
			text = output.Query(r)
		}
		result = r.RawResponse
	case *kaizen.AkumaExplainResponse:
		text = output.Terminal(r.Explanation) + "\n"
	case *kaizen.AkumaTenantTokenResponse:
		if !mintedToken.MatchString(r.Token) {
			return c.fail(stdout, errors.New("invalid tenant token response"))
		}
		text = r.Token + "\n"
	}
	_, ticket := result.(*ticketResult)
	if !c.json && code != 0 {
		fmt.Fprint(&c.diag, text)
		return code
	}
	if c.json || text == "" && !ticket {
		var data []byte
		var err error
		if c.json {
			data, err = json.Marshal(result)
		} else {
			data, err = json.MarshalIndent(result, "", "  ")
		}
		if err != nil {
			return c.fail(stdout, err)
		}
		text = string(data) + "\n"
		if c.name == "ticket" && terminalOutput(c) {
			text = rawControls.ReplaceAllStringFunc(text, func(s string) string { return fmt.Sprintf(`\u%04x`, []rune(s)[0]) })
		}
	}
	if _, err := io.WriteString(stdout, text); err != nil {
		return c.fail(stdout, err)
	}
	return code
}

func (c *command) readLine() (string, error) {
	line, _, err := c.readFullLine()
	return line, err
}

// readFullLine also reports whether a newline ended the line. Consent needs one.
func (c *command) readFullLine() (line string, complete bool, err error) {
	if err := c.diag.Flush(); err != nil {
		return "", false, err
	}
	// A terminal read may remain blocked until process exit. Only the reader
	// can outlive cancellation, never a config write or an HTTP operation.
	type input struct {
		line string
		err  error
	}
	done := make(chan input, 1)
	go func() {
		line, err := bufio.NewReader(c.in).ReadString('\n')
		done <- input{line, err}
	}()
	select {
	case <-c.ctx.Done():
		return "", false, c.ctx.Err()
	case v := <-done:
		if v.err != nil && !errors.Is(v.err, io.EOF) {
			return "", false, v.err
		}
		return strings.TrimSpace(v.line), v.err == nil, nil
	}
}

func readJSON(path string, dest any, nullable, forbidden []string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if !strictjson.Check(data, nullable, forbidden) || dec.Decode(dest) != nil {
		return usageError("invalid JSON or unexpected fields in " + path)
	}
	return nil
}

var uuidPattern = regexp.MustCompile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")

func idempotencyKey(key string) (string, error) {
	if key != "" {
		if !uuidPattern.MatchString(key) {
			return "", usageError("--idempotency-key must be a UUIDv4")
		}
		return key, nil
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate idempotency key: %w", err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]), nil
}
