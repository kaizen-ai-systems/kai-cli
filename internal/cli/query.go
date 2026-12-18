package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// The typed result can hide an earlier error behind a case variant. Inspect
// the raw envelope and result, without walking rows or clarification tokens.
func (c *command) redactQueryErrors(envelope map[string]json.RawMessage) error {
	if err := c.redactErrors(envelope); err != nil {
		return err
	}
	for name, raw := range envelope {
		if !strings.EqualFold(name, "result") {
			continue
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return err
		}
		if err := c.redactErrors(fields); err != nil {
			return err
		}
		clean, err := json.Marshal(fields)
		if err != nil {
			return err
		}
		envelope[name] = clean
	}
	return nil
}

func (c *command) redactErrors(fields map[string]json.RawMessage) error {
	for name, raw := range fields {
		if !strings.EqualFold(name, "error") || string(raw) == "null" {
			continue
		}
		var message string
		if err := json.Unmarshal(raw, &message); err != nil {
			return err
		}
		clean, err := json.Marshal(c.diag.Redact(message))
		if err != nil {
			return err
		}
		fields[name] = clean
	}
	return nil
}

func (c *command) explain(args []string) (any, error) {
	path := c.flags.String("file", "", "SQL file")
	if err := c.parse(args, -1); err != nil {
		return nil, err
	}
	var sql string
	switch {
	case *path != "" && len(c.args) == 0:
		data, err := os.ReadFile(*path)
		if err != nil {
			return nil, err
		}
		sql = string(data)
	case *path == "" && len(c.args) == 1:
		sql = c.args[0]
	}
	if strings.TrimSpace(sql) == "" {
		return nil, usageError("explain requires SQL or --file PATH")
	}
	return c.client.Akuma.Explain(c.ctx, sql)
}

func (c *command) query(args []string) (any, error) {
	f := c.flags
	source := f.String("source", "", "source ID (owner queries only)")
	dialect := f.String("dialect", string(kaizen.DialectPostgres), "postgres or mysql")
	mode := f.String("mode", string(kaizen.ModeSQLAndResults), "sql-and-results or sql-only")
	maxRows := f.Int("max-rows", 0, "positive query row limit (owner queries only)")
	interactive := f.Bool("interactive", false, "ask for a clarification choice on stdin")
	env := f.String("tenant-token-env", "", "environment variable holding the tenant token")
	tenant := f.String("tenant-token", "", "tenant bearer token (prefer --tenant-token-env)")
	token := f.String("clarification-token", "", "token from a prior clarification")
	option := f.String("option", "", "clarification option ID")
	key := f.String("idempotency-key", "", "UUIDv4 to reuse when retrying a clarification")
	if err := c.parse(args, -1); err != nil {
		return nil, err
	}
	if *token != "" || *option != "" || *key != "" {
		if *token == "" || *option == "" {
			return nil, usageError("clarification requires --clarification-token and --option")
		}
		if len(c.args) != 0 || c.has("source") || c.has("dialect") || c.has("mode") || c.has("interactive") || c.has("max-rows") {
			return nil, usageError("clarification cannot include a prompt, --source, --dialect, --mode, --interactive or --max-rows")
		}
		c.diag.Secrets = append(c.diag.Secrets, *token)
	}
	if *env != "" {
		if *tenant != "" {
			return nil, usageError("choose --tenant-token-env or --tenant-token")
		}
		*tenant = strings.TrimSpace(os.Getenv(*env))
		if *tenant == "" {
			return nil, errors.New("tenant token environment variable is empty or unset")
		}
	}
	if *tenant != "" {
		if !strings.HasPrefix(*tenant, "kzt_v1.") {
			return nil, usageError("expected a kzt_v1. tenant token")
		}
		c.diag.Secrets = append(c.diag.Secrets, *tenant)
		c.client.SetAPIKey(*tenant)
	}
	if !validDialect(*dialect) || (*mode != string(kaizen.ModeSQLOnly) && *mode != string(kaizen.ModeSQLAndResults)) {
		return nil, usageError("expected --dialect postgres|mysql and --mode sql-and-results|sql-only")
	}
	a := c.client.Akuma
	consume := func(tok, id string) (*kaizen.AkumaInteractiveQueryResponse, error) {
		k, err := idempotencyKey(*key)
		if err != nil {
			return nil, err
		}
		return a.ConsumeClarification(c.ctx, &kaizen.AkumaInteractiveConsumeRequest{
			ClarificationToken: tok, OptionID: id, IdempotencyKey: k,
		})
	}
	if *token != "" {
		return consume(*token, *option)
	}
	if *tenant != "" {
		if c.has("source") || c.has("max-rows") {
			return nil, usageError("tenant-scoped queries cannot include --source or --max-rows")
		}
		if len(c.args) != 1 {
			return nil, usageError("query requires a prompt")
		}
	} else if len(c.args) != 1 || *source == "" {
		return nil, usageError("query requires a prompt and --source ID")
	}
	if c.has("max-rows") && *maxRows < 1 {
		return nil, usageError("--max-rows must be positive")
	}
	resp, err := a.QueryInteractive(c.ctx, &kaizen.AkumaInteractiveQueryRequest{
		Prompt: c.args[0], SourceID: *source, Dialect: kaizen.SQLDialect(*dialect), Mode: kaizen.QueryMode(*mode), MaxRows: *maxRows,
	})
	if err != nil || resp.Status != kaizen.AkumaInteractiveQueryStatusNeedsClarification {
		return resp, err
	}
	q := resp.Clarification
	c.diag.Secrets = append(c.diag.Secrets, q.ClarificationToken)
	if !*interactive {
		return resp, nil
	}
	fmt.Fprint(&c.diag, choices(q), "Choose a number or option ID: ")
	choice, err := c.readLine()
	if err != nil {
		return nil, err
	}
	if choice == "" {
		return resp, nil
	}
	for _, opt := range q.Options {
		if choice == opt.ID {
			return consume(q.ClarificationToken, opt.ID)
		}
	}
	if n, err := strconv.Atoi(choice); err == nil && n > 0 && n <= len(q.Options) {
		return consume(q.ClarificationToken, q.Options[n-1].ID)
	}
	return nil, usageError("invalid clarification choice")
}

func choices(q *kaizen.AkumaClarification) string {
	var b strings.Builder
	fmt.Fprintln(&b, q.Question)
	for i, o := range q.Options {
		fmt.Fprintf(&b, "  %d. %s (%s)", i+1, o.Label, o.ID)
		if o.Description != "" {
			fmt.Fprint(&b, " — ", o.Description)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

func queryResult(r *kaizen.AkumaInteractiveQueryResponse) (int, string) {
	status := string(r.Status)
	if r.Code != "" {
		status += ": " + r.Code
	}
	switch r.Status {
	case kaizen.AkumaInteractiveQueryStatusCompleted:
		return 0, ""
	case kaizen.AkumaInteractiveQueryStatusNeedsClarification:
		return 3, status + "\n" + choices(r.Clarification) + "Use --interactive to choose, or --json to retrieve the clarification token.\n"
	case "unmatched":
		return 3, status + "\n"
	case kaizen.AkumaInteractiveQueryStatusAbstained:
		return 4, status + " (answer withheld)\n"
	case kaizen.AkumaInteractiveQueryStatusRejected:
		return 1, status + ": " + r.Result.Error + "\n"
	default:
		return 1, "unknown query status: " + status + "\n"
	}
}
