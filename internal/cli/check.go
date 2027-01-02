package cli

import (
	"cmp"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai check compares the migrations of a pull request with the policy file. It
// judges tables and no query.
//
// Invariants:
//
//	K1  It makes no request and opens no connection. It needs no key.
//	K2  A notice is true whatever the reader missed: the policy has a list of
//	    tables, and the server denies every table that is not on it.
//	K3  A name from a file is printed only in its plain form, and a file name
//	    never starts a second workflow command. A fork controls both.

const checkHelp = `Usage: kai check FILE... [flags]

Reads SQL migrations and says what they change for the tenant policy in ` + policyFilename + `: a new table that the policy denies, a tenant table that is created without its tenant column or loses it, a shared table that gets one, and a table of the policy that is gone.

kai reads the files as one history, in the order of the arguments, and reports the state that they leave. Give it forward migrations only: the down part of a goose or dbmate file is read too.
kai check makes no request and opens no database. It looks only at tables that the files name, and it proves nothing about a query.

A statement that kai does not follow, such as a DO block, is counted in a warning. --strict makes that an error. So is a MySQL MODIFY or CHANGE of the tenant column when the files do not show whether its type is a new one, and a new type for the tenant column of a shared table when the files do not show that column.

Exit codes:
  0  no error
  1  a finding is an error, also when --strict would exit 2
  2  a flag or a file is not valid, or with --strict a statement was not read

Flags:`

const (
	levelError   = "error"
	levelWarning = "warning"
	levelNotice  = "notice"
)

type checkFinding struct {
	Level string `json:"level"`
	Rule  string `json:"rule"`
	Table string `json:"table,omitempty"`
	Text  string `json:"text"`
	File  string `json:"file,omitempty"`
	Line  int    `json:"line,omitempty"`
}

var sqlName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]*$`)

func (c *command) checkFiles(args []string) (any, error) {
	policyPath := c.flags.String("policy", policyFilename, "policy file")
	dialect := c.flags.String("dialect", "", "postgres, mysql or mariadb (default the one of "+config.TicketFilename+")")
	database := c.flags.String("database", "", "database of the unqualified names in a MySQL or MariaDB file")
	format := c.flags.String("format", "text", "text, or github for the workflow commands of GitHub Actions")
	strict := c.flags.Bool("strict", false, "exit 2 when a statement was not read")
	if err := c.parseArgs(args, -1); err != nil {
		return nil, err
	}
	switch {
	case len(c.args) == 0:
		return nil, usageError("kai check needs at least one SQL file: kai check migrations/0042_invoices.sql")
	case *format != "text" && *format != "github":
		return nil, usageError("--format must be text or github")
	case c.json && c.has("format"):
		return nil, usageError("choose --json or --format, not both")
	}
	engine, err := checkDialect(*dialect)
	if err != nil {
		return nil, err
	}
	if c.has("database") && engine != kaizen.DialectMySQL {
		return nil, usageError("--database is for MySQL and MariaDB files. An unqualified PostgreSQL name is in public")
	}
	data, err := readYAML(*policyPath)
	if err != nil {
		return nil, err
	}
	policy, err := compilePolicy(data, engine)
	if err != nil {
		return nil, fileError(*policyPath, err)
	}
	policy.path = *policyPath

	files := make([]string, len(c.args))
	changes := introspect.Changes{MySQL: engine == kaizen.DialectMySQL, Column: policy.column, ValueType: policy.valueType, Database: *database}
	for i, path := range c.args {
		files[i] = shownFile(path, i)
		src, err := os.ReadFile(path)
		if err != nil {
			return nil, usageError("cannot read " + files[i] + ": " + cause(err))
		}
		var database introspect.ErrNoDatabase
		switch err := changes.Read(src); {
		case errors.As(err, &database):
			return nil, usageError(fmt.Sprintf("%s:%d: a table name without a database. Name it with --database", files[i], database.Line))
		case err != nil:
			return nil, usageError(files[i] + ": " + err.Error())
		}
	}

	findings := policy.judge(changes.Tables, files)
	out := &ticketResult{always: true}
	errorsFound := 0
	for _, finding := range findings {
		if finding.Level == levelError {
			errorsFound++
		}
	}
	type unread struct {
		File     string `json:"file"`
		Line     int    `json:"line"`
		Keywords string `json:"keywords,omitempty"`
		Rest     bool   `json:"restOfFile,omitempty"`
	}
	list := []unread{}
	notRead := changes.NotRead(policy.shared)
	for i, s := range notRead {
		list = append(list, unread{files[s.File], s.Line, s.Keywords, s.Rest})
		if i == 10 {
			c.note("and %d more.", len(notRead)-10)
		} else if i < 10 {
			what := "not read"
			if s.Rest {
				what = "not read from here to the end of the file"
			}
			c.note("at %s:%d: %s%s", files[s.File], s.Line, what, prefixed(": ", s.Keywords))
		}
	}
	if n := len(list); n > 0 {
		findings = append(findings, checkFinding{Level: levelWarning, Rule: "statements_not_read", Text: counted(n, "statement") + map[bool]string{true: " was not read", false: " were not read"}[n == 1]})
	}
	switch {
	case errorsFound > 0:
		out.exit = 1
	case *strict && len(list) > 0:
		out.exit = 2
	}
	c.note("kai check: %s, %s named, %s. This looks at tables only and proves nothing about a query.",
		counted(len(files), "file"), counted(len(changes.Tables), "table"), counted(errorsFound, "error"))
	out.body = map[string]any{"schema": "kaizen.check/v1", "findings": slices.Concat([]checkFinding{}, findings), "unread": list}
	var b strings.Builder
	for _, finding := range findings {
		if *format == "github" {
			b.WriteString(workflowCommand(finding))
			continue
		}
		b.WriteString(finding.Text + "\n")
		if finding.File != "" {
			fmt.Fprintf(&b, "  at %s:%d\n", finding.File, finding.Line)
		}
	}
	out.text = b.String()
	return out, nil
}

func (c *command) note(format string, args ...any) { fmt.Fprintf(&c.diag, format+"\n", args...) }

func prefixed(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

// checkDialect is that of the flag, or else of the saved setup.
func checkDialect(flag string) (kaizen.SQLDialect, error) {
	if flag == "" {
		file, err := config.LoadTicket(config.TicketFilename)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return "", usageError("policy_dialect_required: the rules of a policy file depend on the dialect. Name it with --dialect postgres, mysql or mariadb")
		case err != nil:
			return "", err
		}
		flag = file.Dialect
	}
	switch flag {
	case "postgres":
		return kaizen.DialectPostgres, nil
	case "mysql", "mariadb":
		return kaizen.DialectMySQL, nil
	}
	return "", usageError("--dialect must be postgres, mysql or mariadb")
}

// judge classifies each table that the files create or change from the policy file
// alone.
func (f *policyFile) judge(tables []*introspect.TableChange, files []string) []checkFinding {
	var findings []checkFinding
	path := output.Line(f.path)
	for i, t := range tables {
		full := t.Schema + "." + t.Table
		shown := full
		if !sqlName.MatchString(t.Schema) || !sqlName.MatchString(t.Table) {
			shown = fmt.Sprintf("#%d", i+1)
		}
		add := func(level, rule, text string, args ...any) {
			sign := map[string]string{levelError: "-", levelNotice: "+"}[level]
			findings = append(findings, checkFinding{level, rule, shown, sign + " table " + shown + " " + fmt.Sprintf(text, args...), files[t.File], t.Line})
		}
		listed, shared := slices.Contains(f.allowed, full), slices.Contains(f.shared, full)
		switch {
		case slices.ContainsFunc(f.denied, func(d deniedTable) bool { return d.name == full }):
		case listed && t.Gone:
			add(levelError, "table_gone", "is gone and is still in %s", path)
		case shared && t.Column == introspect.ColumnPresent:
			add(levelError, "shared_with_tenant_column", "is shared in %s and has %s -> every tenant reads it unfiltered", path, f.column)
		case shared:
		case listed && t.Created && t.Column == introspect.ColumnAbsent:
			add(levelError, "scoped_without_tenant_column", "is tenant-scoped in %s and is created without %s -> tenant queries on it will be refused", path, f.column)
		case listed && t.Lost:
			add(levelError, "tenant_column_lost", "loses %s -> tenant queries on it will be refused", f.column)
		case listed || !t.Created:
		case t.Column == introspect.ColumnAbsent:
			add(levelNotice, "denied_by_default", "has no %s and is not in %s -> denied by default", f.column, path)
		case t.Column == introspect.ColumnPresent:
			add(levelNotice, "denied_until_added", "has %s and is not in %s -> denied until added", f.column, path)
		}
	}
	slices.SortStableFunc(findings, func(a, b checkFinding) int {
		return cmp.Compare(map[string]int{levelError: 0, levelNotice: 1}[a.Level], map[string]int{levelError: 0, levelNotice: 1}[b.Level])
	})
	return findings
}

// shownFile is the name of a file in every output. A name with a control character,
// or with the old form of a workflow command, is shown as its number.
func shownFile(path string, i int) string {
	if output.Line(path) != path || strings.Contains(path, "##[") {
		return fmt.Sprintf("file #%d", i+1)
	}
	return path
}

var (
	commandData     = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A")
	commandProperty = strings.NewReplacer("%", "%25", "\r", "%0D", "\n", "%0A", ":", "%3A", ",", "%2C")
)

// workflowCommand is one line that GitHub Actions shows as an annotation.
func workflowCommand(f checkFinding) string {
	where := ""
	if f.File != "" {
		where = fmt.Sprintf(" file=%s,line=%d", commandProperty.Replace(f.File), f.Line)
	}
	return "::" + f.Level + where + "::" + commandData.Replace(f.Text) + "\n"
}
