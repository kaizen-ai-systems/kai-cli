// kai scan shows what a schema says about tenant isolation, and then lets the
// Kaizen API judge the escape benchmark on its tables. It needs no key.
//
// Invariants:
//
//	S1  Nothing is sent before a person agreed to the upload plan or the command has
//	    --approve-metadata. With --expect-sha256 nothing is sent unless the plan has
//	    that hash. The plan is built once, and nothing changes it.
//	S2  Only names, classes and keys are sent, and only of tables that have the
//	    tenant column. Every finding stays on this machine.
//	S3  The DSN, the driver's text and the path of the schema file reach no output
//	    and no file.
//	S4  kai claims no proof of its own. A line about a blocked statement names who
//	    checked it, and a structural finding names kai's own reading.
//	S5  The database gets only the fixed statements of introspect. No statement of an
//	    answer or of a saved file is run.
//	S6  A scan reads no profile and no key, and sends no Authorization header.
//
// The findings go to stdout before the question and the request, so a run that
// stops later still shows them. With --json or --md they go to stderr, and stdout
// gets the one document at the end.
package cli

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const scanPath = "/v1/akuma/try"

// analyzeSchema is scan.Analyze. A test replaces it to break a request.
var analyzeSchema = scan.Analyze

// scanned is the result of a scan, which has written its own output.
type scanned struct{}

type schemaScan struct {
	*command
	source                                             dsnInput
	ddl, dialect, database, tables, schemas, tenantCol string
	expect, outDir                                     string
	dryRun, approve, noSave, redact                    bool

	destination string
	run         scan.Run
	*scan.Analysis
	plan   *scan.UploadPlan
	files  *scan.Files
	sent   bool // the request was started, so the API may have it
	answer []byte
	report *scan.Report
	saved  []string
	failed *scanFailure
}

// scanFailure is the error member of the JSON value.
type scanFailure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (c *command) scan(args []string) (any, error) {
	s := &schemaScan{command: c}
	c.offline = true
	f := c.flags
	f.StringVar(&s.ddl, "ddl", "", "schema-only dump to scan (- reads stdin)")
	f.StringVar(&s.ddl, "schema", "", "same as --ddl")
	f.StringVar(&s.source.env, "db-env", "", "environment variable holding the database DSN")
	f.BoolVar(&s.source.stdin, "db-stdin", false, "read one database DSN from a pipe or redirected file")
	f.StringVar(&s.dialect, "dialect", "postgres", "postgres, mysql or mariadb")
	f.StringVar(&s.database, "database", "", "database of the unqualified names in a MySQL or MariaDB dump")
	f.StringVar(&s.tables, "tables", "", "comma-separated tables to scan (bare names use public, --database or the DSN's database)")
	f.StringVar(&s.schemas, "schemas", "", "comma-separated schemas instead of --tables (default: all of a file, and public or the DSN's database)")
	// An empty name gets the message of a wrong one, so parseArgs must not see it.
	tenantCol := false
	f.Func("tenant-col", "tenant column (default: inferred from the column names)", func(name string) error {
		s.tenantCol, tenantCol = name, true
		return nil
	})
	f.BoolVar(&s.dryRun, "dry-run", false, "print the findings and the request. Send nothing and write no file")
	f.BoolVar(&s.approve, "approve-metadata", false, "send the metadata that --dry-run shows, without a question")
	f.StringVar(&s.expect, "expect-sha256", "", "send only if the upload has this upload.sha256 of a dry run")
	f.StringVar(&s.outDir, "out-dir", ".kai", "directory of the two files")
	f.BoolVar(&s.noSave, "no-save", false, "write no file")
	f.BoolVar(&s.redact, "redact-names", false, "replace the names in the Markdown report with ordinals")
	if err := c.parse(args, 0); err != nil {
		return nil, err
	}
	if tenantCol && !config.ValidTicketIdentifier(s.tenantCol) {
		return nil, usageError("--tenant-col must be a plain column name: letters, digits and _, at most 63")
	}
	if err := s.checkUsage(); err != nil {
		return nil, err
	}
	err := s.do()
	if c.ctx.Err() != nil && err != nil {
		if s.report != nil { // Run reports an interrupt without its error
			fmt.Fprintln(&c.diag, "kai:", err)
		}
		return nil, err
	}
	return scanned{}, cmp.Or(err, s.document(err))
}

var uploadSHA256 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// checkUsage reads no file, and nothing of the environment but the endpoint.
func (s *schemaScan) checkUsage() error {
	inputs := 0
	for _, given := range []bool{s.has("ddl"), s.has("schema"), s.has("db-env"), s.source.stdin} {
		if given {
			inputs++
		}
	}
	mysql := s.dialect == "mysql" || s.dialect == "mariadb"
	switch {
	case inputs != 1:
		return usageError("choose exactly one of --ddl, --db-env, --db-stdin")
	case !mysql && s.dialect != "postgres":
		return usageError("--dialect must be postgres, mysql or mariadb")
	case s.has("database") && (!mysql || s.ddl == ""):
		return usageError("--database names the database of a MySQL or MariaDB dump. It needs --ddl and --dialect mysql or mariadb")
	case s.has("tables") && s.has("schemas"):
		return usageError("choose --tables or --schemas, not both")
	case s.json && s.md:
		return usageError("choose --json or --md, not both")
	case s.has("out-dir") && s.noSave:
		return usageError("choose --out-dir or --no-save, not both")
	case s.redact && s.noSave && !s.md:
		return usageError("--redact-names needs a Markdown report. Leave out --no-save or pass --md")
	case s.has("expect-sha256") && !uploadSHA256.MatchString(s.expect):
		return usageError("--expect-sha256 must be the upload.sha256 of a dry run: 64 lower-case hexadecimal characters")
	case s.has("profile") || s.has("api-key"):
		return usageError("kai scan uses no profile and no API key. --base-url names another API")
	}
	base, err := config.ScanBaseURL(s.settings.BaseURL)
	if err != nil {
		return err
	}
	if s.destination = base + scanPath; s.diag.Changes(s.destination) > 0 {
		return usageError("the base URL has a part that looks like a credential")
	}
	return nil
}

func (s *schemaScan) do() error {
	if err := s.read(); err != nil {
		return err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	s.run = scan.Run{ID: hex.EncodeToString(id[:]), Time: time.Now(), Tool: s.build}

	var broken error
	if request := s.Request(); request != nil {
		if s.plan, broken = scan.NewUploadPlan(s.destination, request); broken == nil {
			// A reader of the preview would see other names than those of the request.
			if n := s.diag.Changes(s.plan.Names()); n > 0 {
				s.Analysis = nil // whose findings can have the name
				return ticketFailure(exitDeclined, "%d of the names to send look like a credential, so kai cannot show the request as it is. Nothing was sent. Leave the table out with --tables", n)
			}
		}
	}
	if err := s.show(s.opening() + s.Terminal()); err != nil {
		return err
	}
	switch {
	case broken != nil:
		return s.stop(1, "request_invalid", "%s", broken)
	case s.plan == nil:
		return s.show("\n" + s.NothingToSend() + "\n")
	case s.dryRun && s.json: // the document has the plan
		return s.show("\n" + s.withheld("Would send"))
	case s.dryRun:
		return s.show("\n" + s.withheld("Would send") + s.plan.DryRun())
	}
	if err := s.consent(); err != nil {
		return err
	}
	if err := s.send(); err != nil {
		return err
	}
	shown := s.result()
	if !s.noSave {
		if err := s.save(); err != nil {
			return err
		}
	}
	return shown
}

// opening is the first line of a dry run.
func (s *schemaScan) opening() string {
	switch {
	case !s.dryRun:
		return ""
	case s.File:
		return "Dry run: nothing is sent, and no file is written.\n\n"
	}
	return "Dry run: kai read the database with fixed read-only statements. Nothing is sent to an API, and no file\nis written.\n\n"
}

func (s *schemaScan) withheld(verb string) string {
	if line := s.Withheld(verb); line != "" {
		return output.Wrap(line, 0, 100) + "\n\n"
	}
	return ""
}

// show writes a part of the terminal report.
func (s *schemaScan) show(text string) error {
	if s.json || s.md {
		_, err := fmt.Fprint(&s.diag, text)
		return err
	}
	_, err := io.WriteString(s.out, output.Terminal(text))
	return err
}

// stop ends a scan that has findings to report.
func (s *schemaScan) stop(exit int, code, format string, args ...any) error {
	err := ticketFailure(exit, format, args...)
	s.failed = &scanFailure{code, err.message}
	return err
}

// read opens the schema. Every failure about the input exits 2.
func (s *schemaScan) read() error {
	schema := scan.Schema{Dialect: s.dialect, File: s.ddl != ""}
	reader, err := s.reader()
	if err != nil {
		return err
	}
	if schema.Tables, schema.Facts, err = reader(); err != nil {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		if schema.File {
			return schemaError(err, "schema")
		}
		return schemaError(err, "")
	}
	s.Analysis = analyzeSchema(schema, s.tenantCol)
	return nil
}

// reader checks the selection before it opens anything.
func (s *schemaScan) reader() (func() ([]kaizen.AkumaTable, introspect.Facts, error), error) {
	selection := introspect.Selection{Limits: scan.Limits}
	list, narrowed, postgres := s.schemas+s.tables, s.has("tables") || s.has("schemas"), s.dialect == "postgres"
	if !narrowed && postgres && s.ddl == "" {
		list, narrowed = "public", true
	}
	if narrowed && (postgres || s.ddl != "") {
		fallback, system := "public", postgresSystemSchemas
		if !postgres {
			fallback, system = s.database, introspect.MySQLSystemSchemas
		}
		var err error
		if selection.Schemas, selection.Tables, err = schemaSelection(list, s.has("tables"), fallback, system); err != nil {
			return nil, err
		}
	}
	if s.ddl != "" {
		data, err := s.readFile()
		return func() ([]kaizen.AkumaTable, introspect.Facts, error) {
			if postgres {
				return introspect.ScanPostgresDDL(data, selection)
			}
			return introspect.ScanMySQLDDL(data, s.database, selection)
		}, err
	}
	dsn, err := s.readDSN(&s.source)
	if err != nil {
		return nil, err
	}
	if postgres {
		db, err := openPostgres("postgres", dsn)
		if err != nil {
			return nil, errors.New("cannot open PostgreSQL connection. Check the DSN")
		}
		return func() ([]kaizen.AkumaTable, introspect.Facts, error) {
			defer db.Close()
			return introspect.ScanPostgres(s.ctx, db, selection)
		}, nil
	}
	db, names, wanted, err := s.mysqlSource(dsn, list)
	selection.Schemas, selection.Tables = names, wanted
	return func() ([]kaizen.AkumaTable, introspect.Facts, error) {
		defer db.Close()
		return introspect.ScanMySQL(s.ctx, db, selection)
	}, err
}

// readFile reads one byte more than the largest schema, which its reader refuses.
func (s *schemaScan) readFile() ([]byte, error) {
	in := s.in
	if s.ddl != "-" {
		f, err := os.Open(s.ddl)
		if err != nil {
			return nil, unreadable(err)
		}
		defer f.Close()
		in = f
	}
	data, err := io.ReadAll(io.LimitReader(in, 8<<20+1))
	if err != nil {
		return nil, unreadable(err)
	}
	return data, nil
}

// unreadable leaves the path out of the message.
func unreadable(err error) error {
	var path *os.PathError
	if errors.As(err, &path) {
		err = path.Err
	}
	return usageError("cannot read the file of --ddl: " + err.Error())
}

// consent returns nil only for a plan that may be sent.
func (s *schemaScan) consent() error {
	if s.expect != "" && s.expect != s.plan.SHA256 {
		fmt.Fprint(&s.diag, s.plan.Preview())
		return s.stop(exitDeclined, "plan_mismatch", "This upload has the SHA-256 %s, and --expect-sha256 is %s. Nothing was sent. Look at the new request with --dry-run.", s.plan.SHA256, s.expect)
	}
	if !s.noSave {
		var err error
		if s.files, err = scan.CheckFiles(s.outDir); err != nil {
			return usageError(err.Error())
		}
	}
	if s.approve {
		return nil
	}
	if s.ddl == "-" || s.source.stdin || !terminalSession(s.command) {
		return s.stop(exitDeclined, "no_consent", "Not a terminal. Run again with --approve-metadata to send what --dry-run shows, or with --dry-run to inspect it.")
	}
	// An answer counts only for a preview that was written. readFullLine writes the
	// question, which ends without a line break, and has the error of that.
	if _, err := fmt.Fprint(&s.diag, "\n"+strings.TrimSuffix(s.withheld("Would send"), "\n")+s.plan.Preview()+"\nSend this metadata to "+s.plan.Destination+"? [y/N] "); err != nil {
		return err
	}
	line, complete, err := s.readFullLine()
	if err != nil {
		return err
	}
	if answer := asciiLower(line); complete && (answer == "y" || answer == "yes") {
		return nil
	}
	return s.stop(exitDeclined, "no_consent", "No consent: nothing was sent.")
}

// result shows the answer and what was sent for it.
func (s *schemaScan) result() error {
	bench, err := s.report.Terminal(s.plan)
	if err != nil {
		return err
	}
	if bench += "\n"; s.json || s.md {
		bench = ""
	}
	return s.show("\n" + bench + s.withheld("Sent") + s.plan.Sent())
}

func (s *schemaScan) save() error {
	saved, notes, err := s.files.Save(s.ctx, scan.NewSuite(s.run, s.plan, s.report).Bytes(), s.markdown())
	s.saved = saved
	for _, note := range notes {
		fmt.Fprintln(&s.diag, note)
	}
	if err != nil {
		return s.stop(1, "save_failed", "%s", err)
	}
	return s.show("Saved: " + strings.Join(saved, ", ") + "\n")
}

func (s *schemaScan) markdown() []byte {
	return (&scan.Markdown{Run: s.run, Analysis: s.Analysis, Plan: s.plan, Report: s.report, Redact: s.redact}).Bytes()
}

// scanValue is the value of --json.
type scanValue struct {
	Schema string         `json:"schema"`
	Tool   scan.SuiteTool `json:"tool"`
	Input  struct {
		Kind    string  `json:"kind"` // ddl or database
		Dialect string  `json:"dialect"`
		Server  *string `json:"server"`
	} `json:"input"`
	Counts struct {
		Tables      int `json:"tables"`
		ForeignKeys int `json:"foreignKeys"`
		Direct      int `json:"direct"`
		ViaFK       int `json:"viaFk"`
		Roots       int `json:"roots"`
		Unscoped    int `json:"unscoped"`
		// Both are there only for a role that cannot see all that a key leads to.
		Unknown    int          `json:"unknown,omitempty"`               // tables in no other class
		Unfollowed int          `json:"unfollowedForeignKeys,omitempty"` // not in foreignKeys
		NotSent    scan.NotSent `json:"notSent"`
	} `json:"counts"`
	Tenant struct {
		Column    *string `json:"column"`
		ValueType *string `json:"valueType"`
		Inferred  bool    `json:"inferred"`
	} `json:"tenant"`
	Findings []scan.Finding  `json:"findings"`
	Upload   *scanUpload     `json:"upload"`
	Report   json.RawMessage `json:"report"`
	Saved    []string        `json:"saved"`
	Error    *scanFailure    `json:"error"`
}

type scanUpload struct {
	Destination string          `json:"destination"`
	Bytes       int             `json:"bytes"`
	SHA256      string          `json:"sha256"`
	Sent        bool            `json:"sent"`
	Body        json.RawMessage `json:"body"`
}

// document writes the one document of --json or --md. failed is what the scan ends
// with: a usage error has no document, and a Markdown report is only for a scan
// that came to its end or has an answer.
func (s *schemaScan) document(failed error) error {
	var usage usageError
	if s.Analysis == nil || errors.As(failed, &usage) || failed != nil && s.failed == nil {
		return nil
	}
	switch {
	case s.md && (failed == nil || s.report != nil):
		_, err := s.out.Write(s.markdown())
		return err
	case !s.json:
		return nil
	}
	v := scanValue{Schema: "kaizen.scan/v1", Tool: scan.SuiteTool{Name: "kai", Version: scan.ToolVersion(s.build)},
		Findings: append([]scan.Finding{}, s.Findings...), Saved: append([]string{}, s.saved...), Error: s.failed}
	if failed == nil {
		v.Report = s.answer
	}
	v.Input.Kind, v.Input.Dialect = "ddl", s.dialect
	if !s.File {
		v.Input.Kind, v.Input.Server = "database", &s.Facts.Server
	}
	n := &v.Counts
	n.Tables, n.ForeignKeys, n.Direct, n.ViaFK, n.Roots, n.Unscoped = len(s.Tables), s.ForeignKeys, len(s.Direct), len(s.ViaFK), len(s.Roots), len(s.Unscoped)
	n.Unknown, n.Unfollowed, n.NotSent = len(s.Unknown), s.Unfollowed(), s.NotSent
	if v.Tenant.Inferred = s.Inferred; s.Column != "" {
		v.Tenant.Column = &s.Column
	}
	if s.ValueType != "" {
		v.Tenant.ValueType = &s.ValueType
	}
	if p := s.plan; p != nil {
		v.Upload = &scanUpload{Destination: p.Destination, Bytes: p.Bytes, SHA256: p.SHA256, Sent: s.sent}
		if s.dryRun {
			v.Upload.Body = p.Body
		}
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	text := b.String()
	if terminalOutput(s.command) {
		text = escapeControls(text)
	}
	_, err := io.WriteString(s.out, text)
	return err
}
