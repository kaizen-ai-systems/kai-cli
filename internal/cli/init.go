package cli

import (
	"cmp"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai init makes a source with a tenant policy from a schema and a reviewed
// policy file. It uses the reader, the planner, the database check and the two
// requests of kai ticket.
//
// Invariants, besides those of kai ticket:
//
//	I1  The policy file is judged before a schema is read or a connection is
//	    opened, and the plan is complete before the first request.
//	I2  The schema goes to a new source only. This release sends nothing to an
//	    existing source: the schema and the policy would change one after the
//	    other, and a tenant could query in between.
//	I3  A draft allows only tables that have the tenant column, and a file that
//	    exists is never written.
//	I4  The saved setup names the target whether or not this user trusted it. kai
//	    init compares it with the live source, and no reply can change the plan. A
//	    setup that this user did not trust stays so when its revision is saved.

const initHelp = `Usage: kai init (--ddl FILE | --db-env NAME | --db-stdin) [flags]

Makes a Kaizen source for your schema, with a tenant policy that denies every table that it does not list.

kai reads the policy from ` + policyFilename + `. Without that file it drafts one from the schema and writes it: the tables that have the tenant column are allowed, and every other table is denied. Review the file and commit it.

What kai init sends, after you agree to the exact bytes or with --approve-metadata:
  1. the schema of the allowed tables: names, types, nullability and keys. On MySQL and MariaDB the type of an enum or set column has its member list
  2. the tenant policy
It sends no row, no DSN and no password. --dry-run prints the plan and sends nothing at all.
This release creates sources only. To an existing source it sends nothing. It says whether anything differs. When nothing does, it writes a ` + policyFilename + ` that is missing and saves the live policy revision in ` + config.TicketFilename + `.

Exit codes:
  0  the source was created, or it is already set up
  1  the API refused a request or gave no valid answer
  2  a flag, the schema, the policy file or a check of the database refused the run, or an existing source differs
  5  no consent: nothing was sent
  6  the source limit is reached, or the source cannot be used
  7  the live policy is one that kai does not manage, or the saved setup does not fit the live source

Flags:`

//go:embed snippets/*/*.ts snippets/next/lib snippets/next/app
var snippets embed.FS

var frameworks = map[string]struct {
	dir    string
	client string // the driver, for the other dialect
	mysql  bool
	files  []string
}{
	"next":    {"next", "pg", false, []string{"lib/kai.ts", "app/api/reports/ask/route.ts", "app/api/reports/invoices/route.ts"}},
	"express": {"express", "mysql2/promise", true, []string{"kai.ts", "reports.ts"}},
}

const (
	factsNotStored = "This environment does not store column facts. kai meanings push with an enum on PostgreSQL will be refused (schema_facts_required) until it does."
	factsOpen      = "kai does not know whether column facts are stored for this source. The next release of kai can send them."

	askExample = `kai ask "How many invoices are overdue?" --tenant <id> --db-env DATABASE_URL`
)

type initRun struct {
	*ticket
	policyPath, expect, framework string

	policy   *policyFile
	draft    []byte // the file to write, or nil
	document *planDocument
	request  *kaizen.AkumaSchemaRequest
	bodies   [][]byte // of the envelopes
}

func (c *command) initialize(args []string) (any, error) {
	t := &ticket{command: c, dsn: &dsnInput{}, configPath: config.TicketFilename, facts: true}
	r := &initRun{ticket: t}
	f := c.flags
	f.StringVar(&t.schemaPath, "ddl", "", "schema-only dump to read, instead of a database")
	c.databaseInput(t)
	f.StringVar(&t.dialect, "dialect", "", "postgres, mysql or mariadb, which is sent as mysql (default the saved one, else postgres)")
	f.StringVar(&t.database, "database", "", "database of the unqualified names in a MySQL or MariaDB dump")
	f.StringVar(&t.tables, "tables", "", "comma-separated tables to read (default: the tables of the policy file, else the whole schema)")
	f.StringVar(&t.schemas, "schemas", "", "comma-separated schemas instead of --tables (default public, --database or the DSN's database)")
	f.StringVar(&t.tenantCol, "tenant-col", "", "tenant column of a draft (default inferred from the column names)")
	f.StringVar(&r.policyPath, "policy", policyFilename, "policy file. kai writes a draft there when it does not exist")
	f.BoolVar(&t.dryRun, "dry-run", false, "print the plan and the draft. Send nothing and write no file")
	f.BoolVar(&t.yes, "approve-metadata", false, "send the schema and the policy that --dry-run shows, without a question")
	f.StringVar(&r.expect, "expect-sha256", "", "go on only if the plan has this sha256 of a dry run")
	f.StringVar(&r.framework, "framework", "", "print example routes: next (Next.js with pg) or express (Express with mysql2)")
	if err := c.parseArgs(args, 0); err != nil {
		return nil, err
	}
	result, err := r.run()
	if t.db != nil {
		t.db.Close()
	}
	if err != nil && t.finishing && c.ctx.Err() != nil {
		fmt.Fprintln(&c.diag, "kai:", err) // Run reports an interrupt without its error
	}
	return result, err
}

// databaseInput has the flags of a database for the commands of Wave B. A DSN is
// never an argument.
func (c *command) databaseInput(t *ticket) {
	f := c.flags
	f.StringVar(&t.dsn.env, "db-env", "", "environment variable holding the database DSN")
	if c.name == "init" {
		f.BoolVar(&t.dsn.stdin, "db-stdin", false, "read one database DSN from a pipe or redirected file")
	}
	f.StringVar(&t.caFile, "db-ca-file", "", "PEM file of the authorities of a remote database server's certificate")
	f.StringVar(&t.plaintextHost, "db-plaintext-host", "", "allow a connection without verified TLS to exactly this host, for a local proxy")
}

func (r *initRun) run() (any, error) {
	if err := r.checkInit(); err != nil {
		return nil, err
	}
	file, err := config.LoadTicket(r.configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	r.file, r.saved = file, file
	r.keyless = r.dryRun
	if err := r.connect(); err != nil {
		return nil, err
	}
	if err := r.bindEndpoint(); err != nil {
		return nil, err
	}
	if !r.dryRun && strings.HasPrefix(r.settings.APIKey, "kz_mint_") {
		return nil, usageError(ownerKeyNeeded)
	}
	if err := r.prepare(); err != nil {
		return nil, err
	}
	if r.dryRun {
		if r.say("Dry run: kai sends no request and writes no file."); r.target == "" {
			r.say("A live run first reads your source list. Only a live run can show whether the API accepts the source.")
		} else {
			r.say("A live run first reads your source list and the tenant policy of source %s. Only that shows whether the source is already set up or differs.", r.target)
		}
		r.showDraft()
		r.say("%s", strings.TrimSuffix(r.contents(), "\n"))
		r.say("Approval hash: %s", r.document.SHA256)
		return r.document, nil
	}
	if err := r.document.expected(r.expect); err != nil {
		return nil, err
	}
	r.say("The plan of this run:\n%s", r.document.text())
	if r.target != "" {
		return r.existing()
	}
	return r.create()
}

var planHash = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (r *initRun) checkInit() error {
	r.mode2 = r.has("db-env") || r.dsn.stdin
	mysql := r.dialect == "mysql" || r.dialect == "mariadb"
	switch {
	case r.has("ddl") == r.mode2 || r.has("db-env") && r.dsn.stdin:
		return usageError("choose exactly one of --ddl, --db-env, --db-stdin")
	case r.has("dialect") && !mysql && r.dialect != "postgres":
		return usageError("--dialect must be postgres, mysql or mariadb")
	case r.has("tables") && r.has("schemas"):
		return usageError("choose --tables or --schemas, not both")
	case r.database != "" && r.schemaPath == "":
		return usageError("--database names the database of a MySQL or MariaDB dump and needs --ddl")
	case r.tenantCol != "" && !config.ValidTicketIdentifier(r.tenantCol):
		return usageError("--tenant-col must be a plain column name: letters, digits and _, at most 63")
	case r.has("expect-sha256") && !planHash.MatchString(r.expect):
		return usageError("--expect-sha256 must be the sha256 of the plan of a dry run: 64 lower-case hexadecimal characters")
	case r.has("framework") && frameworks[r.framework].dir == "":
		return usageError("--framework must be next or express")
	case !r.mode2 && (r.has("db-ca-file") || r.has("db-plaintext-host")):
		return usageError("--db-ca-file and --db-plaintext-host need a database: --db-env or --db-stdin")
	case r.dsn.stdin && !r.yes && !r.dryRun:
		return usageError("--db-stdin takes stdin, so kai cannot ask for confirmation. Add --approve-metadata, or use --db-env")
	}
	return nil
}

// prepare builds the plan. It makes no request.
func (r *initRun) prepare() error {
	r.plan.dialect = kaizen.DialectPostgres
	if r.dialect == "mysql" || r.dialect == "mariadb" || r.dialect == "" && r.saved != nil && r.saved.Dialect == "mysql" {
		r.plan.dialect = kaizen.DialectMySQL
	}
	if _, err := os.Lstat(r.policyPath); !errors.Is(err, fs.ErrNotExist) {
		if err := r.readPolicy(); err != nil {
			return err
		}
		r.plan.tables = r.policy.allowed
	}
	notes, _, err := r.readTables()
	if err != nil {
		return r.schemaFailure(err)
	}
	if r.policy == nil {
		if err := r.draftFile(); err != nil {
			return err
		}
	}
	if err := r.planPolicy(r.policy, notes); err != nil {
		return err
	}
	if r.plan.fingerprint, err = introspect.Fingerprint(r.plan.dialect, r.plan.schema); err != nil {
		return err
	}
	if r.mode2 {
		if err := r.checkDatabase(r.db); err != nil {
			return err
		}
	} else {
		r.partitionNote()
		if !r.plan.mysql() {
			r.say("A schema file has no column facts. An enum in kai meanings push will need a run of kai init with --db-env.")
		}
	}
	return r.build()
}

func (r *initRun) readPolicy() error {
	data, err := readYAML(r.policyPath)
	if err != nil {
		return err
	}
	if r.policy, err = compilePolicy(data, r.plan.dialect); err != nil {
		return fileError(r.policyPath, err)
	}
	r.policy.path = r.policyPath
	if r.tenantCol != "" && r.tenantCol != r.policy.column {
		return r.policy.refuse("tenantColumn", "", "policy_tenant_column_conflict", "--tenant-col names another column than this file. The file is the reviewed input, so leave the flag out or change the file")
	}
	return nil
}

// schemaFailure places a table that the schema lacks in the file that names it.
func (r *initRun) schemaFailure(err error) error {
	if r.policy != nil && !r.has("tables") && !r.has("schemas") {
		var missing *introspect.MissingTablesError
		if errors.As(err, &missing) {
			return r.policy.missing(missing.Names[0], missing.Spelling[missing.Names[0]])
		}
	}
	return schemaError(err, r.schemaPath)
}

// draftFile drafts the policy and holds the draft to the rules of a file.
func (r *initRun) draftFile() error {
	column := cmp.Or(r.tenantCol, scan.InferColumn(r.plan.schema))
	if column == "" {
		return usageError("kai found no tenant column. It looks for a name such as tenant_id or org_id that at least two tables have. Name yours with --tenant-col")
	}
	draft, unlisted, err := draftPolicy(r.plan.schema, r.plan.dialect, column)
	if err != nil {
		return err
	}
	if r.draft, err = draft.render(); err != nil {
		return err
	}
	if _, err := compilePolicy(r.draft, r.plan.dialect); err != nil {
		return fileError("the draft of "+r.policyPath, err)
	}
	if unlisted > 0 {
		r.say("%s in the schema cannot be in a tenant policy, which takes schema.table with letters, digits and _ only. They are denied, and the draft does not list them.", counted(unlisted, "table"))
	}
	r.policy = draft
	return nil
}

// build fills in the plan document. An existing source gets no envelope, because
// this release sends it nothing.
func (r *initRun) build() error {
	p := &planDocument{Schema: "kaizen.init_plan/v1", Target: "create", Reads: []string{routeSources}, Envelopes: []planEnvelope{}, planCounts: &planCounts{Tables: len(r.plan.schema)}}
	for _, table := range r.plan.schema {
		p.Columns += len(table.Columns)
		for _, col := range table.Columns {
			if r.plan.mysql() && nativeEnum.MatchString(col.Type) {
				p.NativeEnumTypes++
			}
		}
	}
	r.document = p
	if r.saved != nil {
		r.target = r.saved.SourceID
		p.Target, p.Reads = r.target, append(p.Reads, routePolicy)
		return p.seal(r.settings.BaseURL)
	}
	request, schema, err := r.uploadRequest()
	if err != nil {
		return err
	}
	first := int64(0)
	policy, err := json.Marshal(policyRequest{r.plan.policy(), &first})
	if err != nil {
		return err
	}
	r.request, r.bodies = request, [][]byte{schema, policy}
	p.Envelopes = append(p.Envelopes, envelope(egress.Schema, "POST", "/v1/akuma/schema", schema),
		envelope(egress.Policy, "PUT", "/v1/akuma/sources/{id}/tenant-policy", policy))
	return p.seal(r.settings.BaseURL)
}

var nativeEnum = regexp.MustCompile(`(?i)^(?:enum|set)\(`)

// contents is what a person agrees to: the summary and the exact bodies.
func (r *initRun) contents() string {
	var b strings.Builder
	fmt.Fprintln(&b, r.document.uploads())
	if len(r.bodies) == 0 {
		fmt.Fprintf(&b, "The saved setup %s names source %s. This release of kai init creates sources and sends nothing to an existing one.\n", r.configPath, r.target)
		return b.String()
	}
	fmt.Fprintf(&b, "1. CREATE manual source %q with this schema (sha256 %s):\n", r.sourceName(), r.document.Envelopes[0].SHA256)
	_ = jsonBlock(&b, r.bodies[0]) // json.Marshal has made both
	fmt.Fprintf(&b, "2. CREATE its tenant policy (sha256 %s):\n", r.document.Envelopes[1].SHA256)
	_ = jsonBlock(&b, r.bodies[1])
	return b.String()
}

func (r *initRun) showDraft() {
	if r.draft != nil {
		r.say("There is no %s. This is the draft of it:\n\n%s", r.policyPath, r.draft)
	}
}

// existing compares an existing source with this run. It sends no body.
func (r *initRun) existing() (any, error) {
	_, live, err := r.lookup(exitSetup)
	if err != nil {
		return nil, err
	}
	if live != nil {
		if err := r.managed(live); err != nil {
			return nil, err
		}
	}
	if err := r.keepColumn(live); err != nil {
		return nil, err
	}
	if live == nil || len(live.Warnings) > 0 || !r.plan.equal(planOf(r.saved.TicketSetup)) || !r.plan.matches(&live.AkumaTenantPolicyInput) {
		return nil, ticketFailure(2, "init_replace_unavailable: the source %s differs from this run, and this release of kai init does not change an existing source. The release after it, planned as v0.30.1, replaces the schema and the policy in one request. Nothing was sent", r.target)
	}
	r.say("already set up: source %s, policy revision %d. Nothing was sent.", r.target, live.PolicyRevision)
	body := map[string]any{"status": "already_set_up", "sourceId": r.target, "policyRevision": live.PolicyRevision}
	if r.mode2 && !r.plan.mysql() {
		switch r.saved.ColumnFacts {
		case "":
			r.say(factsOpen)
		case "not_stored":
			r.say(factsNotStored)
		}
	}
	r.showDraft()
	body["files"] = append(r.writeDraft(), r.saveRevision(live.PolicyRevision)...)
	return r.done(body)
}

// writeDraft writes the policy file when this run drafted one.
func (r *initRun) writeDraft() []string {
	files := []string{}
	if r.draft == nil {
		return files
	}
	if err := writeNew(r.policyPath, r.draft); err != nil {
		r.say("Warning: %s was not written (%v). Its text is above.", r.policyPath, err)
		return files
	}
	r.say("Wrote %s. Review it and commit it.", r.policyPath)
	return append(files, r.policyPath)
}

// saveRevision keeps the saved setup on the live revision of a policy that is the
// same. Nothing else of it changes, and its evidence about the column facts neither.
func (r *initRun) saveRevision(live int64) []string {
	setup := r.saved.TicketSetup
	if setup.PolicyRevision == live {
		return nil
	}
	trusted, _ := r.saved.Trusted() // trust is for the bytes, which are about to change
	setup.PolicyRevision = live
	file, err := saveTicket(r.ctx, r.configPath, setup)
	switch {
	case errors.Is(err, config.ErrTicketNotSynced): // the new bytes are in the file
		r.say("Warning: policy revision %d is in %s, but kai could not confirm that the change is on disk (%s). If a crash or a power loss brings the previous file back, run kai init again.", live, r.configPath, output.ErrnoName(err))
	case err != nil:
		r.say("Warning: policy revision %d may not be saved in %s (%v). Run kai init again.", live, r.configPath, err)
		return nil
	default:
		r.say("Saved policy revision %d in %s.", live, r.configPath)
	}
	if trusted {
		r.trust(r.ctx, file)
	}
	return []string{r.configPath}
}

// create sends the schema and then the policy. Between the two the source has no
// policy, and without one the API accepts no tenant token.
func (r *initRun) create() (any, error) {
	if err := openLedger(); err != nil {
		return nil, err
	}
	if _, _, err := r.lookup(exitSource); err != nil {
		return nil, err
	}
	r.showDraft()
	if !r.yes && !terminalSession(r.command) {
		return nil, ticketFailure(exitDeclined, "Not a terminal. Run again with --approve-metadata to send what --dry-run shows, or with --dry-run to inspect it. Nothing was sent.")
	}
	text := fmt.Sprintf("\nkai init will send this to %s.\n%sApproval hash: %s\n", r.shownOrigin, r.contents(), r.document.SHA256)
	if err := r.consent(text, "Create this source? [y/N] ", "No schema or policy was sent.",
		"kai's secret filter changed %d places in this text, so it does not show exactly what would be sent. kai will not ask. --ddl reads a file that you can inspect. Look at the bodies, then run again with --approve-metadata.",
		"kai's secret filter changed %d places in the text above. --approve-metadata sends the bodies as computed."); err != nil {
		return nil, err
	}
	if err := r.ctx.Err(); err != nil {
		return nil, err
	}
	r.finishing = true
	warnings, err := r.upload(r.request, exitSource)
	if err != nil {
		return nil, err
	}
	stored := fmt.Sprintf("The source %s was created with the schema.", r.target)
	if len(warnings) == 0 {
		warnings, err = r.savePolicy(0, stored)
		if err != nil {
			return nil, err
		}
	}
	if len(warnings) > 0 {
		return nil, r.stop(ticketFailure(1, "%s The API attached this to it: %s. kai does not go on with a source in that state.", stored, r.warningText(warnings)))
	}
	r.finishing = false
	r.say("Created source %s with a tenant policy (revision %d).", r.target, r.revision)
	body := map[string]any{"status": "created", "sourceId": r.target, "policyRevision": r.revision}
	if r.columnFacts != "" {
		body["columnFacts"] = r.columnFacts
	}
	files := r.writeDraft()
	r.save(r.ctx)
	if saved, err := config.LoadTicket(r.configPath); err == nil && saved.SourceID == r.target {
		files = append(files, r.configPath)
	}
	body["files"] = files
	return r.done(body)
}

// writeNew never replaces a file.
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return errors.New(cause(err))
	}
	_, err = f.Write(data)
	if closed := f.Close(); err == nil {
		err = closed
	}
	if err != nil {
		os.Remove(path)
		return errors.New(cause(err))
	}
	return nil
}

// done prints what comes next: the routes of a framework and the first question.
func (r *initRun) done(body map[string]any) (any, error) {
	var b strings.Builder
	if f, ok := frameworks[r.framework]; ok {
		if f.mysql != r.plan.mysql() {
			r.say("Note: these routes use %s, and your source is %s. Use the driver of your database in the client file.", f.client, map[bool]string{true: "MySQL or MariaDB", false: "PostgreSQL"}[r.plan.mysql()])
		}
		routes := make(map[string]string)
		for _, name := range f.files {
			data, err := snippets.ReadFile("snippets/" + f.dir + "/" + name)
			if err != nil {
				return nil, err
			}
			routes[name] = string(data)
			fmt.Fprintf(&b, "// %s\n%s\n", name, data)
		}
		r.say("The routes read KAIZEN_API_KEY, DATABASE_URL and KAIZEN_SOURCE_ID=%s from the environment.", r.target)
		body["framework"], body["routes"] = r.framework, routes
	}
	b.WriteString(askExample + "\n")
	body["next"] = askExample
	return &ticketResult{text: b.String(), body: body}, nil
}
