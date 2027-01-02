package cli

import (
	"cmp"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai ask sends one question for one tenant and prints the verified SQL. With a
// database it also runs the SQL there and prints the first rows. kai preview does
// the same for two tenants.
//
// Invariants, besides those of kai ticket:
//
//	Q1  Nothing is written but the ledger: no setup, no trust, no SQL and no row.
//	    The rows of a run go to stdout and into no request, and never to stderr,
//	    which is what a script or a CI log keeps.
//	Q2  Without --db-env no connection is opened.
//	Q3  With --db-env the steps are, in this order: the saved setup against the
//	    live source and policy, the token, the reply, the database on the
//	    connection that runs, and then the run. A step that fails ends the
//	    command, and the verified SQL is executed zero times.
//	Q4  The source and its policy are read once and taken as found. Nothing is
//	    changed there.
//	Q5  stdout has the SQL and the scope summary as they came or not at all. A reply
//	    that repeats a credential or the private endpoint path of this run is
//	    discarded. stderr is filtered, and a note says when that changed the SQL.

const askHelp = `Usage: kai ask "QUESTION" --tenant ID [flags]

Asks one question for one tenant and prints the SQL that the Kaizen API has verified for that tenant.
With --db-env, kai also runs that SQL in your database and prints the first rows here. No row goes to Kaizen.

What kai ask sends: the source ID, the tenant ID and the question. Kaizen gives its model provider the question, the tenant ID and the names and types of your tables and columns.

The source is the one of ` + config.TicketFilename + `, which kai init and kai ticket write, or the one of --source.
--db-env needs that file. kai compares it with the live source and policy, and it checks your database before it runs anything.
A question uses one query of your daily quota.

Exit codes:
  0  the SQL is verified, and with --db-env it ran and the result is complete
  1  the API refused a request or gave no valid answer
  2  a flag, the configuration or a check of your database refused the run
  3  the API needs a more specific question
  4  the API withheld the SQL
  6  the source of --source does not exist or cannot have a tenant policy
  7  the saved setup, or the token, does not fit the live source
  8  the verified SQL failed in your database
  9  the result reached the row limit of the SQL and may be incomplete, so kai shows no rows

Flags:`

// question declares the flags that kai ask and kai preview share.
func (c *command) question() *ticket {
	t := &ticket{command: c, dsn: &dsnInput{}, configPath: config.TicketFilename, asFound: true, noRowProbe: true, sqlTimeout: 30 * time.Second}
	c.flags.StringVar(&t.sourceID, "source", "", "source ID (default the one of "+config.TicketFilename+")")
	c.databaseInput(t)
	return t
}

func (c *command) askTenant(args []string) (any, error) {
	t := c.question()
	c.flags.StringVar(&t.tenant, "tenant", "", "tenant ID. Required")
	maxRows := c.flags.Int("max-rows", 20, "with --db-env: the most rows to print, from 1 to 1000")
	if err := c.parseArgs(args, 1); err != nil {
		return nil, err
	}
	switch {
	case t.tenant == "":
		return nil, usageError("--tenant is required")
	case !validTenantID(t.tenant):
		return nil, usageError("--tenant must be at most 256 bytes of UTF-8 without a backslash, control or format character")
	case *maxRows < 1 || *maxRows > 1000:
		return nil, usageError("--max-rows must be from 1 to 1000")
	case c.has("max-rows") && !c.has("db-env"):
		return nil, usageError("--max-rows needs a database: --db-env")
	}
	if err := t.ready(); err != nil {
		return nil, err
	}
	defer t.closeDatabase()
	t.say("Sending the tenant ID and the question to %s.", t.shownOrigin)
	if err := t.mint(); err != nil {
		return nil, err
	}
	out := &ticketResult{body: map[string]any{}}
	t.answer(out, func(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
		if t.mode2 {
			t.askDatabase(out, reply, *maxRows)
		} else {
			t.askSQL(out, reply)
		}
	})
	if t.unwritten {
		out.exit = 2
	}
	if out.body != nil {
		out.body["sourceId"], out.body["policyRevision"] = t.target, t.revision
	}
	return out, nil
}

func (t *ticket) closeDatabase() {
	if t.db != nil {
		t.db.Close()
	}
}

// ready does all that comes before the first token: the saved setup, the DSN, the
// source and its policy.
func (t *ticket) ready() error {
	t.mode2 = t.has("db-env")
	if t.question = t.args[0]; !utf8.ValidString(t.question) {
		return usageError("the question must be valid UTF-8")
	}
	if t.sourceID != "" && !sourceUUID.MatchString(t.sourceID) {
		return usageError("--source must be a UUID")
	}
	if !t.mode2 && (t.has("db-ca-file") || t.has("db-plaintext-host")) {
		return usageError("--db-ca-file and --db-plaintext-host need a database: --db-env")
	}
	gone := exitSource
	if t.target = t.sourceID; t.target == "" || t.mode2 {
		file, err := config.LoadTicket(t.configPath)
		switch {
		case errors.Is(err, os.ErrNotExist) && t.mode2:
			return ticketFailure(exitSetup, "--db-env needs the saved setup %s. It names the tables and the tenant column that kai checks in your database. Run kai init first", t.configPath)
		case errors.Is(err, os.ErrNotExist):
			return usageError("name the source with --source ID, or run kai init first. It saves the source in " + t.configPath)
		case err != nil:
			return err
		case t.sourceID != "" && !strings.EqualFold(t.sourceID, file.SourceID):
			return usageError(fmt.Sprintf("with --db-env, kai uses the saved setup %s, which is for source %s. --source names another one", t.configPath, file.SourceID))
		}
		t.saved, t.target, gone = file, file.SourceID, exitSetup
		t.plan = planOf(file.TicketSetup)
	}
	if t.mode2 {
		if err := t.openDSN(t.plan.mysql()); err != nil {
			return err
		}
	}
	if err := t.connect(); err != nil {
		return err
	}
	if err := t.bindEndpoint(); err != nil {
		return err
	}
	if strings.HasPrefix(t.settings.APIKey, "kz_mint_") {
		return usageError(t.who() + " reads the source and its tenant policy, so it needs an owner key and not a mint-only key")
	}
	if err := openLedger(); err != nil {
		return err
	}
	source, live, err := t.lookup(gone)
	if err != nil {
		return err
	}
	if t.mode2 {
		text, differ := t.compareSetup(source, live)
		if len(differ) > 0 {
			fmt.Fprint(&t.diag, text)
			return ticketFailure(exitSetup, "the saved setup does not describe the live source, so kai asked nothing and ran nothing. Different: %s", strings.Join(differ, ", "))
		}
		return nil
	}
	switch {
	case live == nil:
		return ticketFailure(exitSetup, "the source %s has no tenant policy, so there is no token for a tenant of it. Make one with kai init or in the dashboard", t.target)
	case live.Mode != "column_scope":
		return ticketFailure(exitSetup, "the tenant policy of source %s has the mode %s. %s asks for the value of a tenant column, which only column_scope has", t.target, t.clean(live.Mode), t.who())
	}
	t.plan = ticketPlan{dialect: source.Dialect, column: value(live.TenantColumn), valueType: value(live.TenantValueType)}
	t.revision = live.PolicyRevision
	return nil
}

// askSQL prints the SQL of a run without a database.
func (t *ticket) askSQL(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
	if !t.printable(reply.Result.SQL) {
		t.say("kai: The verified SQL has control characters, so kai did not print it on a terminal. Redirect stdout to get the exact text.")
		out.exit, out.body, out.noStdout = 1, nil, true
		return
	}
	t.report(out, reply)
	out.text = reply.Result.SQL + "\n"
	t.scopeReceipt(reply)
	t.say("kai did not run this SQL. --db-env NAME runs it in your database.")
}

// printable reports whether stdout shows the exact text. A terminal acts on
// control characters, and SQL without them is other SQL. JSON escapes them.
func (t *ticket) printable(sql string) bool {
	return t.json || output.Terminal(sql) == sql || !terminalOutput(t.command)
}

func (t *ticket) report(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse) {
	out.body["sql"], out.body["tenantScope"], out.body["rowBound"] = reply.Result.SQL, reply.TenantScope, reply.RowBound
	if reply.ScopeSummary != nil {
		out.body["scopeSummary"] = reply.ScopeSummary
	}
}

// askDatabase is steps 4 and 5 for one tenant.
func (t *ticket) askDatabase(out *ticketResult, reply *kaizen.AkumaInteractiveQueryResponse, maxRows int) {
	conn, err := t.checkedConn()
	if err != nil {
		t.unchecked(out, err)
		return
	}
	defer conn.Close()
	t.report(out, reply)
	t.scopeReceipt(reply)
	t.databaseReceipt(out)
	t.say("Verified SQL:\n%s", reply.Result.SQL)
	if output.Terminal(reply.Result.SQL) != reply.Result.SQL {
		t.say("Note: kai removed control characters from the SQL shown here. --json has the exact text.")
	}
	t.maskNote(reply.Result.SQL, "--json has the exact text.")
	run := t.execute(conn, reply, maxRows)
	out.exit = run.exit
	run.into(out.body)
	t.say("%s%s", run.note, run.shown)
	if run.exit == 0 {
		out.text = output.Rows(run.rows)
	}
}

// unchecked is the end of a run whose database kai could not reach or refused.
func (t *ticket) unchecked(out *ticketResult, err error) {
	out.exit, out.body = 1, nil
	var refused *ticketError
	if errors.As(err, &refused) {
		out.exit = refused.exit
	}
	t.say("kai: %s. The SQL was not run.", strings.TrimSuffix(err.Error(), "."))
}

// What kai knows about a run. A failure of the driver can come before the
// transaction, in it or after it, and the runner does not say which.
const (
	ranReadOnly = "read-only tx" // the runner has read a result of the statement
	runUnknown  = "execution unknown"
	notExecuted = "not executed"
)

// localRun is what came of verified SQL in the database of the user.
type localRun struct {
	exit       int
	badge      string
	note       string // for a person
	shown      string // the end of note where rows are printed
	code       string // of the database
	rows       []map[string]any
	count      int // of the whole result
	truncation kaizen.AkumaTruncation
}

func (r localRun) into(body map[string]any) {
	if r.code != "" {
		body["databaseError"] = r.code
	}
	if r.truncation != "" {
		body["rowCount"], body["truncation"] = r.count, r.truncation
	}
	if r.exit == 0 {
		body["rows"] = r.rows
	}
}

// execute runs verified SQL through the SDK's runner. The connection passed the
// check of the database.
func (t *ticket) execute(conn *sql.Conn, reply *kaizen.AkumaInteractiveQueryResponse, maxRows int) localRun {
	result, err := executeVerified(t.ctx, t.client.Akuma, conn, reply, kaizen.VerifiedRunOptions{TenantID: t.tenant, RLSSetting: t.plan.rls, Timeout: t.sqlTimeout})
	var runner *kaizen.KaizenError
	switch {
	case err == nil:
	case !errors.As(err, &runner):
		code := introspect.ErrorCode(err)
		return localRun{exit: exitDatabase, badge: runUnknown, code: code, note: "kai: Running the verified SQL failed: " + code + "."}
	case runner.Code == "INVALID_REQUEST": // only before the runner sends a statement
		note := "kai: The SDK runner refused the API's reply before running it. Do not use this SQL. Report this to Kaizen."
		if t.plan.mysql() { // the runner has the same code for these
			note += " The runner also refuses a server older than MySQL 8.0 or MariaDB 10.6, and a session whose sql_mode changes how SQL is read, such as ANSI_QUOTES."
		}
		return localRun{exit: 1, badge: notExecuted, note: note}
	case runner.Code == "INVALID_RESPONSE": // only about the result of the statement
		return localRun{exit: exitDatabase, badge: ranReadOnly, note: "kai: The SQL ran, and the SDK runner rejected the result: either two result columns have the same name, or the database returned more rows than the SQL's limit allows."}
	default:
		return localRun{exit: exitDatabase, badge: runUnknown, note: fmt.Sprintf("kai: The SDK runner stopped with %s. kai cannot tell whether the SQL ran.", t.clean(cmp.Or(runner.Code, "no code")))}
	}
	run := localRun{badge: ranReadOnly, count: result.RowCount, truncation: result.Truncation}
	switch result.Truncation {
	case kaizen.AkumaTruncationNone, kaizen.AkumaTruncationLimitReached:
	case kaizen.AkumaTruncationExact, kaizen.AkumaTruncationPossible:
		run.exit = exitTruncated
		run.note = fmt.Sprintf("kai: The result reached the limit of %d rows and may be incomplete, so kai shows no rows. Narrow the question, for example to one month.", result.RowCap)
		return run
	default:
		run.exit = exitDatabase
		run.note = "kai: The SQL ran, and kai cannot tell whether the result is complete. It shows no rows."
		return run
	}
	run.rows = []map[string]any{}
	for _, row := range result.Rows[:min(len(result.Rows), maxRows)] {
		run.rows = append(run.rows, shownRow(row))
	}
	run.note = counted(run.count, "row") + ". The result is complete."
	if result.Truncation == kaizen.AkumaTruncationLimitReached {
		run.note = fmt.Sprintf("%s. The query itself has LIMIT %d, and it was reached.", counted(run.count, "row"), reply.RowBound.SQLLimit)
	}
	if hidden := run.count - len(run.rows); hidden > 0 {
		run.shown = fmt.Sprintf(" The first %d are shown.", len(run.rows))
	}
	return run
}

// shownRow gives each value the form that a person and a JSON reader can use.
// Numbers keep their digits.
func shownRow(row map[string]any) map[string]any {
	out := make(map[string]any, len(row))
	number := func(f float64, bits int) any {
		text := strconv.FormatFloat(f, 'f', -1, bits)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return text
		}
		return json.Number(text)
	}
	for name, v := range row {
		switch v := v.(type) {
		case []byte:
			out[name] = `\x` + hex.EncodeToString(v)
		case float64:
			out[name] = number(v, 64)
		case float32: // a MySQL FLOAT
			out[name] = number(float64(v), 32)
		case time.Time:
			out[name] = v.Format(time.RFC3339Nano)
		default: // nil, string, int64 and bool
			out[name] = v
		}
	}
	return out
}
