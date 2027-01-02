package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

// kai meanings drafts kai.meanings.yaml from a database of the user, and kai
// meanings suggest --column does the same for one column.
//
// Invariants:
//
//	D1  Neither makes a request. They need no key and create no SDK client.
//	D2  A value of a row can get into the file only from a column that passes the
//	    gate of introspect.CodeSelection, and only when it can be a key of a
//	    contract. The gate leaves out the tenant column, so kai opens no database
//	    before it knows that column, and none when two sources name different ones.
//	    No count of rows and no frequency is written or printed.
//	D3  Every label is empty, and the compiler refuses an empty label. So nobody
//	    pushes a draft by accident.
//	D4  The draft never replaces a file. A suggestion changes one only with
//	    --write, and adds lines only.

const meaningsDraftHelp = `Usage: kai meanings --db-env NAME [flags]
       kai meanings pull | push | suggest --table SCHEMA.TABLE --column COLUMN
       kai meanings list | suggest SOURCE | check | confirm | revoke

Drafts ` + meaningsFilename + `, the file that says what the codes in your columns mean. You fill in the labels, and kai meanings push sends the file.

kai meanings --db-env and its other name kai meanings draft make no request to Kaizen. They read your database in one read-only transaction:
  1. the members of a MySQL or MariaDB enum type, and the values of a CHECK (column IN (...)) constraint
  2. the distinct values of an integer or text column whose name ends in a word such as status, type, state, kind or code, that is no key and not the tenant column, and that has at most 20 of them. On PostgreSQL they come from the planner statistics and can be incomplete. --exact reads the table instead
No other value is read. The file is the only place they go to.

The dialect, the tables and the tenant column come from ` + config.TicketFilename + ` when it exists. The tenant column can also come from ` + policyFilename + ` or from --tenant-col. Without it kai opens no database, because a tenant column can have the name of a code column, such as company_code. kai also opens none when two of the three name different columns.

Exit codes:
  0  the draft was written, or there is nothing to draft
  1  the file could not be written
  2  a flag, a file or the database refused the run

Flags:`

// codeReader reads the codes of columns. It is a ticket without a request.
type codeReader struct {
	*ticket
	exact     bool
	tenant    string
	unchecked bool // tenant comes from the flag alone
}

func (c *command) codeReader() *codeReader {
	r := &codeReader{ticket: &ticket{command: c, dsn: &dsnInput{}, configPath: config.TicketFilename}}
	c.databaseInput(r.ticket)
	c.flags.StringVar(&r.dialect, "dialect", "", "postgres, mysql or mariadb (default the saved one, else postgres)")
	c.flags.StringVar(&r.tenantCol, "tenant-col", "", "tenant column, whose values kai never reads (default the one of "+config.TicketFilename+" or "+policyFilename+")")
	c.flags.BoolVar(&r.exact, "exact", false, "PostgreSQL: read the distinct values of the tables, not the planner statistics")
	return r
}

// local fills in what the saved setup and the policy file know. It reads each source
// of the tenant column, because the gate leaves out one column only: with another
// name in one of them, kai could read the values of the real one as codes. Names that
// differ in case alone agree, because the gate leaves out every spelling.
func (r *codeReader) local() error {
	if r.has("dialect") && !slices.Contains([]string{"postgres", "mysql", "mariadb"}, r.dialect) {
		return usageError("--dialect must be postgres, mysql or mariadb")
	}
	if !r.has("db-env") && (r.exact || r.has("tenant-col") || r.has("db-ca-file") || r.has("db-plaintext-host")) {
		return usageError("--exact, --tenant-col, --db-ca-file and --db-plaintext-host need a database: --db-env")
	}
	if r.has("tenant-col") && !config.ValidTicketIdentifier(r.tenantCol) {
		return usageError("--tenant-col must be a plain column name: letters, digits and _, at most 63")
	}
	file, err := config.LoadTicket(r.configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	r.plan.dialect = kaizen.DialectPostgres
	if file != nil {
		r.plan, r.tenant = planOf(file.TicketSetup), file.TenantCol
	}
	switch r.dialect {
	case "postgres":
		r.plan.dialect = kaizen.DialectPostgres
	case "mysql", "mariadb":
		r.plan.dialect = kaizen.DialectMySQL
	}
	if !r.has("db-env") {
		return nil // kai reads no value, so it needs no tenant column
	}
	from := r.configPath
	data, err := os.ReadFile(policyFilename)
	if err == nil {
		policy, err := compilePolicy(data, r.plan.dialect)
		switch {
		case err != nil:
			return fileError(policyFilename, err)
		case r.tenant == "":
			r.tenant, from = policy.column, policyFilename
		case !strings.EqualFold(r.tenant, policy.column):
			return usageError(fmt.Sprintf("%s has the tenant column %s, and %s has %s. kai did not open the database, because it could read the values of a tenant column as codes. Correct the file that is wrong", r.configPath, r.tenant, policyFilename, policy.column))
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return usageError("cannot read " + policyFilename + ": " + cause(err))
	}
	switch {
	case r.tenant == "" && r.tenantCol != "":
		r.tenant, r.unchecked = r.tenantCol, true
	case r.tenantCol != "" && !strings.EqualFold(r.tenant, r.tenantCol):
		return usageError("--tenant-col names another column than " + from + ", which has " + r.tenant)
	case r.tenant == "":
		return usageError("kai does not know your tenant column, so it did not open the database: a column such as company_code can look like one with codes. Name it with --tenant-col, or run kai init first")
	}
	return nil
}

// codes reads the database. tables is the value of --tables, or empty.
func (r *codeReader) codes(column string) ([]introspect.CodeColumn, error) {
	if err := r.openDSN(r.plan.mysql()); err != nil {
		return nil, err
	}
	defer r.db.Close()
	fallback, system := "public", postgresSystemSchemas
	if r.plan.mysql() {
		fallback, system = r.db.name, introspect.MySQLSystemSchemas
	}
	s := introspect.CodeSelection{Tenant: r.tenant, Unchecked: r.unchecked, Column: column, Exact: r.exact}
	tables := r.tables
	if tables == "" {
		tables = strings.Join(r.plan.tables, ",")
	}
	var err error
	switch {
	case tables != "":
		if s.Schemas, s.Tables, err = schemaSelection(tables, true, fallback, system); err != nil {
			return nil, err
		}
	case fallback == "":
		return nil, usageError("name a database in the DSN, or --tables database.table")
	default:
		if s.Schemas, _, err = schemaSelection(fallback, false, "", system); err != nil {
			return nil, err
		}
	}
	if err := r.db.connect(r.ctx); err != nil {
		return nil, usageError(err.Error())
	}
	read := introspect.PostgresCodes
	if r.plan.mysql() {
		read = introspect.MySQLCodes
	}
	columns, err := read(r.ctx, r.db.DB, s)
	if err != nil {
		return nil, usageError(err.Error())
	}
	return columns, nil
}

// codeBlock turns the codes of a column into an enum with empty labels. reason
// says why there is none.
func codeBlock(c introspect.CodeColumn) (enum *kaizen.AkumaColumnEnum, notes []string, reason string) {
	if c.Reason != "" {
		return nil, nil, c.Reason
	}
	enum = &kaizen.AkumaColumnEnum{Type: c.Kind, Values: make(map[string]string)}
	dropped := 0
	for _, value := range c.Values {
		if !validMeaningsKey(c.Kind, value) || len(enum.Values) == maxMeaningsKeys {
			dropped++
			continue
		}
		enum.Values[value] = ""
	}
	if len(enum.Values) == 0 {
		return nil, nil, "not drafted: no value of it can be a key. A key is 1 to 64 plain ASCII characters"
	}
	if c.Origin == introspect.CodesStatistics {
		notes = append(notes, "from planner statistics, may be incomplete")
	}
	if dropped > 0 {
		notes = append(notes, fmt.Sprintf("%s not listed: a key is 1 to 64 plain ASCII characters, and a column has at most 64", counted(dropped, "more value")))
	}
	return enum, notes, ""
}

func (c *command) draftMeanings(args []string) (any, error) {
	r := c.codeReader()
	c.flags.StringVar(&r.tables, "tables", "", "comma-separated tables (default those of the saved setup, else the whole schema)")
	out := c.flags.String("out", meaningsFilename, "file to write. It must not exist")
	if err := c.parseArgs(args, 0); err != nil {
		return nil, err
	}
	if !c.has("db-env") {
		return nil, usageError("kai meanings drafts from your database: kai meanings --db-env NAME. Use kai meanings --help for the other forms")
	}
	exists := usageError(*out + " exists, and a draft never replaces a file. Name another one with --out, or add one column with kai meanings suggest --table schema.table --column name --write")
	if _, err := os.Lstat(*out); err == nil {
		return nil, exists
	}
	if err := r.local(); err != nil {
		return nil, err
	}
	columns, err := r.codes("")
	if err != nil {
		return nil, err
	}

	contract := kaizen.AkumaReportingContract{Version: 1, Tables: make(map[string]map[string]kaizen.AkumaReportingContractTable)}
	notes := make(map[string][]string)
	type line struct {
		Table  string `json:"table"`
		Column string `json:"column"`
		Origin string `json:"origin,omitempty"`
		Reason string `json:"reason,omitempty"`
	}
	lines := []line{}
	drafted, unnamed := 0, 0
	for _, col := range columns {
		if !col.Candidate {
			continue
		}
		schema, table, _ := strings.Cut(col.Table, ".")
		if !config.ValidTicketIdentifier(table) || !config.ValidTicketIdentifier(col.Column) {
			unnamed++
			continue
		}
		enum, comments, reason := codeBlock(col)
		if reason != "" {
			r.say("%s.%s: %s.", col.Table, col.Column, reason)
			lines = append(lines, line{col.Table, col.Column, "", reason})
			continue
		}
		drafted++
		lines = append(lines, line{col.Table, col.Column, col.Origin, ""})
		if contract.Tables[schema] == nil {
			contract.Tables[schema] = make(map[string]kaizen.AkumaReportingContractTable)
		}
		t := contract.Tables[schema][table]
		if t.Columns == nil {
			t.Columns = make(map[string]kaizen.AkumaReportingContractColumn)
		}
		t.Columns[col.Column] = kaizen.AkumaReportingContractColumn{Enum: enum}
		contract.Tables[schema][table] = t
		notes[col.Table+"."+col.Column] = comments
	}
	if unnamed > 0 {
		r.say("%s left out: a contract holds only names of letters, digits and _.", counted(unnamed, "column"))
	}
	body := map[string]any{"status": "nothing_to_draft", "columns": lines}
	if drafted == 0 {
		return &ticketResult{text: "kai found no codes to draft, and wrote no file.\n", body: body}, nil
	}
	data, err := writeMeanings(contract, notes)
	if err != nil {
		return nil, usageError("cannot write the draft: a schema has a name that the file cannot hold")
	}
	if len(data) > kyaml.MaxBytes {
		return nil, usageError("the draft is larger than 256 KiB. Narrow it with --tables")
	}
	if err := writeNew(*out, data); err != nil {
		if _, taken := os.Lstat(*out); taken == nil {
			return nil, exists
		}
		return nil, fmt.Errorf("cannot write %s: %w", *out, err)
	}
	body["status"], body["file"] = "drafted", *out
	return &ticketResult{text: fmt.Sprintf("Wrote %s with the codes of %s. Say what each code means, delete what is no code, and then run kai meanings push --dry-run.\nNothing was sent.\n", *out, counted(drafted, "column")), body: body}, nil
}

// suggestColumn prints a diff that adds the codes of one column to the file.
func (c *command) suggestColumn(r *codeReader, table, column, file string, write bool) (any, error) {
	switch {
	case !config.ValidTicketTable(table):
		return nil, usageError("with --column, --table is schema.table. A bare name can be a table in several schemas")
	case !config.ValidTicketIdentifier(column):
		return nil, usageError("--column is one column name: letters, digits and _, at most 63")
	}
	if err := r.local(); err != nil {
		return nil, err
	}
	var enum *kaizen.AkumaColumnEnum
	var notes []string
	if r.has("db-env") {
		r.tables = table
		columns, err := r.codes(column)
		if err != nil {
			return nil, err
		}
		if len(columns) != 1 {
			return nil, usageError(fmt.Sprintf("the table %s has no column %s that this database role can see", table, column))
		}
		var reason string
		if enum, notes, reason = codeBlock(columns[0]); reason != "" {
			r.say("%s.%s: %s.", table, column, reason)
			if columns[0].Kind == "" {
				return &ticketResult{text: "Nothing to add.\n", body: map[string]any{"file": file, "diff": "", "written": false}}, nil
			}
			r.say("The block has no values. Add the ones you know.")
			enum = &kaizen.AkumaColumnEnum{Type: columns[0].Kind}
		}
	} else {
		r.say("Without --db-env kai knows no value of %s.%s, so the block has none. Fill in the type (integer or string) and the values, or run again with --db-env.", table, column)
		enum = &kaizen.AkumaColumnEnum{}
	}

	created := false
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		created = true
	} else if err != nil {
		return nil, usageError("cannot read " + file + ": " + cause(err))
	}
	schema, name, _ := strings.Cut(table, ".")
	var changed []byte
	if created {
		changed, err = writeMeanings(kaizen.AkumaReportingContract{Version: 1, Tables: map[string]map[string]kaizen.AkumaReportingContractTable{
			schema: {name: {Columns: map[string]kaizen.AkumaReportingContractColumn{column: {Enum: enum}}}}}}, map[string][]string{table + "." + column: notes})
	} else {
		changed, err = addCodes(data, schema, name, column, enum, notes)
	}
	if err != nil {
		return nil, fileError(file, err)
	}
	diff := unifiedDiff(file, string(data), string(changed), created)
	body := map[string]any{"file": file, "diff": diff, "written": false}
	if diff == "" {
		return &ticketResult{text: "Nothing to add.\n", body: body}, nil
	}
	if write {
		if created {
			err = writeNew(file, changed)
		} else {
			err = replaceFile(file, changed)
		}
		if err != nil {
			return nil, fmt.Errorf("cannot write %s: %w", file, err)
		}
		body["written"] = true
		r.say("Wrote %s. Nothing was sent.", file)
	}
	return &ticketResult{text: diff, body: body}, nil
}
