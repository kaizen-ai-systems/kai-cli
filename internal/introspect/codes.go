package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
)

// The codes of a column, such as the values of a status, for a draft of
// kai.meanings.yaml.
//
// Invariants:
//  1. Everything is read in one read-only transaction with a deadline.
//  2. A value of a row is read only from a column that passes the gate: its type
//     is an integer or a string that a contract can describe, its name is one of
//     a code, and it is no key and not the tenant column. Any other column gives
//     at most what the schema itself declares. A caller whose tenant column nobody
//     has checked sets Unchecked, and a name that no column has ends the run
//     before the first value.
//  3. A column with more than maxCodes values keeps none of them.
//  4. One column that cannot be read does not end the others, and each has its own
//     time limit.

const (
	maxCodes      = 20
	codesTimeout  = 5 * time.Minute
	codeReadLimit = 2 * time.Second // for one column
)

// Where the values of a CodeColumn come from.
const (
	CodesDeclared   = "declared"   // an enum type or a CHECK constraint
	CodesStatistics = "statistics" // the planner's estimate
	CodesRead       = "data"
)

// CodeColumn is one column with the codes that it holds, or with the reason why
// kai has none.
type CodeColumn struct {
	Table, Column string
	Kind          string // integer or string
	Origin        string
	Values        []string
	Reason        string // "" when Values has the codes
	// Candidate is false for a column that the gate leaves out.
	Candidate bool
}

// CodeSelection is what to look at.
type CodeSelection struct {
	Schemas []string
	Tables  map[string]bool
	Tenant  string // the tenant column
	// Unchecked says that Tenant is what a user typed and no more.
	Unchecked bool
	Column    string // only this one, or ""
	Exact     bool   // PostgreSQL: read the tables and not the statistics
}

const (
	reasonMany     = "not a code column"
	reasonEstimate = "not a code column (estimate). --exact reads the table"
	reasonNoStats  = "not drafted: no statistics. Run ANALYZE, or read the table with --exact"
	reasonEmpty    = "not drafted: the column has no value yet"
	reasonTimeout  = "skipped: timeout"
	reasonNative   = "not eligible: a contract cannot describe a native PostgreSQL enum"
	reasonType     = "not eligible: a contract describes only integer and text columns without a domain"
	reasonKey      = "not read: the column is a key"
	reasonTenant   = "not read: the tenant column"
	reasonName     = "not read: the name is not one of a code column, such as status, type or order_state"
)

var codeNames = wordSet("status state type kind code stage tier level category priority reason phase mode role plan channel method outcome")

func codeName(column string) bool {
	return codeNames[lowerASCII(column[strings.LastIndexByte(column, '_')+1:])]
}

// gate is the reason not to read the values of a column, or "".
func (s CodeSelection) gate(column string, kind string, key bool) string {
	switch {
	case kind == "":
		return reasonType
	case strings.EqualFold(column, s.Tenant):
		return reasonTenant
	case key:
		return reasonKey
	case !codeName(column):
		return reasonName
	}
	return ""
}

// known refuses a tenant column that no column of the schemas has: a typing error
// would leave the real one open to the gate.
func (s CodeSelection) known(seen bool) error {
	if seen || !s.Unchecked {
		return nil
	}
	return errors.New("no column in " + strings.Join(s.Schemas, ", ") + " has the name of the tenant column. kai read no value. Check --tenant-col")
}

// wants reports whether a run selects the column.
func (s CodeSelection) wants(table, column string) bool {
	return (len(s.Tables) == 0 || s.Tables[table]) && (s.Column == "" || s.Column == column)
}

// codeColumnsQuery: a key is a column of the primary key or of a foreign key, or
// one that is unique by itself. Its values name rows.
const codeColumnsQuery = `SELECT n.nspname, cl.relname, att.attname, typ.typname, typ.typtype::text,
 EXISTS (SELECT 1 FROM pg_catalog.pg_constraint con
   WHERE con.contype = 'f' AND (con.conrelid = cl.oid AND att.attnum = ANY (con.conkey) OR con.confrelid = cl.oid AND att.attnum = ANY (con.confkey)))
 OR EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = cl.oid AND att.attnum = ANY (i.indkey)
   AND (i.indisprimary OR i.indisunique AND i.indpred IS NULL AND i.indnkeyatts = 1)),
 ARRAY(SELECT pg_catalog.pg_get_constraintdef(con.oid) FROM pg_catalog.pg_constraint con
   WHERE con.conrelid = cl.oid AND con.contype = 'c' AND con.convalidated AND NOT con.connoinherit AND con.conkey = ARRAY[att.attnum]
   ORDER BY con.conname)
 FROM pg_catalog.pg_class cl
 JOIN pg_catalog.pg_namespace n ON n.oid = cl.relnamespace
 JOIN pg_catalog.pg_attribute att ON att.attrelid = cl.oid AND att.attnum > 0 AND NOT att.attisdropped
 JOIN pg_catalog.pg_type typ ON typ.oid = att.atttypid
 WHERE n.nspname = ANY ($1) AND cl.relkind IN ('r', 'p') AND NOT cl.relispartition
 ORDER BY n.nspname, cl.relname, att.attnum`

// A partitioned table has statistics of all its partitions only.
const codeStatisticsQuery = `SELECT n_distinct, most_common_vals::text::text[] FROM pg_catalog.pg_stats
 WHERE schemaname = $1 AND tablename = $2 AND attname = $3 ORDER BY inherited DESC LIMIT 1`

// PostgresCodes looks for code columns in base tables.
func PostgresCodes(ctx context.Context, db *sql.DB, s CodeSelection) ([]CodeColumn, error) {
	ctx, cancel := context.WithTimeout(ctx, codesTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, safeError(ctx, "cannot start read-only PostgreSQL transaction. Check the DSN and access", err)
	}
	defer tx.Rollback()
	// With row_security off, a policy that hides rows fails the read. Otherwise
	// the codes of the hidden rows would be missing without a sign.
	for _, q := range []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'", "SET LOCAL row_security = off"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return nil, safeError(ctx, "cannot configure PostgreSQL metadata transaction", err)
		}
	}
	type column struct {
		CodeColumn
		schema, table string
		native, key   bool
		checks        []string
	}
	var columns []column
	tenant := false
	tables := newExport(s.Tables, nil)
	err = func() error {
		rows, err := tx.QueryContext(ctx, codeColumnsQuery, pq.Array(s.Schemas))
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c column
			var typeName, typeKind string
			if err := rows.Scan(&c.schema, &c.table, &c.Column, &typeName, &typeKind, &c.key, pq.Array(&c.checks)); err != nil {
				return err
			}
			c.Table = c.schema + "." + c.table
			if _, seen := tables.index[c.Table]; !seen {
				if err := tables.addTable(c.schema, c.table); err != nil {
					return err
				}
			}
			switch typeName {
			case "int2", "int4", "int8":
				c.Kind = "integer"
			case "text", "varchar":
				c.Kind = "string"
			}
			c.native = typeKind == "e"
			tenant = tenant || strings.EqualFold(c.Column, s.Tenant)
			if s.wants(c.Table, c.Column) {
				columns = append(columns, c)
			}
		}
		return rows.Err()
	}()
	var limit LimitError
	if errors.As(err, &limit) {
		return nil, limit
	}
	if err != nil {
		return nil, safeError(ctx, "cannot query PostgreSQL metadata. Check catalog permissions", err)
	}
	if err := tables.missing(); err != nil {
		return nil, err
	}
	if err := s.known(tenant); err != nil {
		return nil, err
	}

	out := make([]CodeColumn, 0, len(columns))
	for _, c := range columns {
		c.Reason = s.gate(c.Column, c.Kind, c.key)
		c.Candidate = c.Reason == ""
		var declared []string
		if c.Kind != "" && c.Reason != reasonTenant {
			declared = checkedCodes(c.checks, c.Column, c.Kind, false)
		}
		switch {
		case declared != nil:
			c.Values, c.Origin, c.Reason, c.Candidate = declared, CodesDeclared, "", true
		case c.native:
			c.Reason, c.Candidate = reasonNative, true
		case c.Reason != "":
		default:
			read := estimateCodes
			if s.Exact {
				read = readCodes
			}
			if err := oneColumn(ctx, tx, func() { read(ctx, tx, &c.CodeColumn, c.schema, c.table) }); err != nil {
				return nil, err
			}
		}
		out = append(out, c.CodeColumn)
	}
	return out, nil
}

// oneColumn runs the read of one column. A failed statement aborts a PostgreSQL
// transaction, and the savepoint restores it together with the timeout.
func oneColumn(ctx context.Context, tx *sql.Tx, read func()) error {
	exec := func(statement string) error {
		if _, err := tx.ExecContext(ctx, statement); err != nil {
			return safeError(ctx, "cannot go on in the PostgreSQL transaction", err)
		}
		return nil
	}
	if err := exec("SAVEPOINT kai_codes"); err != nil {
		return err
	}
	if err := exec(fmt.Sprintf("SET LOCAL statement_timeout = '%dms'", codeReadLimit.Milliseconds())); err != nil {
		return err
	}
	read()
	if ctx.Err() != nil {
		return safeError(ctx, "cannot read the codes", ctx.Err())
	}
	return exec("ROLLBACK TO SAVEPOINT kai_codes")
}

// estimateCodes takes the codes that the planner knows. They can be a part of the
// codes of the column.
func estimateCodes(ctx context.Context, tx *sql.Tx, c *CodeColumn, schema, table string) {
	var distinct float64
	var common []string
	err := tx.QueryRowContext(ctx, codeStatisticsQuery, schema, table, c.Column).Scan(&distinct, pq.Array(&common))
	switch {
	case errors.Is(err, sql.ErrNoRows):
		c.Reason = reasonNoStats
	case err != nil:
		c.Reason = skipped(err)
	case distinct > maxCodes || distinct < 0: // a negative one is a fraction of the rows
		c.Reason = reasonEstimate
	case len(common) == 0:
		c.Reason = reasonNoStats
	case len(common) > maxCodes:
		c.Reason = reasonEstimate
	default:
		c.Origin, c.Values = CodesStatistics, common
	}
}

// readCodes reads the distinct values of one column.
func readCodes(ctx context.Context, tx *sql.Tx, c *CodeColumn, schema, table string) {
	name := pq.QuoteIdentifier(c.Column)
	value := name
	if c.Kind == "string" {
		value += ` COLLATE "C"` // compares bytes, as a contract does
	}
	distinctCodes(ctx, tx, c, fmt.Sprintf("SELECT DISTINCT %s FROM %s.%s WHERE %s IS NOT NULL LIMIT %d", value, pq.QuoteIdentifier(schema), pq.QuoteIdentifier(table), name, maxCodes+1))
}

// skipped is the reason of a column whose read failed.
func skipped(err error) string {
	var postgres *pq.Error
	var server *mysql.MySQLError
	switch {
	case errors.As(err, &postgres) && postgres.Code == "57014", errors.As(err, &server) && (server.Number == 3024 || server.Number == 1969):
		return reasonTimeout
	case errors.As(err, &postgres) && postgres.Code == "42501":
		return "skipped: this role may not read the column, or row-level security hides rows from it (SQLSTATE 42501)"
	}
	return "skipped: " + ErrorCode(err)
}

// distinctCodes fills in the values or the reason.
func distinctCodes(ctx context.Context, tx *sql.Tx, c *CodeColumn, query string) {
	values, err := func() (values []string, err error) {
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var value string
			if err := rows.Scan(&value); err != nil {
				return nil, err
			}
			values = append(values, value)
		}
		return values, rows.Err()
	}()
	switch {
	case err != nil:
		c.Reason = skipped(err)
	case len(values) > maxCodes:
		c.Reason = reasonMany
	case len(values) == 0:
		c.Reason = reasonEmpty
	default:
		c.Origin, c.Values = CodesRead, values
	}
}

// Each %s is the parameter list of the selected databases.
const (
	mysqlCodeColumnsQuery = `SELECT table_schema, table_name, column_name, data_type, column_type
 FROM information_schema.columns WHERE table_schema IN (%s) ORDER BY table_schema, table_name, ordinal_position`

	// An expression in an index has no column name.
	mysqlCodeUniqueQuery = `SELECT table_schema, table_name, index_name, COALESCE(column_name, '')
 FROM information_schema.statistics WHERE non_unique = 0 AND table_schema IN (%s)`

	mysqlCodeForeignQuery = `SELECT table_schema, table_name, column_name, referenced_table_schema, referenced_table_name, referenced_column_name
 FROM information_schema.key_column_usage WHERE referenced_table_name IS NOT NULL AND table_schema IN (%s)`
)

// MySQLCodes does the same for MySQL and MariaDB, where a statement that runs into
// its time limit fails alone.
func MySQLCodes(ctx context.Context, db *sql.DB, s CodeSelection) ([]CodeColumn, error) {
	ctx, cancel := context.WithTimeout(ctx, codesTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, safeMySQLError(ctx, "cannot start read-only MySQL transaction. Check the DSN and access", err)
	}
	defer tx.Rollback()
	const unreadable = "cannot query MySQL metadata. Check catalog permissions"
	var version string
	if err := tx.QueryRowContext(ctx, "SELECT VERSION()").Scan(&version); err != nil {
		return nil, safeMySQLError(ctx, unreadable, err)
	}
	// read gives each row as text.
	read := func(query string, row func([]string) error) error {
		args := make([]any, len(s.Schemas))
		for i, schema := range s.Schemas {
			args[i] = schema
		}
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(query, strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")), args...)
		if err != nil {
			return safeMySQLError(ctx, unreadable, err)
		}
		defer rows.Close()
		names, err := rows.Columns()
		if err != nil {
			return safeMySQLError(ctx, unreadable, err)
		}
		values, into := make([]string, len(names)), make([]any, len(names))
		for i := range values {
			into[i] = &values[i]
		}
		for rows.Next() {
			if err := rows.Scan(into...); err != nil {
				return safeMySQLError(ctx, unreadable, err)
			}
			if err := row(values); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return safeMySQLError(ctx, unreadable, err)
		}
		return nil
	}

	base := newExport(s.Tables, nil)
	if err := read(mysqlTablesQuery, func(v []string) error { return base.addTable(v[0], v[1]) }); err != nil {
		return nil, err
	}
	if err := base.missing(); err != nil {
		return nil, err
	}
	keys := make(map[[2]string]bool)       // by table and column
	unique := make(map[[2]string][]string) // columns by table and index
	if err := read(mysqlCodeUniqueQuery, func(v []string) error {
		index := [2]string{v[0] + "." + v[1], v[2]}
		unique[index] = append(unique[index], v[3])
		return nil
	}); err != nil {
		return nil, err
	}
	for index, columns := range unique {
		if index[1] == "PRIMARY" || len(columns) == 1 {
			for _, column := range columns {
				keys[[2]string{index[0], lowerASCII(column)}] = true
			}
		}
	}
	if err := read(mysqlCodeForeignQuery, func(v []string) error {
		keys[[2]string{v[0] + "." + v[1], lowerASCII(v[2])}], keys[[2]string{v[3] + "." + v[4], lowerASCII(v[5])}] = true, true
		return nil
	}); err != nil {
		return nil, err
	}
	type column struct {
		CodeColumn
		schema, table, columnType string
	}
	var columns []column
	tenant := false
	if err := read(mysqlCodeColumnsQuery, func(v []string) error {
		tenant = tenant || strings.EqualFold(v[2], s.Tenant)
		c := column{CodeColumn: CodeColumn{Table: v[0] + "." + v[1], Column: v[2]}, schema: v[0], table: v[1], columnType: v[4]}
		if _, ok := base.index[c.Table]; !ok || !s.wants(c.Table, c.Column) {
			return nil
		}
		switch lowerASCII(v[3]) {
		case "tinyint", "smallint", "mediumint", "int", "bigint":
			c.Kind = "integer"
		case "varchar", "char", "enum":
			c.Kind = "string"
		}
		columns = append(columns, c)
		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.known(tenant); err != nil {
		return nil, err
	}

	definitions := make(map[string]string)
	quote := func(name string) string { return "`" + strings.ReplaceAll(name, "`", "``") + "`" }
	out := make([]CodeColumn, 0, len(columns))
	for _, c := range columns {
		c.Reason = s.gate(c.Column, c.Kind, keys[[2]string{c.Table, lowerASCII(c.Column)}])
		c.Candidate = c.Reason == ""
		var declared []string
		if c.Kind != "" && c.Reason != reasonTenant {
			if declared = enumCodes(c.columnType); declared == nil {
				definition, ok := definitions[c.Table]
				if !ok {
					// A role without the privilege for it has the table's data only.
					var name string
					_ = tx.QueryRowContext(ctx, "SHOW CREATE TABLE "+quote(c.schema)+"."+quote(c.table)).Scan(&name, &definition)
					definitions[c.Table] = definition
				}
				declared = checkedCodes(mysqlChecks(definition), c.Column, c.Kind, true)
			}
		}
		switch {
		case declared != nil:
			c.Values, c.Origin, c.Reason, c.Candidate = declared, CodesDeclared, "", true
		case c.Reason == "":
			value := quote(c.Column)
			if c.Kind == "string" {
				value = "CAST(" + value + " AS BINARY)" // compares bytes, as a contract does
			}
			from := fmt.Sprintf("DISTINCT %s FROM %s.%s WHERE %s IS NOT NULL LIMIT %d", value, quote(c.schema), quote(c.table), quote(c.Column), maxCodes+1)
			if strings.Contains(strings.ToLower(version), "mariadb") {
				distinctCodes(ctx, tx, &c.CodeColumn, fmt.Sprintf("SET STATEMENT max_statement_time=%g FOR SELECT %s", codeReadLimit.Seconds(), from))
			} else {
				distinctCodes(ctx, tx, &c.CodeColumn, fmt.Sprintf("SELECT /*+ MAX_EXECUTION_TIME(%d) */ %s", codeReadLimit.Milliseconds(), from))
			}
		}
		if ctx.Err() != nil {
			return nil, safeMySQLError(ctx, "cannot read the codes", ctx.Err())
		}
		out = append(out, c.CodeColumn)
	}
	return out, nil
}

// statementTokens reads one statement that the server wrote, or nothing.
func statementTokens(statement string, mysql bool) []token {
	d, err := newDDL([]byte(statement+";"), nil, mysql)
	if err != nil {
		return nil
	}
	tokens, problem := d.statement()
	if problem != nil {
		return nil
	}
	return tokens
}

// enumCodes returns the members of a MySQL enum type.
func enumCodes(columnType string) []string {
	c := &cursor{tokens: statementTokens(columnType, true)}
	if !c.take("enum") {
		return nil
	}
	members, _ := c.group()
	var values []string
	for _, member := range commas(members) {
		if len(member) != 1 || member[0].kind != textToken {
			return nil
		}
		values = append(values, member[0].text)
	}
	return values
}

// mysqlChecks returns the text of each enforced CHECK in a CREATE TABLE.
func mysqlChecks(definition string) (checks []string) {
	c := &cursor{tokens: statementTokens(definition, true)}
	for !c.done() && !c.peek(0).symbol("(") {
		c.next()
	}
	elements, _ := c.group()
	for e := (&cursor{tokens: elements}); !e.done(); {
		if !e.take("check") {
			if _, ok := e.group(); !ok {
				e.next()
			}
			continue
		}
		if inside, ok := e.group(); ok && !e.at("not enforced") {
			var b strings.Builder
			for _, t := range inside {
				switch t.kind {
				case nameToken:
					b.WriteString("`" + strings.ReplaceAll(t.text, "`", "``") + "` ")
				case textToken:
					b.WriteString(t.raw + " ")
				default:
					b.WriteString(t.text + " ")
				}
			}
			checks = append(checks, "CHECK ("+b.String()+")")
		}
	}
	return checks
}

// checkedCodes returns the values that a CHECK of the form column IN (...) allows.
func checkedCodes(checks []string, column, kind string, mysql bool) []string {
	for _, check := range checks {
		if values := listedCodes(statementTokens(check, mysql), column, kind, mysql); values != nil {
			return values
		}
	}
	return nil
}

// listedCodes reads CHECK (column IN (constant, ...)), which PostgreSQL writes as
// column = ANY (ARRAY[constant::type, ...]). Without the brackets and the casts
// between types of one kind, a check of that form is a name, two or three words and
// constants, and every other expression has something more.
func listedCodes(tokens []token, column, kind string, mysql bool) []string {
	flat := make([]token, 0, len(tokens))
	for _, t := range tokens {
		if !t.symbol("(") && !t.symbol(")") && !t.symbol("[") && !t.symbol("]") {
			flat = append(flat, t)
		}
	}
	c := &cursor{tokens: flat}
	cast := func() bool {
		for c.peek(0).symbol(":") && c.peek(1).symbol(":") {
			c.i += 2
			text := c.take("character varying") || c.take("text")
			if text != (kind == "string") || !text && !c.take("integer") && !c.take("bigint") && !c.take("smallint") {
				return false
			}
		}
		return true
	}
	c.take("check")
	name, ok := c.takeName()
	if !ok || name != column && !(mysql && strings.EqualFold(name, column)) || !cast() {
		return nil
	}
	if mysql {
		ok = c.take("in")
	} else {
		ok = c.takeSymbol("=") && c.take("any array")
	}
	if !ok {
		return nil
	}
	var values []string
	for {
		if mysql && c.peek(0).kind == wordToken && strings.HasPrefix(c.peek(0).text, "_") {
			c.next() // _utf8mb4 before a string
		}
		sign := ""
		if c.takeSymbol("-") {
			sign = "-"
		}
		t := c.next()
		// PostgreSQL writes a negative constant as '-1'::integer.
		quoted := t.kind == textToken && sign == ""
		if !quoted && (kind == "string" || t.kind != numToken) || quoted && mysql && kind == "integer" || !cast() {
			return nil
		}
		values = append(values, sign+t.text)
		if c.done() {
			return values
		}
		if !c.takeSymbol(",") {
			return nil
		}
	}
}
