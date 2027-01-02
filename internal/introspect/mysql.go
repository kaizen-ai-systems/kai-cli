package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const mysqlExportTimeout = time.Minute

// The setting is 0 on a server where Shop and shop are two names.
const mysqlVersionQuery = `SELECT VERSION(), @@lower_case_table_names`

// MySQLSystemSchemas are never exported. The API refuses them in a policy.
var MySQLSystemSchemas = []string{"information_schema", "mysql", "performance_schema", "sys", "ndbinfo", "mysql_innodb_cluster_metadata"}

// Each %s is the parameter list of the selected databases.
const (
	mysqlTablesQuery = `SELECT table_schema, table_name FROM information_schema.tables
 WHERE table_type = 'BASE TABLE' AND table_schema IN (%s) ORDER BY table_schema, table_name`

	mysqlColumnsQuery = `SELECT table_schema, table_name, column_name, column_type, COALESCE(character_set_name, ''), is_nullable
 FROM information_schema.columns WHERE table_schema IN (%s) ORDER BY table_schema, table_name, ordinal_position`

	// With column grants, MySQL 8 drops the hidden columns of a key from
	// key_column_usage but still lists them here. Every foreign key column is
	// indexed, so this view shows which foreign keys could be incomplete.
	mysqlIndexQuery = `SELECT table_schema, table_name, index_name, column_name FROM information_schema.statistics
 WHERE column_name IS NOT NULL AND table_schema IN (%s) ORDER BY table_schema, table_name, index_name, seq_in_index`

	mysqlForeignQuery = `SELECT table_schema, table_name, constraint_name, column_name,
 referenced_table_schema, referenced_table_name, referenced_column_name` + mysqlForeignColumns

	mysqlForeignColumns = ` FROM information_schema.key_column_usage
 WHERE referenced_table_name IS NOT NULL AND table_schema IN (%s)
 ORDER BY table_schema, table_name, constraint_name, ordinal_position`

	// The next three are for a scan only, which also says what it could not follow.
	// The position shows a hidden column in front of a visible one.
	mysqlScanForeignQuery = `SELECT table_schema, table_name, constraint_name, column_name,
 referenced_table_schema, referenced_table_name, referenced_column_name, ordinal_position` + mysqlForeignColumns

	// MySQL 8 lists here every foreign key of a table that the role can see, also one
	// whose columns are all hidden. MariaDB does so for a role that has more than SELECT.
	mysqlConstraintsQuery = `SELECT constraint_schema, table_name, constraint_name, COALESCE(unique_constraint_name, '')
 FROM information_schema.referential_constraints WHERE constraint_schema IN (%s) ORDER BY constraint_schema, table_name, constraint_name`

	// MariaDB lists no foreign key of a table on which the role has SELECT for columns
	// only, and no view tells that from a table without one. This lists the grants of the
	// user, of its roles and of PUBLIC.
	mariaDBGrantsQuery = `SHOW GRANTS`
)

// mariaDBGrant matches a grant on tables: its privileges, each with its columns, then the
// database, the table, the user or role, the host that only a user has, and the grant
// option. A name is quoted as the SQL mode of the server says, or not at all. An asterisk
// for every database or table has no quotes.
var (
	mariaDBGrant   = regexp.MustCompile("^GRANT (" + mariaDBPrivilege + "(?:, " + mariaDBPrivilege + ")*) ON (" + mariaDBName + ")\\.(" + mariaDBName + ") TO (" + mariaDBName + ")(@" + mariaDBName + ")?(?:(?:[^']|'[^']*')*( WITH GRANT OPTION))?")
	mariaDBColumns = regexp.MustCompile(mariaDBColumnList)
)

const (
	mariaDBName       = "(?:`(?:[^`]|``)+`|\"(?:[^\"]|\"\")+\"|[^`\" ,.()@]+)"
	mariaDBColumnList = "\\((?:" + mariaDBName + "(?:, )?)+\\)"
	mariaDBPrivilege  = "[A-Z_]+(?: [A-Z_]+)*(?: " + mariaDBColumnList + ")?"
)

// mariaDBLists has the privileges with which MariaDB lists the foreign keys of a table:
// TABLE_ACLS of its sql/privilege.h, and on a column the same but for SELECT. The grant
// option is one of them too, and has a place of its own in a grant.
var mariaDBLists = []string{"ALL PRIVILEGES", "ALL", "SELECT", "INSERT", "UPDATE", "DELETE", "CREATE", "DROP", "REFERENCES", "INDEX", "ALTER",
	"CREATE VIEW", "SHOW VIEW", "TRIGGER", "DELETE HISTORY", "INSERT ()", "UPDATE ()", "REFERENCES ()"}

// mariaDBMatches compares the name of a database with that in a grant, byte for byte as
// wild_compare in mysys/mf_wcomp.c does: % is any number of bytes, _ is one byte, and a
// backslash makes the byte after it an ordinary one.
func mariaDBMatches(pattern, name []byte) bool {
	var rest, from []byte // what follows the last %, and where in the name it was tried
	many := false
	for len(pattern) > 0 || len(name) > 0 {
		if len(pattern) > 0 && pattern[0] == '%' {
			pattern = pattern[1:]
			many, rest, from = true, pattern, name
			continue
		}
		if len(name) == 0 {
			return false
		}
		if len(pattern) > 0 {
			next, one := pattern, pattern[0] == '_'
			if pattern[0] == '\\' && len(pattern) > 1 {
				next = pattern[1:]
			}
			if one || next[0] == name[0] {
				pattern, name = next[1:], name[1:]
				continue
			}
		}
		if !many {
			return false
		}
		from = from[1:]
		pattern, name = rest, from
	}
	return true
}

// mariaDBRank places the name of a database in a grant as get_magic_sort in
// sql/sql_acl_getsort.inl does: the server takes the lowest rank that matches, so a name
// without wildcards comes before a pattern. Two names can have the same rank.
func mariaDBRank(pattern string) uint64 {
	const size = 64             // of the name of a database
	var plain, one, many uint32 // bytes that match themselves, _ and runs of %
	var prefix, rest uint32     // what is in front of the first wildcard, and what % can match
	for i := 0; i < len(pattern); i++ {
		if c := pattern[i]; c != '%' && c != '_' {
			if c == '\\' && i+1 < len(pattern) {
				i++
			}
			plain++
			continue
		}
		if one+many == 0 {
			prefix = plain
		}
		if pattern[i] == '_' {
			one++
			continue
		}
		for many++; i+1 < len(pattern) && pattern[i+1] == '%'; i++ {
		}
	}
	one, many = min(one, 31), min(many, 31)
	if many > 0 {
		rest = size - plain - one // the server lets it wrap around too
	}
	high, middle, low := 2*uint64(one), uint64(rest), uint64(many)
	if rest > one {
		high, middle, low = 2*uint64(rest)+1, uint64(many), uint64(one)
	}
	return ((high*(size+1)+middle)*32+low)*(size+1) + uint64(prefix)
}

func unquoteMariaDB(name string) string {
	if quote := name[:1]; quote == "`" || quote == `"` {
		return strings.ReplaceAll(name[1:len(name)-1], quote+quote, quote)
	}
	return name
}

// parseMySQLDSN also turns the driver's panic on the removed option strict
// into an error. No message repeats the DSN, which holds the password.
func parseMySQLDSN(dsn string) (cfg *mysql.Config, err error) {
	defer func() {
		if recover() != nil {
			cfg, err = nil, errors.New("the MySQL DSN sets an option the driver has removed, such as strict. Remove it")
		}
	}()
	if cfg, err = mysql.ParseDSN(dsn); err != nil {
		return nil, errors.New("cannot read the MySQL DSN. Write the server as tcp(host:3306), not as a URL, and check the tls value")
	}
	return cfg, nil
}

// MySQLConfig parses a DSN and fixes the driver settings for a metadata read.
// TLS is either off, as for a loopback server, or verified: the options that
// let an attacker on the network downgrade or impersonate it are refused.
func MySQLConfig(dsn string) (*mysql.Config, error) {
	cfg, err := parseMySQLDSN(dsn)
	if err != nil {
		return nil, err
	}
	switch {
	case len(cfg.Params) > 0:
		return nil, errors.New("the MySQL DSN sets server variables. Keep only driver options such as tls and timeout")
	case cfg.TLSConfig == "preferred" || cfg.TLSConfig == "skip-verify":
		return nil, errors.New("the MySQL DSN does not verify the server. Use tls=true")
	case cfg.AllowFallbackToPlaintext:
		return nil, errors.New("the MySQL DSN allows a fallback to plaintext. Remove allowFallbackToPlaintext")
	case cfg.AllowCleartextPasswords && cfg.TLSConfig != "true":
		return nil, errors.New("allowCleartextPasswords in the MySQL DSN requires tls=true")
	}
	cfg.MultiStatements, cfg.InterpolateParams = false, false
	cfg.AllowAllFiles, cfg.AllowOldPasswords, cfg.AllowFallbackToPlaintext = false, false, false
	cfg.Logger = &mysql.NopLogger{} // The default logger writes to stderr.
	return cfg, nil
}

// safeMySQLError describes a driver failure without its text, which can name
// the user and host.
func safeMySQLError(ctx context.Context, message string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		message = "MySQL introspection timed out"
	}
	var server *mysql.MySQLError
	if errors.As(err, &server) {
		message += fmt.Sprintf(" (MySQL error %d)", server.Number)
	}
	return errors.New(message)
}

// mysqlColumnType adds a character set the verified runner cannot compare
// byte for byte, so that a tenant policy on such a column is refused.
func mysqlColumnType(columnType, charset string) string {
	switch charset {
	case "", "ascii", "latin1", "utf8", "utf8mb3", "utf8mb4", "binary":
		return columnType
	}
	return columnType + " character set " + charset
}

// MySQL returns visible base tables as database.table, restricted to wanted
// when nonempty. It serves MySQL and MariaDB.
func MySQL(ctx context.Context, db *sql.DB, schemas []string, wanted map[string]bool) ([]kaizen.AkumaTable, error) {
	tables, _, err := readMySQL(ctx, db, schemas, wanted, nil)
	return tables, err
}

// readMySQL also reads the facts of a scan, where Server is the version as the
// server writes it.
func readMySQL(ctx context.Context, db *sql.DB, schemas []string, wanted map[string]bool, scan *Limits) ([]kaizen.AkumaTable, Facts, error) {
	var facts Facts
	ctx, cancel := context.WithTimeout(ctx, mysqlExportTimeout)
	defer cancel()
	const access = "cannot start read-only MySQL transaction. Check the DSN and access"
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, facts, safeMySQLError(ctx, access, err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, facts, safeMySQLError(ctx, access, err)
	}
	defer tx.Rollback()

	// read binds the databases to a query that selects by them.
	read := func(query string, databases []string, scan func(*sql.Rows) error) error {
		args := make([]any, len(databases))
		for i, database := range databases {
			args[i] = database
		}
		if len(args) > 0 {
			query = fmt.Sprintf(query, strings.TrimSuffix(strings.Repeat("?,", len(args)), ","))
		}
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			var server *mysql.MySQLError
			if query == mariaDBGrantsQuery && errors.As(err, &server) && server.Number == 1290 {
				return nil // The server runs without grants, so it hides nothing.
			}
			return safeMySQLError(ctx, "cannot query MySQL metadata. Check catalog permissions", err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return safeMySQLError(ctx, "failed reading MySQL metadata", err)
		}
		return nil
	}

	out := newExport(wanted, scan)
	err = read(mysqlTablesQuery, schemas, func(r *sql.Rows) error {
		var schema, table string
		if r.Scan(&schema, &table) != nil {
			return errors.New("cannot decode table metadata")
		}
		// The catalog can match Billing for billing, which is another database.
		if !slices.Contains(schemas, schema) || out.left(schema+"."+table) {
			return nil
		}
		if strings.Contains(schema+table, ".") {
			return errors.New("a table or database name contains a dot. Leave it out with --tables")
		}
		return out.addTable(schema, table)
	})
	if err != nil {
		return nil, facts, err
	}
	if err := out.missing(); err != nil {
		return nil, facts, err
	}
	if len(out.tables) == 0 {
		return nil, facts, errors.New("no visible base tables in selected databases. Database names are case-sensitive")
	}
	err = read(mysqlColumnsQuery, schemas, func(r *sql.Rows) error {
		var schema, table, charset, nullable string
		var col kaizen.AkumaColumn
		if r.Scan(&schema, &table, &col.Name, &col.Type, &charset, &nullable) != nil {
			return errors.New("cannot decode column metadata")
		}
		col.Type, col.Nullable = mysqlColumnType(col.Type, charset), nullable == "YES"
		return out.addColumn(schema, table, col)
	})
	if err != nil {
		return nil, facts, err
	}

	// Keys arrive as one row per column, so collect each key before pruning it.
	indexes := make(mysqlIndexes)
	err = read(mysqlIndexQuery, schemas, indexes.of(func(table string) bool { _, ok := out.index[table]; return ok }))
	if err != nil {
		return nil, facts, err
	}
	for table, index := range indexes {
		if cols := index["PRIMARY"]; len(cols) > 0 {
			out.setPrimaryKey(table, cols)
		}
	}
	var foreign []mysqlForeignKey
	query := mysqlForeignQuery
	if scan != nil {
		query = mysqlScanForeignQuery
	}
	err = read(query, schemas, func(r *sql.Rows) error {
		var schema, table, name, column, refSchema, refTable, refColumn string
		var position int
		row := []any{&schema, &table, &name, &column, &refSchema, &refTable, &refColumn}
		if scan != nil {
			row = append(row, &position)
		}
		if r.Scan(row...) != nil {
			return errors.New("cannot decode foreign keys")
		}
		table = schema + "." + table
		if _, ok := out.index[table]; !ok {
			return nil
		}
		if n := len(foreign); n == 0 || foreign[n-1].table != table || foreign[n-1].name != name {
			foreign = append(foreign, mysqlForeignKey{table: table, name: name, refSchema: refSchema, fk: kaizen.AkumaForeignKey{RefTable: refSchema + "." + refTable}})
		}
		key := &foreign[len(foreign)-1]
		key.fk.Columns, key.fk.RefColumns = append(key.fk.Columns, column), append(key.fk.RefColumns, refColumn)
		key.last = position
		return nil
	})
	if err != nil {
		return nil, facts, err
	}
	if scan != nil {
		if facts, err = mysqlFacts(read, schemas, out, foreign, indexes); err != nil {
			return nil, facts, err
		}
	} else {
		for _, key := range foreign {
			if indexes.hide(out, key.table) {
				continue
			}
			if err := out.addForeignKey(key.table, key.fk); err != nil {
				return nil, facts, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, facts, safeMySQLError(ctx, "cannot finish MySQL metadata transaction", err)
	}
	return out.tables, facts, nil
}

// mysqlIndexes has the columns of each index by table and by name.
type mysqlIndexes map[string]map[string][]string

// of adds the indexes of the wanted tables from the rows of mysqlIndexQuery.
func (x mysqlIndexes) of(wanted func(table string) bool) func(*sql.Rows) error {
	return func(r *sql.Rows) error {
		var schema, table, index, column string
		if r.Scan(&schema, &table, &index, &column) != nil {
			return errors.New("cannot decode primary keys")
		}
		if table = schema + "." + table; !wanted(table) {
			return nil
		}
		if x[table] == nil {
			x[table] = make(map[string][]string)
		}
		x[table][index] = append(x[table][index], column)
		return nil
	}
}

// hide reports whether an indexed column of the table is hidden. An upload then has no
// foreign key of that table, because it does not ask which one could be incomplete.
func (x mysqlIndexes) hide(out *export, table string) bool {
	for _, cols := range x[table] {
		if !out.exported(out.index[table], cols) {
			return true
		}
	}
	return false
}

// mysqlForeignKey is what the server shows of a foreign key.
type mysqlForeignKey struct {
	table, name, refSchema string
	last                   int    // the position of the last column
	refIndex               string // the unique index that it refers to
	fk                     kaizen.AkumaForeignKey
}

// whole reports whether the key has no other column than those that MySQL shows. A
// column that is missing in front of one leaves its position free. One that is missing
// at the end leaves an index behind that goes on with a hidden column, because every
// foreign key needs an index that starts with its columns. Such an index can also be
// wider than the key. So kai takes the key only if it refers to the whole primary key:
// InnoDB can extend any other index of the parent.
func (k *mysqlForeignKey) whole(out *export, indexes mysqlIndexes) bool {
	n := len(k.fk.Columns)
	if k.last != n {
		return false
	}
	for _, cols := range indexes[k.table] {
		if len(cols) > n && slices.Equal(cols[:n], k.fk.Columns) && !out.exported(out.index[k.table], cols[n:n+1]) {
			return k.refIndex == "PRIMARY" && len(indexes[k.fk.RefTable]["PRIMARY"]) == n
		}
	}
	return true
}

// mysqlFacts adds the foreign keys that the role can follow, and counts each of the
// others for the table that has it. It looks at every key alone: what is hidden of one
// says nothing about the next. What it returns has no name of anything hidden.
func mysqlFacts(read func(string, []string, func(*sql.Rows) error) error, schemas []string, out *export, foreign []mysqlForeignKey, indexes mysqlIndexes) (Facts, error) {
	var facts Facts
	var folds int
	err := read(mysqlVersionQuery, nil, func(r *sql.Rows) error {
		if r.Scan(&facts.Server, &folds) != nil {
			return errors.New("cannot decode the server version")
		}
		return nil
	})
	if err != nil {
		return facts, err
	}
	mariaDB := strings.Contains(facts.Server, "MariaDB")
	// Such a server can spell the parent of a key otherwise than its table: shop.customer
	// for Shop.Customer. names has the spelling of the table.
	fold := func(name string) string {
		if folds != 0 {
			return strings.ToLower(name)
		}
		return name
	}
	names := make(map[string]string)
	for _, t := range out.tables {
		names[fold(t.Name)] = t.Name
	}

	shown, listed := make(map[[2]string]*mysqlForeignKey), make(map[string]bool)
	for i := range foreign {
		key := &foreign[i]
		shown[[2]string{key.table, key.name}], listed[key.table] = key, true
	}
	err = read(mysqlConstraintsQuery, schemas, func(r *sql.Rows) error {
		var schema, table, name, refIndex string
		if r.Scan(&schema, &table, &name, &refIndex) != nil {
			return errors.New("cannot decode foreign keys")
		}
		table = schema + "." + table
		if _, ok := out.index[table]; !ok {
			return nil
		}
		listed[table] = true
		if key := shown[[2]string{table, name}]; key != nil {
			key.refIndex = refIndex
			return nil
		}
		return out.unfollow(table) // every column of it is hidden
	})
	if err != nil {
		return facts, err
	}

	// A parent that the scan does not have was left out, or the role cannot see it. Its
	// visible columns tell which.
	outside := make(map[string][]string)
	var databases []string
	for _, key := range foreign {
		if parent := fold(key.fk.RefTable); names[parent] == "" {
			outside[parent] = nil
			if !slices.Contains(databases, key.refSchema) {
				databases = append(databases, key.refSchema)
			}
		}
	}
	if len(databases) > 0 {
		isOutside := func(table string) bool { _, ok := outside[fold(table)]; return ok }
		err = read(mysqlColumnsQuery, databases, func(r *sql.Rows) error {
			var schema, table, column, columnType, charset, nullable string
			if r.Scan(&schema, &table, &column, &columnType, &charset, &nullable) != nil {
				return errors.New("cannot decode column metadata")
			}
			if table = schema + "." + table; isOutside(table) {
				names[fold(table)] = table
				outside[fold(table)] = append(outside[fold(table)], column)
			}
			return nil
		})
		if err == nil {
			err = read(mysqlIndexQuery, databases, indexes.of(isOutside))
		}
		if err != nil {
			return facts, err
		}
	}
	for _, key := range foreign {
		if name := names[fold(key.fk.RefTable)]; name != "" {
			key.fk.RefTable = name
		}
		seen := out.exported(out.index[key.table], key.fk.Columns) && (mariaDB || key.whole(out, indexes)) // MariaDB shows all of a key or nothing
		if ref, ok := out.index[key.fk.RefTable]; ok {
			seen = seen && out.exported(ref, key.fk.RefColumns)
		} else {
			seen = seen && !slices.ContainsFunc(key.fk.RefColumns, func(name string) bool { return !slices.Contains(outside[fold(key.fk.RefTable)], name) })
		}
		if seen {
			err = out.addForeignKey(key.table, key.fk)
		} else {
			err = out.unfollow(key.table)
		}
		if err != nil {
			return facts, err
		}
	}
	facts.Unfollowed = out.unfollowed

	if !mariaDB {
		return facts, nil
	}
	unlisted, err := mariaDBUnlisted(read, fold)
	for _, t := range out.tables {
		if !listed[t.Name] && unlisted(t.Name) {
			if facts.Unlisted == nil {
				facts.Unlisted = make(map[string]bool)
			}
			facts.Unlisted[t.Name] = true
		}
	}
	return facts, err
}

// mariaDBUnlisted reads the grants, and tells for a table whether the role has SELECT for
// columns of it and no privilege of mariaDBLists. Each of the grants has a row of its own.
func mariaDBUnlisted(read func(string, []string, func(*sql.Rows) error) error, fold func(string) string) (func(table string) bool, error) {
	type database struct {
		pattern []byte
		grantee string
		lists   bool
	}
	var server bool // whether a grant on every table lists the keys
	var databases []database
	roles := make(map[string]bool)  // the databases that a role has a grant on, and whether one of them lists the keys
	tables := make(map[string]bool) // those with a grant of their own, and whether one of them lists the keys
	err := read(mariaDBGrantsQuery, nil, func(r *sql.Rows) error {
		var grant string
		if r.Scan(&grant) != nil {
			return errors.New("cannot decode grants")
		}
		m := mariaDBGrant.FindStringSubmatch(grant)
		if m == nil {
			return nil // a role, a routine or a proxy
		}
		privileges := strings.Split(mariaDBColumns.ReplaceAllString(m[1], "()"), ", ")
		lists := m[6] != "" || slices.ContainsFunc(privileges, func(name string) bool { return slices.Contains(mariaDBLists, name) })
		name := fold(unquoteMariaDB(m[2]))
		switch {
		case m[2] == "*":
			server = server || lists
		case m[3] == "*":
			if m[5] == "" && m[4] != "PUBLIC" {
				roles[name] = roles[name] || lists
			} else {
				databases = append(databases, database{[]byte(name), m[4] + m[5], lists})
			}
		default:
			name += "." + fold(unquoteMariaDB(m[3]))
			tables[name] = tables[name] || lists
		}
		return nil
	})
	return func(table string) bool {
		table = fold(table)
		if lists, ok := tables[table]; !ok || lists || server {
			return false
		}
		// Of the grants on databases that a user or PUBLIC has, MariaDB takes the first that
		// matches, and they come in its order. So SELECT on sh% says nothing about shop if
		// the same user has EXECUTE on shop.
		schema, _, _ := strings.Cut(table, ".")
		taken := make(map[string]bool) // by grantee, whether what it has on the database lists the keys
		for _, d := range databases {
			if _, ok := taken[d.grantee]; !ok && mariaDBMatches(d.pattern, []byte(schema)) {
				taken[d.grantee] = d.lists
			}
		}
		// A role has those of the roles granted to it too. The server adds up the privileges
		// on one name, and takes the first name in its order. If two have the same rank, the
		// order is not known, so both have to list the keys.
		var first uint64
		for pattern, lists := range roles {
			if !mariaDBMatches([]byte(pattern), []byte(schema)) {
				continue
			}
			rank := mariaDBRank(pattern)
			if best, ok := taken[""]; !ok || rank < first {
				first, taken[""] = rank, lists
			} else if rank == first {
				taken[""] = best && lists
			}
		}
		for _, lists := range taken {
			if lists {
				return false
			}
		}
		return true
	}, err
}
