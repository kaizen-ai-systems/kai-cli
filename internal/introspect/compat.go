package introspect

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/lib/pq"
)

// The API proves SQL against the uploaded schema. An upload carries no
// collation, no inheritance and no partition, so a run on a local database
// reads those facts from that database first. The PostgreSQL rule follows
// tenantLockClosureSQL and reachedRefusal in the platform's
// akuma/tenant_scope.go and must stay at least as strict.
//
// Invariants:
//  1. Only the fixed statements below are sent. Names are bound parameters.
//  2. Every relation below an uploaded table is judged, to any depth and
//     through partition edges too.
//  3. A read that fails is an error, never a pass.
//  4. A shared table has no tenant column, and that is established: PostgreSQL
//     hides no row of pg_attribute. MySQL and MariaDB list a column only to a role
//     that has a privilege on it, so there the server is asked to resolve the name.
//     The statement is prepared and never executed.

// Compat is what the tenant policy says about the uploaded tables. Names are
// schema.table with exactly one dot.
type Compat struct {
	Tenant, Shared    []string
	Column, ValueType string
}

// CompatError says why SQL checked by the API must not run on this database.
type CompatError struct{ Check, Message string }

func (e *CompatError) Error() string { return e.Message }

// sharedWithColumn is the refusal of a table that the verified SQL reads without
// a tenant filter and that still has rows of each tenant in this database.
func sharedWithColumn(check, table, column string) error {
	return &CompatError{check, fmt.Sprintf("%s is shared in the tenant policy and has the column %s in this database", table, column)}
}

// TxBeginner is a *sql.DB or the *sql.Conn that will run the SQL.
type TxBeginner interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

const uploadedRelations = `uploaded AS (
 SELECT u.schema, u.name, u.tenant, c.oid
 FROM ROWS FROM (pg_catalog.unnest($1::text[]), pg_catalog.unnest($2::text[]), pg_catalog.unnest($3::bool[])) AS u(schema, name, tenant)
 LEFT JOIN pg_catalog.pg_namespace n ON n.nspname = u.schema
 LEFT JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = u.name)`

const compatTablesQuery = `WITH ` + uploadedRelations + `
 SELECT u.schema || '.' || u.name, u.tenant, COALESCE(c.relkind::text, ''), COALESCE(c.relispartition, false),
        COALESCE(a.atttypid::bigint, 0), COALESCE(co.collisdeterministic, false),
        COALESCE(u.tenant AND pg_catalog.row_security_active(u.oid), false)
 FROM uploaded u
 LEFT JOIN pg_catalog.pg_class c ON c.oid = u.oid
 LEFT JOIN pg_catalog.pg_attribute a ON a.attrelid = u.oid AND a.attname = $4 AND a.attnum > 0 AND NOT a.attisdropped
 LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
 ORDER BY 1`

const compatReachedQuery = `WITH RECURSIVE ` + uploadedRelations + `,
 reached(oid, root, tenant) AS (
  SELECT i.inhrelid, u.schema || '.' || u.name, u.tenant
  FROM pg_catalog.pg_inherits i JOIN uploaded u ON i.inhparent = u.oid
  UNION
  SELECT i.inhrelid, r.root, r.tenant
  FROM pg_catalog.pg_inherits i JOIN reached r ON i.inhparent = r.oid)
 SELECT r.root, r.tenant, COALESCE(n.nspname || '.' || c.relname, ''), COALESCE(c.relkind::text, ''),
        COALESCE(c.relispartition, false), COALESCE(u.tenant = r.tenant, false)
 FROM reached r
 LEFT JOIN pg_catalog.pg_class c ON c.oid = r.oid
 LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 LEFT JOIN uploaded u ON u.oid = r.oid
 ORDER BY 1, 3`

// The object IDs of built-in types are the same on every server. A domain has
// its own.
var postgresTenantOIDs = map[string][]int64{
	"text":  {25, 1043},
	"uuid":  {2950},
	"int64": {20, 21, 23},
}

// PostgresCompat checks the database and returns the number of tenant tables
// on which row-level security is active for the connected role.
func PostgresCompat(ctx context.Context, db TxBeginner, c Compat) (rlsActive int, err error) {
	const failed = "cannot check the PostgreSQL catalog"
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return 0, safeError(ctx, failed, err)
	}
	defer tx.Rollback()
	for _, q := range []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return 0, safeError(ctx, failed, err)
		}
	}
	var schemas, names []string
	var tenant []bool
	for i, table := range slices.Concat(c.Tenant, c.Shared) {
		schema, name, _ := strings.Cut(table, ".")
		schemas, names, tenant = append(schemas, schema), append(names, name), append(tenant, i < len(c.Tenant))
	}
	read := func(query string, args []any, scan func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return safeError(ctx, failed, err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return safeError(ctx, failed, err)
		}
		return nil
	}

	args := []any{pq.Array(schemas), pq.Array(names), pq.Array(tenant)}
	seen := 0
	err = read(compatTablesQuery, append(slices.Clone(args), c.Column), func(r *sql.Rows) error {
		var table, kind string
		var isTenant, partition, deterministic, active bool
		var oid int64
		if r.Scan(&table, &isTenant, &kind, &partition, &oid, &deterministic, &active) != nil {
			return errors.New(failed)
		}
		seen++
		if active {
			rlsActive++
		}
		switch {
		case kind == "":
			return &CompatError{"C1", table + " does not exist in this database"}
		case kind != "r" && kind != "p":
			return &CompatError{"C1", table + " is not a table in this database"}
		case partition:
			return &CompatError{"C1", table + " is a partition of another table in this database"}
		case !isTenant && oid != 0:
			return sharedWithColumn("C6", table, c.Column)
		case !isTenant:
		case oid == 0:
			return &CompatError{"C2", fmt.Sprintf("%s has no column %s in this database", table, c.Column)}
		case !slices.Contains(postgresTenantOIDs[c.ValueType], oid):
			return &CompatError{"C2", fmt.Sprintf("the type of %s.%s in this database does not compare exactly with a %s tenant ID. A domain is refused too", table, c.Column, c.ValueType)}
		case c.ValueType == "text" && !deterministic:
			return &CompatError{"C3", fmt.Sprintf("the collation of %s.%s is nondeterministic, so two different tenant IDs can be equal in this database", table, c.Column)}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	if seen != len(names) || seen == 0 {
		return 0, errors.New(failed)
	}

	var kindRefusal, listRefusal *CompatError
	err = read(compatReachedQuery, args, func(r *sql.Rows) error {
		var root, child, kind string
		var isTenant, partition, listed bool
		if r.Scan(&root, &isTenant, &child, &kind, &partition, &listed) != nil {
			return errors.New(failed)
		}
		if kind != "r" && kind != "p" && kindRefusal == nil {
			kindRefusal = &CompatError{"C4", fmt.Sprintf("%s has the partition or child table %s, which is not an ordinary table but, for example, a foreign table. Kaizen's connected execution refuses such a table, and kai ticket applies the same rule. Leave %s out with --tables", root, child, root)}
		}
		if listed || listRefusal != nil {
			return nil
		}
		class := "shared"
		if isTenant {
			class = "tenant"
		}
		if partition {
			listRefusal = &CompatError{"C5", root + " has partitions. The tenant policy that kai ticket writes lists only the uploaded tables, and Kaizen's connected execution refuses a partitioned table unless every partition is listed too. kai ticket applies the same rule. Leave the table out with --tables, or use Mode 1 and read its assumptions."}
		} else {
			listRefusal = &CompatError{"C5", fmt.Sprintf("a query on the %s table %s also reads the rows of its child table %s, which is not an uploaded %s table. Leave %s out with --tables", class, root, child, class, root)}
		}
		return nil
	})
	switch {
	case err != nil:
		return 0, err
	case kindRefusal != nil:
		return 0, kindRefusal
	case listRefusal != nil:
		return 0, listRefusal
	}
	if err := tx.Commit(); err != nil {
		return 0, safeError(ctx, failed, err)
	}
	return rlsActive, nil
}

const (
	mysqlCompatTablesQuery  = `SELECT table_schema, table_name, table_type FROM information_schema.tables WHERE table_schema IN (%s)`
	mysqlCompatColumnsQuery = `SELECT table_schema, table_name, column_name, column_type, COALESCE(character_set_name, '')
 FROM information_schema.columns WHERE table_schema IN (%s) AND column_name = ?`
)

// MySQLCompat checks a MySQL or MariaDB database. These engines have no table
// inheritance, and the verified filter compares bytes there.
func MySQLCompat(ctx context.Context, db TxBeginner, c Compat) error {
	const failed = "cannot check the MySQL catalog"
	ctx, cancel := context.WithTimeout(ctx, mysqlExportTimeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return safeMySQLError(ctx, failed, err)
	}
	defer tx.Rollback()
	uploaded := slices.Concat(c.Tenant, c.Shared)
	var databases []any
	for _, table := range uploaded {
		database, _, _ := strings.Cut(table, ".")
		if !slices.Contains(databases, any(database)) {
			databases = append(databases, database)
		}
	}
	if len(databases) == 0 {
		return errors.New(failed)
	}
	params := strings.TrimSuffix(strings.Repeat("?,", len(databases)), ",")
	read := func(query string, args []any, scan func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(query, params), args...)
		if err != nil {
			return safeMySQLError(ctx, failed, err)
		}
		defer rows.Close()
		for rows.Next() {
			if scan(rows) != nil {
				return errors.New(failed)
			}
		}
		if err := rows.Err(); err != nil {
			return safeMySQLError(ctx, failed, err)
		}
		return nil
	}

	kinds := make(map[string]string)
	folded := make(map[string]int)
	err = read(mysqlCompatTablesQuery, databases, func(r *sql.Rows) error {
		var database, table, kind string
		if err := r.Scan(&database, &table, &kind); err != nil {
			return err
		}
		name := database + "." + table
		kinds[name] = kind
		if kind == "BASE TABLE" {
			folded[strings.ToLower(name)]++
		}
		return nil
	})
	if err != nil {
		return err
	}
	types := make(map[string]string)
	err = read(mysqlCompatColumnsQuery, append(slices.Clone(databases), c.Column), func(r *sql.Rows) error {
		var database, table, column, columnType, charset string
		if err := r.Scan(&database, &table, &column, &columnType, &charset); err != nil {
			return err
		}
		// The catalog's own comparison can also ignore accents.
		if strings.EqualFold(column, c.Column) {
			types[database+"."+table] = mysqlColumnType(columnType, charset)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, table := range uploaded {
		switch kind, ok := kinds[table]; {
		case !ok:
			return &CompatError{"M1", table + " does not exist in this database"}
		case kind != "BASE TABLE":
			return &CompatError{"M1", table + " is not a table in this database"}
		case folded[strings.ToLower(table)] > 1:
			return &CompatError{"M3", "another table has the name " + table + " in a different case"}
		case i >= len(c.Tenant):
		case types[table] == "":
			return &CompatError{"M2", fmt.Sprintf("%s has no column %s in this database", table, c.Column)}
		case !slices.Contains(TenantTypes("mysql", types[table]), c.ValueType):
			return &CompatError{"M2", fmt.Sprintf("the type of %s.%s in this database does not compare exactly with a %s tenant ID", table, c.Column, c.ValueType)}
		}
	}
	for _, table := range c.Shared {
		if err := mysqlLacksColumn(ctx, tx, table, c.Column); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return safeMySQLError(ctx, failed, err)
	}
	return nil
}

// mysqlLacksColumn returns nil only when the server itself says that the table
// has no such column. Both names have the grammar of a saved setup.
func mysqlLacksColumn(ctx context.Context, tx *sql.Tx, table, column string) error {
	database, name, _ := strings.Cut(table, ".")
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf("SELECT `%s` FROM `%s`.`%s`", column, database, name))
	var refused *mysql.MySQLError
	switch {
	case err == nil:
		stmt.Close()
		return sharedWithColumn("M4", table, column)
	case !errors.As(err, &refused):
		return safeMySQLError(ctx, "cannot check the MySQL catalog", err)
	case refused.Number == 1054: // unknown column
		return nil
	}
	return &CompatError{"M5", fmt.Sprintf("kai cannot establish that %s has no column %s with this database role. Give the role a SELECT privilege on the whole table", table, column)}
}

var (
	mysqlTenantInteger = regexp.MustCompile(`^(?:tinyint|smallint|mediumint|int|integer|bigint)(?:\(\d+\))?(?: unsigned)?(?: zerofill)?$`)
	mysqlTenantString  = regexp.MustCompile(`^(varchar|char)(?:\(\d+\))?$`)
)

// TenantTypes returns the values of tenantValueType that an uploaded column
// type supports. The rows of testdata/tenant_types.json pin it to the prover.
func TenantTypes(dialect, columnType string) []string {
	if dialect == "postgres" {
		switch columnType {
		case "uuid":
			return []string{"uuid"}
		case "smallint", "integer", "bigint":
			return []string{"int64"}
		case "text", "character varying":
			return []string{"text"}
		}
		return nil
	}
	columnType = strings.ToLower(columnType)
	if mysqlTenantInteger.MatchString(columnType) {
		return []string{"int64"}
	}
	switch m := mysqlTenantString.FindStringSubmatch(columnType); {
	case m == nil:
		return nil
	case m[1] == "varchar":
		return []string{"text", "uuid"}
	}
	return []string{"uuid"}
}

// ErrorCode describes a failed run without the driver's text, which can hold a
// value of a row or a part of the DSN.
func ErrorCode(err error) string {
	var postgres *pq.Error
	var server *mysql.MySQLError
	switch {
	case errors.As(err, &postgres) && sqlState.MatchString(string(postgres.Code)):
		if postgres.Code == "57014" {
			return "SQLSTATE 57014, a timeout or a cancel request"
		}
		return "SQLSTATE " + string(postgres.Code)
	case errors.As(err, &server):
		if server.Number == 3024 || server.Number == 1969 { // MySQL and MariaDB
			return fmt.Sprintf("MySQL error %d, the statement timeout", server.Number)
		}
		return fmt.Sprintf("MySQL error %d", server.Number)
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, mysql.ErrInvalidConn), errors.Is(err, sql.ErrConnDone):
		return "the connection was lost"
	}
	return "an error without a code"
}
