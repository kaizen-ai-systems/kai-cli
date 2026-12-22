package introspect

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

const mysqlExportTimeout = time.Minute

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
 referenced_table_schema, referenced_table_name, referenced_column_name FROM information_schema.key_column_usage
 WHERE referenced_table_name IS NOT NULL AND table_schema IN (%s)
 ORDER BY table_schema, table_name, constraint_name, ordinal_position`
)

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
	ctx, cancel := context.WithTimeout(ctx, mysqlExportTimeout)
	defer cancel()
	const access = "cannot start read-only MySQL transaction. Check the DSN and access"
	conn, err := db.Conn(ctx)
	if err != nil {
		return nil, safeMySQLError(ctx, access, err)
	}
	defer conn.Close()
	tx, err := conn.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, safeMySQLError(ctx, access, err)
	}
	defer tx.Rollback()

	params := strings.TrimSuffix(strings.Repeat("?,", len(schemas)), ",")
	args := make([]any, len(schemas))
	for i, schema := range schemas {
		args[i] = schema
	}
	read := func(query string, scan func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(query, params), args...)
		if err != nil {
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

	out := &export{wanted: wanted}
	err = read(mysqlTablesQuery, func(r *sql.Rows) error {
		var schema, table string
		if r.Scan(&schema, &table) != nil {
			return errors.New("cannot decode table metadata")
		}
		// The catalog can match Billing for billing, which is another database.
		if !slices.Contains(schemas, schema) || len(wanted) > 0 && !wanted[schema+"."+table] {
			return nil
		}
		if strings.Contains(schema+table, ".") {
			return errors.New("a table or database name contains a dot. Leave it out with --tables")
		}
		return out.addTable(schema, table)
	})
	if err != nil {
		return nil, err
	}
	if err := out.missing(); err != nil {
		return nil, err
	}
	if len(out.tables) == 0 {
		return nil, errors.New("no visible base tables in selected databases. Database names are case-sensitive")
	}
	err = read(mysqlColumnsQuery, func(r *sql.Rows) error {
		var schema, table, charset, nullable string
		var col kaizen.AkumaColumn
		if r.Scan(&schema, &table, &col.Name, &col.Type, &charset, &nullable) != nil {
			return errors.New("cannot decode column metadata")
		}
		col.Type, col.Nullable = mysqlColumnType(col.Type, charset), nullable == "YES"
		return out.addColumn(schema, table, col)
	})
	if err != nil {
		return nil, err
	}

	// Keys arrive as one row per column, so collect each key before pruning it.
	primary, hidden := make(map[string][]string), make(map[string]bool)
	err = read(mysqlIndexQuery, func(r *sql.Rows) error {
		var schema, table, index, column string
		if r.Scan(&schema, &table, &index, &column) != nil {
			return errors.New("cannot decode primary keys")
		}
		table = schema + "." + table
		i, ok := out.index[table]
		if !ok {
			return nil
		}
		if index == "PRIMARY" {
			primary[table] = append(primary[table], column)
		}
		if !out.exported(i, []string{column}) {
			hidden[table] = true
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for table, cols := range primary {
		out.setPrimaryKey(table, cols)
	}
	type foreignKey struct {
		table, name string
		fk          kaizen.AkumaForeignKey
	}
	var foreign []foreignKey
	err = read(mysqlForeignQuery, func(r *sql.Rows) error {
		var schema, table, name, column, refSchema, refTable, refColumn string
		if r.Scan(&schema, &table, &name, &column, &refSchema, &refTable, &refColumn) != nil {
			return errors.New("cannot decode foreign keys")
		}
		table = schema + "." + table
		if _, ok := out.index[table]; !ok {
			return nil
		}
		if n := len(foreign); n == 0 || foreign[n-1].table != table || foreign[n-1].name != name {
			foreign = append(foreign, foreignKey{table: table, name: name, fk: kaizen.AkumaForeignKey{RefTable: refSchema + "." + refTable}})
		}
		fk := &foreign[len(foreign)-1].fk
		fk.Columns, fk.RefColumns = append(fk.Columns, column), append(fk.RefColumns, refColumn)
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, key := range foreign {
		if !hidden[key.table] {
			out.addForeignKey(key.table, key.fk)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, safeMySQLError(ctx, "cannot finish MySQL metadata transaction", err)
	}
	return out.tables, nil
}
