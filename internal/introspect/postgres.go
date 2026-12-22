// Package introspect reads local PostgreSQL, MySQL and MariaDB schema metadata
// for manual sources.
//
// Invariants:
//  1. Postgres uses one read-only snapshot with a fixed search path and timeout.
//     MySQL uses one read-only transaction with a deadline.
//  2. Only fixed catalog queries receive schema names, bound as parameters.
//  3. The exported columns gate primary keys and both ends of foreign keys, so
//     no key names a table or column missing from the export.
//  4. safeError and safeMySQLError reduce driver errors to a code or timeout,
//     because their text can contain DSN fragments.
package introspect

import (
	"context"
	"database/sql"
	"errors"
	"regexp"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
	"github.com/lib/pq"
)

const baseTables = `
 JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema
 JOIN pg_catalog.pg_class cl ON cl.relnamespace = n.oid AND cl.relname = t.table_name
 WHERE t.table_schema = ANY($1) AND cl.relkind IN ('r','p') AND NOT cl.relispartition`

const tablesQuery = `SELECT table_schema, table_name FROM information_schema.tables t` + baseTables + `
 AND table_type = 'BASE TABLE' ORDER BY table_schema, table_name`

const columnsQuery = `SELECT table_schema, table_name, column_name, data_type, is_nullable
 FROM information_schema.columns t` + baseTables + `
 ORDER BY table_schema, table_name, ordinal_position`

const primaryQuery = `
 SELECT ns.nspname, cl.relname, pg_catalog.array_agg(a.attname ORDER BY k.ord)
 FROM pg_catalog.pg_constraint con
 JOIN pg_catalog.pg_class cl ON cl.oid = con.conrelid
 JOIN pg_catalog.pg_namespace ns ON ns.oid = cl.relnamespace
 JOIN LATERAL pg_catalog.unnest(con.conkey) WITH ORDINALITY AS k(num, ord) ON true
 JOIN pg_catalog.pg_attribute a ON a.attrelid = cl.oid AND a.attnum = k.num
 WHERE con.contype = 'p' AND NOT cl.relispartition AND ns.nspname = ANY($1)
 GROUP BY ns.nspname, cl.relname`

const foreignQuery = `
 SELECT ns.nspname, cl.relname, pg_catalog.array_agg(a.attname ORDER BY k.ord),
        fns.nspname, fcl.relname, pg_catalog.array_agg(fa.attname ORDER BY k.ord)
 FROM pg_catalog.pg_constraint con
 JOIN pg_catalog.pg_class cl ON cl.oid = con.conrelid
 JOIN pg_catalog.pg_namespace ns ON ns.oid = cl.relnamespace
 JOIN pg_catalog.pg_class fcl ON fcl.oid = con.confrelid
 JOIN pg_catalog.pg_namespace fns ON fns.oid = fcl.relnamespace
 JOIN LATERAL ROWS FROM (pg_catalog.unnest(con.conkey), pg_catalog.unnest(con.confkey))
      WITH ORDINALITY AS k(num, refnum, ord) ON true
 JOIN pg_catalog.pg_attribute a ON a.attrelid = cl.oid AND a.attnum = k.num
 JOIN pg_catalog.pg_attribute fa ON fa.attrelid = fcl.oid AND fa.attnum = k.refnum
 WHERE con.contype = 'f' AND NOT cl.relispartition AND NOT fcl.relispartition
 AND ns.nspname = ANY($1) AND fns.nspname = ANY($1)
 GROUP BY ns.nspname, cl.relname, con.conname, fns.nspname, fcl.relname
 ORDER BY ns.nspname, cl.relname, con.conname`

var sqlState = regexp.MustCompile(`^[0-9A-Z]{5}$`)

// safeError describes a driver failure without its text. PostgreSQL reports
// both statement_timeout and a cancelled context as 57014.
func safeError(ctx context.Context, message string, err error) error {
	var state string
	var pgErr *pq.Error
	if errors.As(err, &pgErr) && sqlState.MatchString(string(pgErr.Code)) {
		state = string(pgErr.Code)
	}
	if state == "57014" || errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		message = "PostgreSQL introspection timed out"
	}
	if state != "" {
		message += " (SQLSTATE " + state + ")"
	}
	return errors.New(message)
}

// Postgres returns visible base tables, restricted to wanted when nonempty.
func Postgres(ctx context.Context, db *sql.DB, schemas []string, wanted map[string]bool) ([]kaizen.AkumaTable, error) {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, safeError(ctx, "cannot start read-only PostgreSQL transaction. Check the DSN and access", err)
	}
	defer tx.Rollback()
	for _, q := range []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return nil, safeError(ctx, "cannot configure PostgreSQL metadata transaction", err)
		}
	}
	read := func(query string, scan func(*sql.Rows) error) error {
		rows, err := tx.QueryContext(ctx, query, pq.Array(schemas))
		if err != nil {
			return safeError(ctx, "cannot query PostgreSQL metadata. Check catalog permissions", err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return safeError(ctx, "failed reading PostgreSQL metadata", err)
		}
		return nil
	}
	out := &export{wanted: wanted}
	err = read(tablesQuery, func(r *sql.Rows) error {
		var schema, table string
		if r.Scan(&schema, &table) != nil {
			return errors.New("cannot decode table metadata")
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
		return nil, errors.New("no visible base tables in selected schemas")
	}
	err = read(columnsQuery, func(r *sql.Rows) error {
		var schema, table, nullable string
		var col kaizen.AkumaColumn
		if r.Scan(&schema, &table, &col.Name, &col.Type, &nullable) != nil {
			return errors.New("cannot decode column metadata")
		}
		col.Nullable = nullable == "YES"
		return out.addColumn(schema, table, col)
	})
	if err != nil {
		return nil, err
	}
	err = read(primaryQuery, func(r *sql.Rows) error {
		var schema, table string
		var cols []string
		if r.Scan(&schema, &table, pq.Array(&cols)) != nil {
			return errors.New("cannot decode primary keys")
		}
		out.setPrimaryKey(schema+"."+table, cols)
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = read(foreignQuery, func(r *sql.Rows) error {
		var schema, table, refSchema, refTable string
		var fk kaizen.AkumaForeignKey
		if r.Scan(&schema, &table, pq.Array(&fk.Columns), &refSchema, &refTable, pq.Array(&fk.RefColumns)) != nil {
			return errors.New("cannot decode foreign keys")
		}
		fk.RefTable = refSchema + "." + refTable
		out.addForeignKey(schema+"."+table, fk)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, safeError(ctx, "cannot finish PostgreSQL metadata transaction", err)
	}
	return out.tables, nil
}
