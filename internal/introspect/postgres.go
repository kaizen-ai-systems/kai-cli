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

const columnsQuery = `SELECT table_schema, table_name, column_name, data_type, is_nullable` + columnsOfTables

// scanColumnsQuery shows a domain as a file does. data_type has its base type.
const scanColumnsQuery = `SELECT table_schema, table_name, column_name,
 CASE WHEN domain_name IS NULL THEN data_type ELSE 'USER-DEFINED' END, is_nullable` + columnsOfTables

// factsColumnsQuery adds what the catalog says about each column. It follows
// postgresSchemaColumnsQuery in the platform's akuma/introspect/postgres.go, so
// an upload states the facts that a connected source has. A NOT NULL that rows
// can still violate is reported as false, and collisdeterministic is read
// through jsonb because PostgreSQL 11 lacks it.
const factsColumnsQuery = `SELECT table_schema, table_name, column_name, data_type, is_nullable,
 att.attnotnull AND NOT (cl.relkind = 'r' AND cl.relhassubclass)
   AND NOT EXISTS (
     SELECT 1 FROM pg_catalog.pg_constraint con
     WHERE con.conrelid = att.attrelid AND con.contype = 'n'
       AND NOT con.convalidated AND att.attnum = ANY (con.conkey)
   ),
 CASE WHEN typ.typtype = 'd' THEN 'domain'
      WHEN typ.typtype = 'b' AND typ.typcategory <> 'A' THEN 'base'
      WHEN typ.typtype IS NOT NULL THEN 'other' END,
 coll.collname,
 (pg_catalog.to_jsonb(coll) ->> 'collisdeterministic')::boolean
 FROM information_schema.columns t
 JOIN pg_catalog.pg_namespace n ON n.nspname = t.table_schema
 JOIN pg_catalog.pg_class cl ON cl.relnamespace = n.oid AND cl.relname = t.table_name
 LEFT JOIN pg_catalog.pg_attribute att
   ON att.attrelid = cl.oid AND att.attname = t.column_name AND att.attnum > 0 AND NOT att.attisdropped
 LEFT JOIN pg_catalog.pg_type typ ON typ.oid = att.atttypid
 LEFT JOIN pg_catalog.pg_collation coll ON coll.oid = att.attcollation
 WHERE t.table_schema = ANY($1) AND cl.relkind IN ('r','p') AND NOT cl.relispartition
 ORDER BY table_schema, table_name, ordinal_position`

const columnsOfTables = `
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

const foreignQuery = foreignKeysOf + ` AND NOT fcl.relispartition
 AND ns.nspname = ANY($1) AND fns.nspname = ANY($1)` + foreignKeysInOrder

const foreignKeysOf = `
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
 WHERE con.contype = 'f' AND NOT cl.relispartition`

const foreignKeysInOrder = `
 GROUP BY ns.nspname, cl.relname, con.conname, fns.nspname, fcl.relname
 ORDER BY ns.nspname, cl.relname, con.conname`

// The next five are for a scan only.

// scanForeignQuery also reads the keys to a parent in a schema that is not selected and
// those to a partition, because they count toward the limit of a scan. addForeignKey keeps
// none of them. For a key to a partitioned table, PostgreSQL makes another one to each of
// its partitions. Those copies have a parent constraint, and are not counted.
const scanForeignQuery = foreignKeysOf + ` AND con.conparentid = 0
 AND ns.nspname = ANY($1)` + foreignKeysInOrder

// rlsQuery reads the row-level security of exactly the tables that the reader
// returned. $1 and $2 are aligned arrays of their schemas and names. The bare
// unnest is the built-in function under the search path of the transaction, and
// PostgreSQL expands two arrays only for the bare name.
const rlsQuery = `
 SELECT n.nspname, c.relname, c.relrowsecurity, c.relforcerowsecurity,
        (SELECT count(*) FROM pg_catalog.pg_policy p WHERE p.polrelid = c.oid)
 FROM unnest($1::text[], $2::text[]) AS want(nspname, relname)
 JOIN pg_catalog.pg_namespace n ON n.nspname = want.nspname
 JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = want.relname
 WHERE c.relkind IN ('r','p') AND NOT c.relispartition
 ORDER BY 1, 2`

// hiddenKeysQuery counts the foreign keys of those tables that this role cannot
// follow, because it has no privilege on a column of the key, on either side. A role
// without a privilege on a table has none on its columns. A parent that the role can
// see and the selection leaves out is not counted. No row names a hidden table.
const hiddenKeysQuery = `
 SELECT n.nspname, c.relname, count(*)
 FROM unnest($1::text[], $2::text[]) AS want(nspname, relname)
 JOIN pg_catalog.pg_namespace n ON n.nspname = want.nspname
 JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = want.relname
 JOIN pg_catalog.pg_constraint con ON con.conrelid = c.oid AND con.contype = 'f'
 JOIN pg_catalog.pg_class f ON f.oid = con.confrelid
 WHERE c.relkind IN ('r','p') AND NOT c.relispartition AND con.conparentid = 0
   AND (NOT pg_catalog.pg_has_role(c.relowner, 'USAGE') AND EXISTS (SELECT FROM pg_catalog.unnest(con.conkey) AS k(num)
          WHERE NOT pg_catalog.has_column_privilege(c.oid, k.num, 'SELECT, INSERT, UPDATE, REFERENCES'))
        OR NOT pg_catalog.pg_has_role(f.relowner, 'USAGE') AND EXISTS (SELECT FROM pg_catalog.unnest(con.confkey) AS k(num)
          WHERE NOT pg_catalog.has_column_privilege(f.oid, k.num, 'SELECT, INSERT, UPDATE, REFERENCES')))
 GROUP BY 1, 2 ORDER BY 1, 2`

// viewsQuery reads the views and materialized views of $1 that this role owns or
// has a privilege on, which is how information_schema.tables selects tables.
const viewsQuery = `
 SELECT n.nspname, c.relname, c.relkind,
        COALESCE((SELECT o.option_value IN ('true','on','1','yes')
                  FROM pg_catalog.pg_options_to_table(c.reloptions) o
                  WHERE o.option_name = 'security_invoker'), false)
 FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = ANY($1) AND c.relkind IN ('v','m')
   AND (pg_catalog.pg_has_role(c.relowner, 'USAGE')
        OR pg_catalog.has_table_privilege(c.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        OR pg_catalog.has_any_column_privilege(c.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
 ORDER BY 1, 2`

// viewReadsQuery reads the relations that each of those views reads directly,
// and whether this role can see each one. Only the rule _RETURN is the view's
// read: another rewrite rule can name relations that the view never reads.
const viewReadsQuery = `
 SELECT DISTINCT vn.nspname, v.relname, tn.nspname, t.relname, t.relkind,
        (pg_catalog.pg_has_role(t.relowner, 'USAGE')
         OR pg_catalog.has_table_privilege(t.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
         OR pg_catalog.has_any_column_privilege(t.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
 FROM pg_catalog.pg_rewrite r
 JOIN pg_catalog.pg_class v ON v.oid = r.ev_class AND v.relkind IN ('v','m')
 JOIN pg_catalog.pg_namespace vn ON vn.oid = v.relnamespace
 JOIN pg_catalog.pg_depend d ON d.classid = 'pg_catalog.pg_rewrite'::pg_catalog.regclass AND d.objid = r.oid
  AND d.refclassid = 'pg_catalog.pg_class'::pg_catalog.regclass AND d.deptype = 'n'
 JOIN pg_catalog.pg_class t ON t.oid = d.refobjid AND t.relkind IN ('r','p','v','m') AND t.oid <> v.oid
 JOIN pg_catalog.pg_namespace tn ON tn.oid = t.relnamespace
 WHERE vn.nspname = ANY($1)
   AND r.ev_type = '1' AND r.rulename = '_RETURN'
   AND (pg_catalog.pg_has_role(v.relowner, 'USAGE')
        OR pg_catalog.has_table_privilege(v.oid, 'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER')
        OR pg_catalog.has_any_column_privilege(v.oid, 'SELECT, INSERT, UPDATE, REFERENCES'))
 ORDER BY 1, 2, 3, 4`

const versionQuery = `SHOW server_version_num`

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
	tables, _, err := readPostgres(ctx, db, schemas, wanted, nil, columnsQuery)
	return tables, err
}

// PostgresWithFacts is Postgres with AkumaColumn.Facts.
func PostgresWithFacts(ctx context.Context, db *sql.DB, schemas []string, wanted map[string]bool) ([]kaizen.AkumaTable, error) {
	tables, _, err := readPostgres(ctx, db, schemas, wanted, nil, factsColumnsQuery)
	return tables, err
}

// readPostgres also reads the facts of a scan, in the same snapshot.
func readPostgres(ctx context.Context, db *sql.DB, schemas []string, wanted map[string]bool, scan *Limits, columns string) ([]kaizen.AkumaTable, Facts, error) {
	var facts Facts
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, facts, safeError(ctx, "cannot start read-only PostgreSQL transaction. Check the DSN and access", err)
	}
	defer tx.Rollback()
	for _, q := range []string{"SET LOCAL search_path = pg_catalog, pg_temp", "SET LOCAL statement_timeout = '15000ms'"} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return nil, facts, safeError(ctx, "cannot configure PostgreSQL metadata transaction", err)
		}
	}
	read := func(query string, row func(*sql.Rows) error, args ...any) error {
		rows, err := tx.QueryContext(ctx, query, args...)
		if err != nil {
			return safeError(ctx, "cannot query PostgreSQL metadata. Check catalog permissions", err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := row(rows); err != nil {
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return safeError(ctx, "failed reading PostgreSQL metadata", err)
		}
		return nil
	}
	out := newExport(wanted, scan)
	err = read(tablesQuery, func(r *sql.Rows) error {
		var schema, table string
		if r.Scan(&schema, &table) != nil {
			return errors.New("cannot decode table metadata")
		}
		return out.addTable(schema, table)
	}, pq.Array(schemas))
	if err != nil {
		return nil, facts, err
	}
	if err := out.missing(); err != nil {
		return nil, facts, err
	}
	if len(out.tables) == 0 {
		return nil, facts, errors.New("no visible base tables in selected schemas")
	}
	foreign := foreignQuery
	if scan != nil {
		foreign = scanForeignQuery
	}
	err = read(columns, func(r *sql.Rows) error {
		var schema, table, nullable string
		var col kaizen.AkumaColumn
		into := []any{&schema, &table, &col.Name, &col.Type, &nullable}
		var notNull, deterministic sql.NullBool
		var typeKind, collation sql.NullString
		if columns == factsColumnsQuery {
			into = append(into, &notNull, &typeKind, &collation, &deterministic)
		}
		if r.Scan(into...) != nil {
			return errors.New("cannot decode column metadata")
		}
		col.Nullable = nullable == "YES"
		if notNull.Valid && typeKind.Valid {
			col.Facts = &kaizen.AkumaColumnFacts{NotNull: notNull.Bool, TypeKind: typeKind.String, Collation: collation.String}
			if collation.Valid && deterministic.Valid {
				col.Facts.CollationDeterministic = &deterministic.Bool
			}
		}
		return out.addColumn(schema, table, col)
	}, pq.Array(schemas))
	if err != nil {
		return nil, facts, err
	}
	err = read(primaryQuery, func(r *sql.Rows) error {
		var schema, table string
		var cols []string
		if r.Scan(&schema, &table, pq.Array(&cols)) != nil {
			return errors.New("cannot decode primary keys")
		}
		out.setPrimaryKey(schema+"."+table, cols)
		return nil
	}, pq.Array(schemas))
	if err != nil {
		return nil, facts, err
	}
	err = read(foreign, func(r *sql.Rows) error {
		var schema, table, refSchema, refTable string
		var fk kaizen.AkumaForeignKey
		if r.Scan(&schema, &table, pq.Array(&fk.Columns), &refSchema, &refTable, pq.Array(&fk.RefColumns)) != nil {
			return errors.New("cannot decode foreign keys")
		}
		fk.RefTable = refSchema + "." + refTable
		return out.addForeignKey(schema+"."+table, fk)
	}, pq.Array(schemas))
	if err != nil {
		return nil, facts, err
	}
	if scan != nil {
		if facts, err = postgresFacts(read, out); err != nil {
			return nil, facts, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, facts, safeError(ctx, "cannot finish PostgreSQL metadata transaction", err)
	}
	return out.tables, facts, nil
}
