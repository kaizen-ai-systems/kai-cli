package cli

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

var openPostgres = sql.Open
var openMySQL = func(cfg *mysql.Config) (*sql.DB, error) {
	connector, err := mysql.NewConnector(cfg)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(connector), nil
}
var sourceUUID = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// dsnInput is where a database DSN comes from.
type dsnInput struct {
	dsn, env string
	stdin    bool
}

func (c *command) dsnFlags() *dsnInput {
	in := &dsnInput{}
	c.flags.Func("db", "database DSN (prefer --db-env or --db-stdin)", func(value string) error {
		if value != "" {
			c.diag.Secrets = append(c.diag.Secrets, value)
		}
		in.dsn = value
		return nil
	})
	c.flags.StringVar(&in.env, "db-env", "", "environment variable holding the database DSN")
	c.flags.BoolVar(&in.stdin, "db-stdin", false, "read one database DSN from a pipe or redirected file")
	return in
}

// readDSN takes exactly one input and registers the DSN as a secret.
func (c *command) readDSN(in *dsnInput) (string, error) {
	inputs := 0
	for _, supplied := range []bool{c.has("db"), c.has("db-env"), in.stdin} {
		if supplied {
			inputs++
		}
	}
	if inputs != 1 {
		return "", usageError("choose exactly one of --db, --db-env, --db-stdin")
	}
	dsn := in.dsn
	if in.stdin {
		var err error
		dsn, err = c.readSecretLine(usageError("refusing to read a DSN from a terminal. Pipe it to 'kai " + c.name + " --db-stdin' or redirect a file"))
		if err != nil {
			return "", err
		}
	} else if in.env != "" {
		dsn = os.Getenv(in.env)
	}
	if strings.TrimSpace(dsn) == "" {
		return "", usageError("DSN input is empty or unset")
	}
	if !c.has("db") {
		c.diag.Secrets = append(c.diag.Secrets, dsn)
	}
	return dsn, nil
}

func (c *command) schemaExport(args []string) (any, error) {
	req := &kaizen.AkumaSchemaRequest{Dialect: kaizen.DialectPostgres}
	var dialect, tables, schemas string
	f := c.flags
	f.StringVar(&dialect, "dialect", "postgres", "postgres or mysql (mariadb is accepted and sent as mysql)")
	input := c.dsnFlags()
	f.StringVar(&req.Name, "name", "", "manual source name (required for a new source)")
	f.StringVar(&req.SourceID, "source-id", "", "existing manual source UUID to update")
	f.StringVar(&tables, "tables", "", "comma-separated tables (bare names use public, or the MySQL DSN's database)")
	f.StringVar(&schemas, "schemas", "", "comma-separated schemas instead of --tables (default public, or the MySQL DSN's database)")
	f.BoolVar(&c.offline, "dry-run", false, "print the request locally without uploading")
	if err := c.parse(args, 0); err != nil {
		return nil, err
	}
	if req.Name == "" && req.SourceID == "" {
		return nil, usageError("provide --name or --source-id")
	}
	if req.SourceID != "" && !sourceUUID.MatchString(req.SourceID) {
		return nil, usageError("--source-id must be a UUID")
	}
	if c.has("tables") && c.has("schemas") {
		return nil, usageError("choose --tables or --schemas, not both")
	}
	switch dialect {
	case "postgres":
	case "mysql", "mariadb":
		req.Dialect = kaizen.DialectMySQL
	default:
		return nil, usageError("--dialect must be postgres, mysql or mariadb")
	}
	list := schemas
	if c.has("tables") {
		list = tables
	}
	var names []string
	var wanted map[string]bool
	if req.Dialect == kaizen.DialectPostgres {
		if !c.has("tables") && !c.has("schemas") {
			list = "public"
		}
		var err error
		if names, wanted, err = schemaSelection(list, c.has("tables"), "public", postgresSystemSchemas); err != nil {
			return nil, err
		}
	}
	dsn, err := c.readDSN(input)
	if err != nil {
		return nil, err
	}

	if req.Dialect == kaizen.DialectMySQL {
		db, names, wanted, err := c.mysqlSource(dsn, list)
		if err != nil {
			return nil, err
		}
		defer db.Close()
		if req.Tables, err = introspect.MySQL(c.ctx, db, names, wanted); err != nil {
			return nil, err
		}
	} else {
		db, err := openPostgres("postgres", dsn)
		if err != nil {
			return nil, errors.New("cannot open PostgreSQL connection. Check the DSN")
		}
		defer db.Close()
		if req.Tables, err = introspect.Postgres(c.ctx, db, names, wanted); err != nil {
			return nil, err
		}
	}
	data, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if len(data) > 500<<10 {
		return nil, errors.New("schema exceeds 500 KiB. Narrow the export with --tables")
	}
	if c.offline {
		c.json = true
		return req, nil
	}
	resp, err := c.client.Akuma.SetSchema(c.ctx, req)
	if err != nil {
		return nil, err
	}
	if c.json {
		return c.sourceResult(resp, nil)
	}
	name := req.Name
	if name == "" {
		name = "(unchanged)"
		if resp.Source != nil {
			name = resp.Source.Name
		}
	}
	return fmt.Sprintf("sourceId %s  name %s  tables %d\nNext: kai tenant-policy set %s --file policy.json", resp.SourceID, name, len(req.Tables), resp.SourceID), nil
}

// mysqlSource opens the database of a DSN. list is the value of --tables or
// --schemas, or empty for the database that the DSN names.
func (c *command) mysqlSource(dsn, list string) (db *sql.DB, names []string, wanted map[string]bool, err error) {
	cfg, err := introspect.MySQLConfig(dsn)
	if err != nil {
		return nil, nil, nil, err
	}
	if cfg.Passwd != "" {
		c.diag.Secrets = append(c.diag.Secrets, cfg.Passwd)
	}
	if c.has("tables") || c.has("schemas") {
		names, wanted, err = schemaSelection(list, c.has("tables"), cfg.DBName, introspect.MySQLSystemSchemas)
	} else if cfg.DBName == "" {
		err = usageError("name a database in the DSN, --schemas or --tables database.table")
	} else {
		// The DSN names one database, never a list.
		names, err = []string{cfg.DBName}, checkSchema(cfg.DBName, introspect.MySQLSystemSchemas)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	if db, err = openMySQL(cfg); err != nil {
		return nil, nil, nil, errors.New("cannot open MySQL connection. Check the DSN")
	}
	db.SetMaxOpenConns(1)
	return db, names, wanted, nil
}

var postgresSystemSchemas = []string{"pg_catalog", "information_schema"}

// checkSchema refuses a name that is empty, reserved or not one exact name.
func checkSchema(name string, system []string) error {
	if name == "" || name != strings.TrimSpace(name) || strings.ContainsAny(name, ".,") ||
		slices.ContainsFunc(system, func(s string) bool { return strings.EqualFold(s, name) }) {
		return usageError("expected a nonempty, non-system schema or database name")
	}
	return nil
}

// schemaSelection reads a comma-separated list of tables or schemas. A bare
// table name belongs to the fallback schema.
func schemaSelection(list string, tables bool, fallback string, system []string) ([]string, map[string]bool, error) {
	var names []string
	wanted := make(map[string]bool)
	for _, entry := range strings.Split(list, ",") {
		schema := strings.TrimSpace(entry)
		if tables {
			prefix, table, qualified := strings.Cut(schema, ".")
			schema = strings.TrimSpace(prefix)
			if !qualified {
				schema, table = fallback, prefix
			}
			table = strings.TrimSpace(table)
			if table == "" || strings.Contains(table, ".") {
				return nil, nil, usageError("expected --tables table or schema.table")
			}
			wanted[schema+"."+table] = true
		}
		if err := checkSchema(schema, system); err != nil {
			return nil, nil, err
		}
		if !slices.Contains(names, schema) {
			names = append(names, schema)
		}
	}
	return names, wanted, nil
}
