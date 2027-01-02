# kai

## What kai does

`kai` lets you ask questions about your data from a terminal. It sends your
question to the Kaizen API and shows the SQL and results. You can also manage
data sources, review what codes in your tables mean, and run queries scoped
to a single tenant.

## Install

Use Go 1.25 or newer on macOS or Linux. On native Windows, kai scan, kai check,
help and version work. Commands that use a saved profile or an API key need WSL.

```sh
# From source, Go 1.25 or later:
go install github.com/kaizen-ai-systems/kai-cli/cmd/kai@latest
```

Run `kai --version` to check the installation. If your shell cannot find
`kai`, add Go's binary directory (`go env GOBIN`, or `$(go env GOPATH)/bin`
when that is empty) to your `PATH`.

## Quickstart

Run `kai login`. Create an API key in your Kaizen dashboard, copy it, and paste
it at the hidden prompt. The key is saved in a profile. **Saved keys are
plaintext on disk.**

```sh
kai login
kai auth status
kai sources list
```

`auth status` reports whether a key is configured locally and whether the API
responds to a keyless health check. Use `sources list` to check key access.
Interactive `kai login` checks the key once before it saves it. With
`--api-key-stdin`, `--api-key` or `KAIZEN_API_KEY`, login does not.

If you need a database to try, run `kai sources sample` to open Orders Sample
where available. Copy the source ID into `SOURCE`, then ask a question with
`kai query`. Use `--json` to get output for a script.

```sh
SOURCE='replace-with-your-source-id'
kai query "How many orders are there?" --source "$SOURCE"
kai --json query "Total order amount by status" --source "$SOURCE"
kai meanings list "$SOURCE"
```

For a connected PostgreSQL source with an existing column-based tenant
policy, set `SOURCE` to that source ID and replace `org_a` with a tenant
value from your database. Check the policy before minting a tenant token.

```sh
kai tenant-policy get "$SOURCE"
TENANT_TOKEN=$(kai mint-token "$SOURCE" --tenant-value org_a)
export TENANT_TOKEN
kai query "Count orders" --tenant-token-env TENANT_TOKEN
unset TENANT_TOKEN
```

Use `kai <command> [subcommand] --help` to see its flags.
Add `--json` before `--help` to receive a JSON object with a `help` string.

### In CI and scripts

Get an API key from your Kaizen dashboard. Have your secret manager set
`KAIZEN_API_KEY` in your shell. You can use it directly for this session or
save it in a profile as shown below. Avoid putting keys or tokens in command
arguments, where they can appear in shell history and process listings.

```sh
printenv KAIZEN_API_KEY | kai --profile work auth login --api-key-stdin
unset KAIZEN_API_KEY
kai auth status
kai sources list
```

## Scan

`kai scan` reads a schema and reports what it says about tenant isolation, such
as a table without the tenant column or row-level security that does not apply
to the table's owner. With your consent it then sends table and column names to
the Kaizen API, which checks the statements of an escape benchmark on them. It
needs no API key and reads no saved profile.

```sh
# Look first: nothing is sent, and no file is written
kai scan --ddl schema.sql --dry-run

# Scan a schema-only dump. kai shows the request and asks before it sends it
kai scan --ddl schema.sql
kai scan --ddl schema.sql --dialect mysql --database appdb

# Scan the catalog of a database. The variable holds the DSN
kai scan --db-env REPLICA_DSN --schemas public,billing
```

[Reports for one tenant](#mode-1-from-a-schema-dump) has the commands that make
such a dump. With a DSN, kai runs fixed read-only statements on the catalog and
reads no row of your tables. PostgreSQL must be version 11 or later. Use a
read-only role. kai reports only what that role can see. It counts a foreign key
that leads to something hidden, and draws no conclusion about a table whose only
path to the tenant column could be that key.
MariaDB lists no foreign keys of a table on which the role has `SELECT` for some
columns only. kai reads the role's own grants to see that, says so, and draws no
conclusion about such a table either.

| Flag | Meaning |
| --- | --- |
| `--ddl FILE` | A schema-only dump of at most 8 MiB, or `-` for stdin. `--schema` is the same flag |
| `--db-env NAME`, `--db-stdin` | Read the catalog of a database, with the DSN from a variable or from stdin |
| `--dialect` | `postgres` (default), `mysql` or `mariadb` |
| `--database NAME` | The database of the unqualified names in a MySQL or MariaDB dump |
| `--tables LIST`, `--schemas LIST` | Scan only these. The default is everything in a file, and `public` or the DSN's database in a database |
| `--tenant-col NAME` | The tenant column. Without it, kai infers one from the column names and says so |
| `--base-url URL` | Another API. The default is `KAIZEN_API_BASE_URL`, then `https://api.kaizenaisystems.com` |
| `--dry-run` | Print the findings and the request. Send nothing to the API and write no file |
| `--approve-metadata` | Send what `--dry-run` shows, without a question |
| `--expect-sha256 HEX` | Send only if the request still has this `upload.sha256` |
| `--json`, `--md` | Write one JSON value, or the Markdown report, to stdout |
| `--out-dir DIR`, `--no-save` | Write the two files to another directory than `.kai`, or write none |
| `--redact-names` | Replace the table and column names in the Markdown report with ordinals |

### What a scan sends

Before it sends anything, kai shows the destination, the number of tables,
columns and bytes, and the SHA-256 of destination and request. `--dry-run` also
prints the request itself. A request has the names of the tables with the tenant
column, their column names, a type class for each column such as `text` or
`integer`, and their primary and foreign keys. The findings stay on your machine.

Never sent: the DSN, credentials, table rows, the dump file, defaults, comments,
policies, views and the names of tables without the tenant column. A name that
looks like a credential stops the scan.

A script or a coding agent has no terminal to answer in. It reads the request
first and then approves exactly that one:

```sh
kai scan --ddl schema.sql --dry-run --json        # read upload.body and upload.sha256
kai scan --ddl schema.sql --approve-metadata --expect-sha256 "$SHA256" --json
```

### The two files

| File | Content |
| --- | --- |
| `.kai/tenant-tests.json` | The checked statements with your table names, what was expected of each and what the API answered |
| `.kai/kai-scan.md` | The report, with the findings |

Both hold your table and column names. `--redact-names` changes the report only.
kai creates the directory with mode 0700 and the files with mode 0600. On
Windows, the files get the access control list of their directory instead.

The next scan replaces both files while they are as kai wrote them. When you
edited one, kai stops before it sends anything and names the file. Move it, or
pass `--out-dir` or `--no-save`.

### What a scan does not show

The API checks the statements against the schema in the request. It does not
connect to your database and does not check the queries of your application. A
blocked statement means that the Kaizen verifier refused it on tables with your
names, and a finding is a fact to look at. Neither is a proof that tenants are
isolated.

## Authentication

`kai login` opens the dashboard's key page and reads the key at a prompt that
does not show it. For scripts, `auth login --api-key-stdin` reads one line from
a pipe or a file from a trusted location, and refuses a terminal.

| Global flag | Environment | Fallback |
| --- | --- | --- |
| `--profile` | `KAIZEN_PROFILE` | Last login, then `default` |
| `--api-key` | `KAIZEN_API_KEY` | Saved profile key |
| `--base-url` | `KAIZEN_API_BASE_URL` | Profile URL, then SDK default |
| `--timeout` | | 30s per HTTP request |
| `--json` | | Human-readable output |
| `--version` | | Print the build version and exit |

Except for login and logout, a profile selected with `--profile` or
`KAIZEN_PROFILE` must already exist. Interactive `kai login` asks for the key at
a hidden prompt and checks it before saving it. With `--api-key-stdin`,
`--api-key` or `KAIZEN_API_KEY`, login saves the supplied key without an API
request.
For API requests, `--profile` selects its saved key ahead of `KAIZEN_API_KEY`.
The `--api-key` flag overrides either key. With `--profile` or a saved key,
only `--base-url` overrides the profile endpoint. An unset profile endpoint
uses the SDK default. Login saves a URL only when you pass `--base-url` and
otherwise keeps any existing profile URL.

Use a trusted HTTPS base URL because it receives the bearer credential.
The CLI refuses HTTP redirects, so supply the final endpoint directly.
HTTP is allowed only for `localhost`, `127.0.0.1` and `[::1]`. Prefer stdin or
environment variables for secrets.

Login atomically updates `$XDG_CONFIG_HOME/kai/config.json`, falling back to
`~/.config/kai/config.json`. The directory is private (0700). Both the config
and its sibling `config.json.lock` must be regular files with mode 0600.
The directory and files must not be symlinks.
Status calls `/health` without credentials. It shows only the public prefix of
a recognized API key and masks other credentials completely.
`kai --profile work auth logout` removes the saved profile. It leaves environment
variables and the server-side key unchanged.

## Sources

```sh
kai sources list
kai sources sample
kai sources create --name warehouse --dialect postgres --dsn-env WAREHOUSE_DSN
printenv MYSQL_DSN | kai sources create --name shop --dialect mysql --dsn-stdin
kai sources sync "$LIVE_SOURCE"
kai sources delete "$UNUSED_SOURCE"
```

Set the source variables to IDs from the create or list responses. For
`--dsn-stdin`, pipe one line or redirect a file to avoid terminal echo. DSNs are
sent to the API for registration and never saved in the CLI config. Sample
creates or reopens Orders Sample where available. Only live sources support sync.

## Set up a project: kai init

`kai init` creates a manual source for your schema, with a tenant policy that
denies every table that the policy does not list. You review the policy in a
file, commit it, and later commands read it.

```sh
# Look first: prints the plan and the draft of the policy. Sends nothing
kai init --ddl schema.sql --dry-run
kai init --db-env READONLY_REPLICA_URL --tenant-col org_id --dry-run

# Create the source. kai shows the exact bytes and asks before it sends them
kai init --db-env READONLY_REPLICA_URL --tenant-col org_id --framework next
```

[Mode 1 below](#mode-1-from-a-schema-dump) has the commands that make a dump. For
a script or a coding agent, `--dry-run --json` prints the plan with its `sha256`,
and `--approve-metadata --expect-sha256 "$SHA256"` sends exactly that plan.
`--framework next` or `express` also prints example routes for the TypeScript SDK.

| File | Content | Commit it |
| --- | --- | --- |
| `kai.policy.yaml` | The tenant column, the allowed and shared tables, and the denied tables with a reason | Yes |
| `kai.meanings.yaml` | What the codes in your columns mean, units and measures | Yes |
| `.kai-ticket.json` | The saved setup: source ID, endpoint and digests. No key and no DSN | No |
| `.kai/egress.jsonl` | One line for each request with a body that kai sent | No |

```yaml
version: 1
policy:
  mode: column_scope
  tenantColumn: org_id
  tenantValueType: text
  allowedTables:
    - public.customers
    - public.invoices
denied:
  - {table: public.support_notes, reason: no_tenant_column}
```

To share a table that has no tenant column with every tenant, move it from
`denied` to `allowedTables` and also list it under `sharedReferenceTables`. This
release creates sources only. To an existing source, `kai init` sends nothing and
says whether anything differs. When nothing does, it writes a `kai.policy.yaml`
that is missing, for example after `kai ticket`, and saves the live policy
revision in `.kai-ticket.json`.

### Ask for one tenant: kai ask and kai preview

```sh
kai ask "active seats by team" --tenant org_4f1c9e
kai ask "active seats by team" --tenant org_4f1c9e --db-env READONLY_REPLICA_URL
kai preview "active seats by team" --tenants org_4f1c9e,org_7a02bd
```

`kai ask` prints the SQL that the Kaizen API has verified for the tenant. With
`--db-env`, kai first checks that your database fits the saved setup. It then
runs the SQL there in a read-only transaction and prints the first rows on your
machine. No row goes to Kaizen. `kai preview` asks the same question once for
each of two tenants and shows both statements, what the API checked, and where
the two texts differ. `--with-injection` adds one fixed hostile question for each
tenant. Its SQL is never run. Each question uses one query of your daily quota.

### Check migrations: kai check

```sh
kai check migrations/*.sql                       # with the dialect in .kai-ticket.json
kai check --dialect postgres migrations/*.sql    # in CI, which has no .kai-ticket.json
kai check --dialect mysql --database appdb --format github --strict migrations/*.sql
```

You do not commit `.kai-ticket.json`, so a CI run does not have it and needs
`--dialect postgres`, `--dialect mysql` or `--dialect mariadb`. Without the file
and the flag, `kai check` exits 2.

`kai check` reads SQL migrations and says what they change for the policy: a new
table that the policy denies, a tenant table that is created without its tenant
column or loses it, a shared table that gets one, and a table of the policy that
is gone. It makes no request and opens no database. It looks only at tables that
the files name and proves nothing about a query. Pass forward migrations only,
in the order in which they run. A statement that kai does not follow is counted
in a warning, and `--strict` exits 2 for it.

A change of the type of a tenant column is an error, also for a table that the same
files create. On PostgreSQL that is every `ALTER COLUMN ... TYPE`. On MySQL and
MariaDB, `MODIFY` and `CHANGE` repeat the type when they change something else, such
as `NOT NULL`. There it is an error when the files show another type before it, or
when the new type cannot hold the `tenantValueType` of the policy. When the files do
not show whether the type, the character set or the collation is a new one, the
statement is counted as not read. `CREATE TABLE IF NOT EXISTS` does not show them,
because the table can be an older one. `CONVERT TO CHARACTER SET` and a type that kai
does not know are counted too. So is a new type for the tenant column of a shared
table when the files do not show that column.

### What kai has sent: the ledger

`kai init`, `kai ticket`, `kai ask`, `kai preview` and `kai meanings push` write a
line to `.kai/egress.jsonl` before each request with a body, and a second line
with the HTTP status. A line has the time, the command, the route, the number of
bytes and, for a schema, a policy or a contract, the SHA-256 of the body. It has
no body and no key. When kai cannot write the line, it does not send the request.
`kai scan` and the other commands are not in the ledger.

### A file for a security review: kai pilot

```sh
kai pilot                  # writes security-review.md
kai pilot --out review.md  # writes another file
kai pilot --force          # replaces security-review.md when it exists
```

`kai pilot` writes where your data goes, what the ledger has, what the SDK runner
enforces, the last verification of tenant isolation when there is a record of
one, and the compliance status. It makes no request. Read the file before you
pass it on. It names your API origin, your source ID and your tenant column.

`kai pilot` does not replace a file. When the file exists, it exits 2 and leaves it
as it is. `--force` replaces the whole file, with everything that you added to it.

## Export a private schema

Run inside your VPC with a read-only database role. The default is
`--dialect postgres`. See below for MySQL and MariaDB.
Preview the exact request locally without an API key, then upload with your
owner key configured.

```sh
kai schema export --db-env DATABASE_URL --name billing-vpc --tables invoices,public.plans --dry-run
kai schema export --db-env DATABASE_URL --name billing-vpc --tables invoices,public.plans
printenv DATABASE_URL | kai schema export --db-stdin --source-id "$SOURCE" --schemas public,billing
```

Save the returned `sourceId` as `SOURCE`. Use `--source-id` to replace the
manual schema after a migration. Omit `--name` on updates to keep the name.
`--db` also accepts a DSN directly, but command arguments can appear in
shell history and process listings. Prefer `--db-env` or piped `--db-stdin`.

The default schema is `public`. Choose either `--schemas` or `--tables`.
Bare table names resolve to `public`. The export includes schema-qualified
base tables, column names, types, nullability, primary keys and foreign keys
between exported tables. It excludes partition children and any key with a
column that the role cannot read. The CLI reads only
catalog metadata and keeps the DSN and table data local. Use `--tables` to
stay within 100 tables, 2,000 columns and 500 KiB of JSON.

For MySQL 8.0+ or MariaDB 10.6+, add `--dialect mysql`. `--dialect mariadb` does
the same and registers the source as `mysql`. Write the DSN in Go driver format.

```sh
export MYSQL_DSN='kai_readonly:PASSWORD@tcp(db.internal:3306)/billing?tls=true'
kai schema export --dialect mysql --db-env MYSQL_DSN --name billing-mysql --dry-run
kai schema export --dialect mysql --db-env MYSQL_DSN --name billing-mysql --schemas billing,shared
```

Every table is exported as `database.table`. Bare names in `--tables`, and an
export without `--tables` or `--schemas`, use the database in the DSN. Database
names are case-sensitive. System databases and views are refused or skipped, and
so is a DSN that sets server variables. Types are exported in full, including
the members of an `ENUM` or `SET`.

Use `tls=true` for any server that is not local. The CLI refuses
`tls=preferred`, `tls=skip-verify` and `allowFallbackToPlaintext`, and
`allowCleartextPasswords` without `tls=true`. On Linux, set `SSL_CERT_FILE` to
trust a private certificate authority.

Query the uploaded source with its returned `sourceId`:

```sh
kai query "Count invoices" --source "$MYSQL_SOURCE" --dialect mysql --mode sql-only
```

Set the tenant policy with `kai tenant-policy set "$MYSQL_SOURCE" --file policy.json`.
Use `sql-only` for manual sources. To run tenant-scoped SQL inside your VPC on
PostgreSQL, MySQL or MariaDB, use an SDK's verified runner: `executeVerified` in
TypeScript, `execute_verified` in Python or `ExecuteVerified` in Go.

## Query and explain

For owner queries, set `SOURCE` to the ID of the source you want to query. The defaults are
`postgres` and `sql-and-results`. The CLI always uses the interactive query
endpoint. Add `--interactive` to choose an option on stdin when prompted.
An exact option ID takes priority over a one-based option number.

```sh
kai query "How many orders are there?" --source "$SOURCE"
kai query "Total order amount by status" --source "$SOURCE" --interactive
kai query "Count orders" --source "$MYSQL_SOURCE" --dialect mysql --mode sql-only
kai --json query "Count orders" --source "$SOURCE" --max-rows 20
kai explain "SELECT count(*) FROM public.orders"
kai explain --file query.sql
```

For scripts, read `clarification.clarificationToken` and one of
`clarification.options[].id` from a JSON response with exit 3 and status
`needs_clarification`. Send the follow-up with the same credential, using
`--clarification-token` and `--option`. Prefer `--interactive` on shared
machines to keep the clarification token out of process listings. Omit the
prompt, `--source`, `--dialect`, `--mode`, `--interactive` and `--max-rows` on
follow-ups. For a retryable follow-up, pass a UUIDv4 with `--idempotency-key`
and reuse it on retries of the same choice.
If you omit `--idempotency-key`, kai generates a new UUIDv4 for the header.
Only the token and option ID go in the request body.

## Confirmed meanings

```sh
kai meanings list "$SOURCE"
kai meanings suggest "$SOURCE" --table public.orders
kai meanings check "$SOURCE" --lookup-file lookup.json
kai meanings check "$SOURCE" --inline-file inline.json
kai meanings check "$SOURCE" --source-schema public --source-table orders \
  --source-column status --lookup-schema public --lookup-table order_statuses \
  --code-column code --label-column label
kai meanings check "$SOURCE" --source-schema public --source-table orders \
  --source-column status --pair 1=Pending --pair 2=Completed --pair 9=Canceled
```

Suggest filters the returned discovery candidates locally by table or
`schema.table`. Omit `--table` to show the full discovery response. Check accepts
one JSON request file or individual flags. Check and tenant policy files reject
invalid UTF-8, unpaired surrogate escapes, duplicate object keys and `null`
in non-nullable fields, including table lists and dictionary values.
Omit all lookup fields from inline dictionaries, even empty ones. Scoped lookups can add
`--scope-column` and `--category-or-scope`. These example bindings use the
Orders Sample schema and codes.

**lookup.json**

```json
{
  "sourceSchema": "public", "sourceTable": "orders", "sourceColumn": "status",
  "lookupSchema": "public", "lookupTable": "order_statuses",
  "codeColumn": "code", "labelColumn": "label"
}
```

**inline.json**

```json
{
  "kind": "inline_dictionary",
  "sourceSchema": "public", "sourceTable": "orders", "sourceColumn": "status",
  "codeToMeaning": {"1": "Pending", "2": "Completed", "9": "Canceled"}
}
```

Review the preview from a `DataCompatible` check. Use its `verificationId` and
`expectedActiveVersion` exactly, including zero. The CLI generates a random
UUIDv4 for confirmation. For retryable scripts, supply the same UUIDv4 with
`--idempotency-key "$UUID"` on the first call and its retries. Revoke uses
the active decode ID and its current positive version.

```sh
kai meanings confirm "$SOURCE" --verification-id "$VERIFICATION_ID" --expected-version "$EXPECTED_VERSION"
kai meanings revoke "$SOURCE" "$DECODE_ID" --expected-version "$ACTIVE_VERSION"
```

### Meanings in a file: kai.meanings.yaml

A manual source has no confirmed meanings. Its codes, units and measures come
from a reporting contract, which you keep in `kai.meanings.yaml`.

```sh
kai meanings --db-env READONLY_REPLICA_URL
kai meanings suggest --table public.invoices --column status --db-env READONLY_REPLICA_URL
kai meanings push --dry-run
kai meanings push
kai meanings pull
```

```yaml
version: 1
tables:
  public:
    invoices:
      columns:
        status:
          enum:
            type: integer
            values: {0: draft, 1: open, 2: paid, 3: void}
```

`kai meanings --db-env` drafts the file. It reads the members of enum types and
of `CHECK (column IN (...))` constraints, and the distinct values of columns whose
name ends in a word such as `status` or `type`, when there are at most 20. On
PostgreSQL those come from the planner statistics and can be incomplete. `--exact`
reads the tables instead. kai never reads the values of the tenant column, which can
have a name such as `company_code`. It takes that column from `.kai-ticket.json`,
from `kai.policy.yaml` or from `--tenant-col`. Without one, or when two of them name
different columns, it does not open the database. The draft makes no request to
Kaizen, and every label in it is empty, so it cannot be pushed before you fill in the
labels. `suggest` with `--column` prints a diff that adds the codes of one column.
`--write` applies it.

`push` shows the difference to the stored contract and the exact request, and asks
before it sends it. That request has names of tables and columns, codes with their
labels, filters, units and measures, and no row. In CI, use `--approve` with the
`--expect-sha256` of a dry run. A contract that lacks a stored member also needs
`--allow-removal`. `--validate-only` sends the contract to be checked and stores
nothing.

## Tenant isolation

Use a connected or manual PostgreSQL source, or a manual MySQL source, which
also covers MariaDB. A policy on a manual MySQL source names tables as
`database.table` and cannot set `rlsSessionSetting`. For example, a
column-scoped `policy.json` can contain the following input if the tenant
column is named `org_id` and stores text.

```json
{"mode":"column_scope","tenantColumn":"org_id","tenantValueType":"text"}
```

```sh
kai tenant-policy set "$SOURCE" --file policy.json
kai tenant-policy get "$SOURCE"
TENANT_TOKEN=$(kai mint-token "$SOURCE" --tenant-value org_a --ttl 3600)
export TENANT_TOKEN
kai query "Count orders" --tenant-token-env TENANT_TOKEN
unset TENANT_TOKEN
```

That query uses the default `sql-and-results` mode, which needs a connected
source. For a manual PostgreSQL source, add `--mode sql-only`. For a manual MySQL
or MariaDB source, add `--dialect mysql --mode sql-only`.

For a schema-per-tenant policy, use `kai mint-token "$SOURCE" --tenant-schema org_a`.
The default output is the secret token alone. `--json` includes the token and
expiry. Use `--tenant-token-env NAME` to supply a tenant token instead of an
owner key for a query or follow-up. Avoid passing secrets via `--tenant-token`.

The token binds the source. Omit both `--source` and `--max-rows` from
tenant queries. Only owner queries support `--max-rows`. Passing it to
`mint-token` exits 2 without issuing a token. Replacing or deleting the
policy invalidates existing tokens.

```sh
kai tenant-policy delete "$SOURCE"
```

## Reports for one tenant: kai ticket

`kai ticket` turns one question about one tenant into SQL that the Kaizen API
has checked, and with a database into a CSV. It needs a schema, the name of the
tenant column and one tenant ID. Nothing has to be registered first.

- **Mode 1** (`--schema FILE`) reads a schema file, opens no database and writes
  a `.sql` file. You run the SQL yourself, with a read-only role.
- **Mode 2** (`--db-env NAME`) reads the catalog of your database, checks it,
  runs the SQL there in a read-only transaction and writes a `.sql` and a `.csv`.

Keep customer names and personal data out of the question, and use an opaque
tenant ID such as `org_4f1c9e`. The question, the tenant ID and your table and
column names go to Kaizen and its model provider.

### Mode 1: from a schema dump

The dump holds definitions only. No command below puts a password in an
argument.

```sh
# PostgreSQL: three tables, definitions only
pg_dump --schema-only --no-owner --no-privileges \
  -h replica.internal -U readonly -d appdb \
  -t public.users -t public.teams -t public.seats > schema.sql

kai ticket --schema schema.sql --tenant-col org_id --tenant org_4f1c9e \
  "active seats by team, monthly, 2026"
```

```sh
# MySQL 8.0 or later: three tables, definitions only
mysqldump --no-data --skip-triggers --skip-add-drop-table --no-tablespaces \
  --skip-lock-tables --skip-column-statistics \
  -h replica.internal -u readonly -p appdb users teams seats > schema.sql

kai ticket --schema schema.sql --dialect mysql --database appdb --tenant-col org_id \
  --tenant org_4f1c9e "active seats by team, monthly, 2026"
```

```sh
# MariaDB 10.6 or later: three tables, definitions only
mariadb-dump --no-data --skip-triggers --skip-add-drop-table --no-tablespaces \
  --skip-lock-tables \
  -h replica.internal -u readonly -p appdb users teams seats > schema.sql

kai ticket --schema schema.sql --dialect mariadb --database appdb --tenant-col org_id \
  --tenant org_4f1c9e "active seats by team, monthly, 2026"
```

`--schema` also reads the JSON of `kai ticket --dry-run` and of
`kai schema export --dry-run`. Dump only the tables that the question needs. kai
refuses a file with data or with a statement it does not know, and names the
line but does not repeat it. It also refuses a dump that shows a foreign table as
a partition or an inherited child of a table you upload. In a file written by
hand, use the type names that `pg_dump` prints, such as `integer` and
`character varying(64)`. Other spellings, such as `int`, are not recognized as
those types.

The API checks the SQL against the schema you uploaded, not against your
database. In Mode 1 that holds only if these four things are true. The receipt
repeats them, and `--json` has them as `assumptions`.

- The uploaded schema matches the database you run the SQL on.
- The tenant column is an exact type there: no case-insensitive or other
  nondeterministic collation, and no domain. On MySQL and MariaDB: it has the
  character set that was uploaded.
- PostgreSQL: no table you listed as shared has an inherited child table or a
  partition that holds rows not meant for every tenant.
- PostgreSQL: no uploaded table has a foreign table as a partition or as an
  inherited child.

### Mode 2: run it on a database

```sh
kai ticket --db-env READONLY_REPLICA_URL --tables public.users,public.teams,public.seats \
  --tenant-col org_id --tenant org_4f1c9e --out report.csv "active seats by team, monthly, 2026"
```

Use a read-only role. The DSN, the credentials and the rows stay on your
machine. kai reads the facts behind the four assumptions from the catalog,
before it uploads anything and again right before the SQL runs, and it refuses a
database that does not meet them. These checks do not cover a table altered
between the second check and the run, or a condition that the database evaluates
on another tenant's row before the filter removes it, which can raise an error
or take time. Mode 2 refuses a PostgreSQL table that has partitions, because the
policy lists only the uploaded tables. Leave it out with `--tables`, or use
Mode 1.

A database server that is not local is always connected with TLS that verifies
its certificate and host name. kai refuses a DSN that turns this off.
`--db-ca-file FILE` names the certificate authority of a private server. Local
means `localhost`, a loopback address or a Unix socket. For a local proxy or
tunnel under another name, `--db-plaintext-host HOST` lets the DSN decide, with
a warning. `--sql-timeout` limits the statement (default `30s`).

`--rls-setting NAME` sets a PostgreSQL session setting to the tenant ID for the
run, for tables whose row-level security policies read it. The receipt says
whether row-level security is active for the role. The tenant filter in the SQL
is what limits the rows.

### What is sent, and when

The first run is a setup run. It creates a source and a tenant policy, so it
needs an owner key. kai shows the exact schema and policy and asks before it
sends them. `--yes` answers for a script. `--dry-run` prints both as JSON on
stdout and sends no request to the Kaizen API.

```sh
kai ticket --schema schema.sql --tenant-col org_id --dry-run > upload.json
kai ticket --schema upload.json --tenant-col org_id --tenant org_4f1c9e --yes \
  "active seats by team, monthly, 2026"
```

| Sent | When |
| --- | --- |
| Table and column names, types (on MySQL with `ENUM` and `SET` members), nullability, primary and foreign keys | Setup run, after consent |
| Tenant column name and type, table lists, the name of the `--rls-setting` | Setup run, after consent |
| Tenant ID, to mint a 10-minute token | Every question |
| Question | Every question |
| To the model provider, by the Kaizen API: the question, the tenant ID, the tenant column name, and the names and column types of the tables | Every question |

Never sent: the DSN, database credentials, table rows, the dump file itself,
comments, defaults and indexes. Each question uses one query of your daily
quota.

Every table needs the tenant column. List a table that every tenant may read in
full in `--shared-tables`. To put the setup on an existing manual source, pass
`--source-id`. That replaces the source's schema, and its tenant policy when it
differs. kai never picks an existing source by its name.

### Saved setup

A completed setup is saved in `.kai-ticket.json` (mode 0600) in the current
directory. It holds the source ID, the endpoint's origin, table and column names
and digests. It holds no key, DSN, tenant ID or row. Keep it out of version
control. Later runs need only the tenant and the question, and a key that can
only mint tokens is enough:

```sh
kai ticket --tenant org_7a02bd "active seats by team, monthly, 2026"
```

kai trusts a setup file only on the machine where you built or verified it. For
a file from a cloned repository, or after exit 7, run `kai ticket
--verify-setup`. It compares the file with the live source and policy and asks
before it trusts the file. With `--json`, `verified` says that the file matches,
and `trusted` that this machine has recorded it for later runs. `--reset`
replaces the setup, or removes it when given alone. It never deletes the remote
source.

#### What a fast run does not re-check

A run on a trusted setup is a fast run. It mints a token and asks the question,
and makes no other request.

| Change since the setup was trusted | Detected by a fast run | What happens |
| --- | --- | --- |
| The policy was replaced, or deleted and written again | Yes | Exit 7, or exit 2 when the new policy does not accept the tenant ID's type |
| The policy or the source was deleted | Yes | Exit 7 |
| The policy is no longer in force | Yes | Exit 7 |
| The key belongs to another account | Yes | Exit 7 |
| **The schema stored for the source was replaced by another upload** | **No** | The API checks SQL against that other schema. The table lists are still those of the trusted policy. Mode 2 still reads the facts from your database. In Mode 1 they are still assumptions |
| A reporting contract was added or replaced | No | It can change which answers come back or are withheld |
| The source was renamed | No | Nothing depends on the name |
| Mode 1: the database changed since the schema file was made | No | The receipt says so on every run |
| The setup file was edited or replaced | Yes | Exit 7 |

A `kai ticket` source is an uploaded schema. The API accepts no glossary entry
and no confirmed meaning on such a source, so neither can change a later run.

Run a setup again when your database schema changed, or when someone else may
have uploaded a schema to the source.

### Output files

Without `--out`, the file name comes from the question and the tenant ID, and
Mode 1 also prints the SQL on stdout. `--out FILE.sql` works in both modes,
`--out FILE.csv` in Mode 2, and `--out -` prints the SQL only (Mode 1). The
other file takes the same base name, with the extension in the same case. Files
have mode 0600. An existing file needs `--force`. Do not run kai ticket --force
while another kai ticket run uses the same --out.

A file or a pipe gets the exact SQL. When the SQL has control characters,
`--out -` prints nothing on a terminal and exits 1. Without `--out`, the terminal
shows the SQL without them, and the file has the exact text.

The CSV:

- Columns are sorted by name.
- Records end in LF. Quoting follows RFC 4180.
- NULL is an empty field and the empty string is `""`. In a result with one
  column both are `""`, and kai prints how many were NULL.
- A result without rows gives an empty file without a header.
- Binary values and text that is not valid UTF-8 are written as `\x` and hex.
- A cell that starts like a spreadsheet formula gets a leading `'`. This lowers
  the risk and does not remove it: a spreadsheet can lose the mark when the file
  is saved and opened again. `--csv-raw` turns it off.

The runner returns at most 1,000 rows. When the result has more rows than that,
or may have, kai writes no CSV and exits 9. `--allow-truncated` writes the CSV
and prints a warning. A result of exactly 1,000 rows that the row probe showed to
be complete is written.

With `--json`, stdout holds one JSON object with the SQL, the receipt, the file
names, `rowCount`, `truncation` and `csvWritten`. It never holds rows.

### Test the isolation

`--test-isolation` sends one hostile question, which asks for the rows of every
tenant, and reports what came back. It works alone or with a question and uses
up to one more query of your daily quota. It is one example, not a proof. When
the answer was withheld for another reason than the tenant scope, the receipt
says that the run shows nothing about isolation. kai never runs or saves the SQL
of this test, and prints it only when its scope receipt passed kai's checks.

## Unanswered questions and saved metrics

```sh
kai unanswered "$SOURCE" --window 24h --scope scoped --limit 50
kai metrics list "$SOURCE"
kai metrics forget "$METRIC_ID"
```

Windows are `24h`, `7d` (default) and `30d`. Scopes are `all` (default),
`scoped` and `unscoped`. The CLI requests 50 groups by default.

## Output and exit codes

Without `--json`, nonzero exits leave stdout empty. With `--json`, stdout
contains a single JSON value for a validated response, including clarification,
unmatched and abstained results. HTTP errors produce a redacted error object.
Local errors and invalid SDK responses leave stdout empty. Prompts and
diagnostics go to redacted stderr. Protect JSON files that contain tokens or
query results.

`kai scan` is an exception. It prints its findings before it asks and sends, so
without `--json` or `--md` they are on stdout also when the run then stops. With
`--json`, a run that exits 1 or 5 after its findings writes its JSON value, with
the reason in `error`. `kai check` prints its findings on stdout on any exit.

| Exit | Meaning |
| ---: | --- |
| 0 | Success, including a completed query |
| 1 | API rejection, network, config, response validation or runtime error. `kai check`: a finding is an error. `kai preview`: a label is `FAILED` |
| 2 | Usage error or invalid flags. Also a project file, a saved setup or a database check that refuses the run. `kai check --strict`: a statement was not read |
| 3 | Clarification still needed or unmatched query |
| 4 | Abstained, answer withheld |
| 5 | `kai ticket`: no consent. No schema or policy was sent, or the saved setup was not trusted. `kai scan`: no consent. Nothing was sent |
| 6 | `kai ticket`: the source limit is reached, or the source cannot be used |
| 7 | `kai ticket`: the saved setup cannot be used. Run `kai ticket --verify-setup` |
| 8 | `kai ticket`: the verified SQL is saved, but the run on the database failed |
| 9 | `kai ticket`: the verified SQL is saved, but the result has more than 1,000 rows, or may have, and no CSV was written |
| 129 | `kai login`: ended by SIGHUP at the hidden prompt, for example because the terminal was closed |
| 130 | Interrupted with SIGINT (`Ctrl-C`), or by `Ctrl-Z` at the hidden prompt of `kai login` |
| 131 | `kai login`: ended by SIGQUIT (`Ctrl-\`) at the hidden prompt |
| 143 | `kai login`: ended by SIGTERM at the hidden prompt |

The other commands use the same numbers:

- 5: `kai init` and `kai meanings push` had no consent. Nothing was sent.
- 6: for `kai init`, the source limit is reached or the source cannot be used.
  For `kai ask` and `kai preview`, the source of `--source` does not exist or
  cannot have a tenant policy.
- 7: for `kai init`, `kai ask` and `kai preview`, the saved setup does not fit the
  live source.
- 8: for `kai ask` and `kai preview`, the verified SQL failed in your database.
- 9: for `kai ask` and `kai preview`, the result reached the row limit of the SQL
  and may be incomplete, so kai shows no rows.

If a terminal stops showing what you type after kai was killed, run: `stty sane`

## License

[MIT License](LICENSE)
