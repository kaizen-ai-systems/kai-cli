# kai

## What kai does

`kai` lets you ask questions about your data from a terminal. It sends your
question to the Kaizen API and shows the SQL and results. You can also manage
data sources, review what codes in your tables mean, and run queries scoped
to a single tenant.

## Install

Use Go 1.25 or newer on macOS or Linux. On Windows, use a Linux environment
such as WSL. Native Windows builds support help and version output only.

```sh
go install github.com/kaizen-ai-systems/kai-cli/cmd/kai@latest
```

Run `kai --version` to check the installation. If your shell cannot find
`kai`, add Go’s binary directory (`go env GOBIN`, or `$(go env GOPATH)/bin`
when that is empty) to your `PATH`.

## Quickstart

Get an API key from your Kaizen dashboard. Have your secret manager set
`KAIZEN_API_KEY` in your shell. You can use it directly for this session or
save it in a profile as shown below. **Saved keys are plaintext on disk.**
Avoid putting keys or tokens in command arguments, where they can appear in
shell history and process listings.

```sh
printenv KAIZEN_API_KEY | kai --profile work auth login --api-key-stdin
unset KAIZEN_API_KEY
kai auth status
kai sources list
```

`auth status` reports whether a key is configured locally and whether the API
responds to a keyless health check. Use `sources list` to check key access.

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

## Authentication

For `auth login --api-key-stdin`, pipe one line or redirect a file from a
trusted location. Kai refuses terminal input because it could echo the key.

| Global flag | Environment | Fallback |
| --- | --- | --- |
| `--profile` | `KAIZEN_PROFILE` | Last login, then `default` |
| `--api-key` | `KAIZEN_API_KEY` | Saved profile key |
| `--base-url` | `KAIZEN_API_BASE_URL` | Profile URL, then SDK default |
| `--timeout` | | 30s per HTTP request |
| `--json` | | Human-readable output |
| `--version` | | Print the build version and exit |

Except for login and logout, a profile selected with `--profile` or
`KAIZEN_PROFILE` must already exist. Login requires a key from
`--api-key-stdin`, `--api-key` or `KAIZEN_API_KEY` on every invocation.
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

| Exit | Meaning |
| ---: | --- |
| 0 | Success, including a completed query |
| 1 | API rejection, network, config, response validation or runtime error |
| 2 | Usage error or invalid flags |
| 3 | Clarification still needed or unmatched query |
| 4 | Abstained, answer withheld |
| 130 | Interrupted with SIGINT |

## License

[MIT License](LICENSE)
