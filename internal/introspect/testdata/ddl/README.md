# Dump fixtures

Real output of `pg_dump`, `mysqldump` and `mariadb-dump`, read by
`TestDDLFixtures` and by the gated parity tests in `internal/introspect`.
The schemas, hosts and users are invented.

- `postgres.sql`, `mysql.sql` and `mariadb.sql` are the source schemas. All
  versions of one engine share one.
- Each version directory has the dumps and a `record.txt` with the image, the
  version line of the tool, the SHA-256 of the source schema and the exact
  commands. `three-tables.sql` comes from the command in `kai ticket --help`,
  `database.sql` from a dump of the whole database, and `histogram.sql` from
  `mysqldump` with column statistics on.
- The `*.json` files hold the tables that the reader must return.

`./generate.sh` writes the dumps and records again. It needs Docker, starts one
container per server and removes it. `./generate.sh postgres 17` does one
version. No test and no CI job runs it.

`go test ./internal/introspect -run TestDDLFixtures -update` writes the JSON files
from what the reader returns now. Do that only when a source schema or the
reader's rules change, review the difference, and run the gated parity tests,
which compare the reader with the live catalog.

`mariadb-dump-10.6.18` is here because newer releases open the first line of a
dump with another comment.
