#!/usr/bin/env bash
# Regenerates the dump fixtures. Run it by hand, never from a test. It needs
# Docker. Each server runs in its own container, which is removed at the end.
set -euo pipefail
cd "$(dirname "$0")"

tables="users teams seats"
container=""
cleanup() { [ -z "$container" ] || docker rm -f -v "$container" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# start IMAGE ENV... starts a server that calls itself replica.internal.
start() {
  local image=$1 args=()
  shift
  for pair in "$@"; do args+=(-e "$pair"); done
  container=$(docker run -d --add-host replica.internal:127.0.0.1 "${args[@]}" "$image")
}

# ready COMMAND... waits for the server. The images start it twice, so ask over TCP.
ready() {
  for _ in $(seq 1 120); do
    if docker exec "$container" "$@" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  echo "the server did not start" >&2
  return 1
}

# dump DIRECTORY FILE COMMAND writes the output and records the exact command.
dump() {
  local dir=$1 file=$2 command=$3
  printf '%s > %s\n' "$command" "$file" >>"$dir/record.txt"
  # The MySQL and MariaDB tools ask for the password of -p on stdin here.
  printf 'invented\n' | docker exec -i "$container" sh -c "$command" >"$dir/$file" 2>"$dir/stderr.tmp" ||
    { cat "$dir/stderr.tmp" >&2; return 1; }
  rm -f "$dir/stderr.tmp"
  test -s "$dir/$file"
}

record() {
  local dir=$1 image=$2 tool=$3 source=$4
  mkdir -p "$dir"
  {
    echo "image: $image"
    echo "tool: $(docker exec "$container" "$tool" --version)"
    echo "source: $source sha256 $(shasum -a 256 "$source" | cut -d' ' -f1)"
    echo "commands:"
  } >"$dir/record.txt"
}

postgres() {
  local version=$1 dir="pg_dump-$1"
  start "postgres:$version" POSTGRES_PASSWORD=invented POSTGRES_DB=appdb
  ready psql -h replica.internal -U postgres -d appdb -c 'SELECT 1'
  docker exec -i "$container" psql -q -v ON_ERROR_STOP=1 -U postgres -d appdb <postgres.sql
  docker exec "$container" psql -q -U postgres -d appdb -c 'CREATE ROLE readonly LOGIN; GRANT pg_read_all_data TO readonly'
  record "$dir" "postgres:$version" pg_dump postgres.sql
  dump "$dir" three-tables.sql "pg_dump --schema-only --no-owner --no-privileges -h replica.internal -U readonly -d appdb -t public.users -t public.teams -t public.seats"
  dump "$dir" database.sql "pg_dump --schema-only -h replica.internal -U readonly -d appdb"
  cleanup
}

# mysql_family IMAGE DIRECTORY SOURCE CLIENT DUMP FLAG...
mysql_family() {
  local image=$1 dir=$2 source=$3 client=$4 tool=$5 flags="${*:6}"
  start "$image" MYSQL_ROOT_PASSWORD=invented MYSQL_DATABASE=appdb
  ready "$client" -h 127.0.0.1 -uroot -pinvented appdb -e 'SELECT 1'
  docker exec -i "$container" "$client" -uroot -pinvented appdb <"$source"
  docker exec -i "$container" "$client" -uroot -pinvented appdb <<'SQL'
CREATE USER readonly@'%' IDENTIFIED BY 'invented';
GRANT SELECT, SHOW VIEW ON appdb.* TO readonly@'%';
SQL
  record "$dir" "$image" "$tool" "$source"
  local common="$tool --no-data --skip-triggers --skip-add-drop-table --no-tablespaces --skip-lock-tables"
  dump "$dir" three-tables.sql "$common${flags:+ $flags} -h replica.internal -u readonly -p appdb $tables"
  dump "$dir" database.sql "$tool --no-data --no-tablespaces --skip-lock-tables${flags:+ $flags} -h replica.internal -u readonly -p --databases appdb"
}

mysql() {
  local version=$1 dir="mysqldump-$1"
  mysql_family "mysql:$version" "$dir" mysql.sql mysql mysqldump --skip-column-statistics
  docker exec -i "$container" mysql -uroot -pinvented appdb <<'SQL'
INSERT INTO teams (org_id, name) VALUES ('org_invented', 'histogram_value');
ANALYZE TABLE teams UPDATE HISTOGRAM ON name, settings WITH 16 BUCKETS;
SQL
  dump "$dir" histogram.sql "mysqldump --no-data --no-tablespaces --skip-lock-tables -h replica.internal -u readonly -p appdb $tables"
  cleanup
}

mariadb() {
  local version=$1
  mysql_family "mariadb:$version" "mariadb-dump-$version" mariadb.sql mariadb mariadb-dump
  cleanup
}

if [ $# -gt 0 ]; then "$@"; exit; fi
postgres 16
postgres 17
mysql 8.0
mysql 8.4
mariadb 10.6.18 # the last releases before the opener of the sandbox comment changed
mariadb 10.6
mariadb 11.4
