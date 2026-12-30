package cli

import (
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/lib/pq"
)

// The driver never reads the user's text. kai reads the options with a reader
// that is stricter than the driver's, decides host, port and TLS, and writes a
// DSN that has one reading.
//
// Invariants:
//  1. readPGDSN accepts a subset of what lib/pq v1.10.9 accepts, and reads it
//     the same way. No key occurs twice.
//  2. A refusal names an option that this file knows, or a position. An unknown
//     name can be the second half of a password with a space.
//  3. writePGDSN quotes every value, also an empty one, so that no value can
//     take the next pair as its own.

var pgKey = regexp.MustCompile(`^[a-z_][a-z0-9_.]*$`)

var pgKnownKeys = strings.Fields(`application_name binary_parameters client_encoding connect_timeout datestyle dbname
	disable_prepared_binary_result fallback_application_name host krbspn krbsrvname options passfile password port
	search_path sslcert sslinline sslkey sslmode sslrootcert sslsni statement_timeout timezone user`)

func pgDSNError(format string, args ...any) error {
	return usageError("cannot read the PostgreSQL DSN: " + fmt.Sprintf(format, args...))
}

func pgKeyName(key string, n int) string {
	if slices.Contains(pgKnownKeys, key) {
		return key
	}
	return fmt.Sprintf("number %d", n)
}

// readPGDSN reads a URL or a list of key=value pairs.
func readPGDSN(dsn string) (map[string]string, error) {
	if !utf8.ValidString(dsn) {
		return nil, pgDSNError("it is not valid UTF-8")
	}
	// The driver takes exactly these two prefixes for a URL.
	if !strings.HasPrefix(dsn, "postgres://") && !strings.HasPrefix(dsn, "postgresql://") {
		return readPGOptions(dsn)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		return nil, pgDSNError("the URL is not valid. Percent-encode special characters in the user name and the password")
	}
	if err := checkPGQuery(u); err != nil {
		return nil, err
	}
	converted, err := pq.ParseURL(dsn)
	if err != nil {
		return nil, pgDSNError("the URL is not valid")
	}
	options, err := readPGOptions(converted)
	// Without a port the converter keeps the brackets of an IPv6 host, which are
	// part of the URL and not of the address.
	if err == nil && strings.HasPrefix(u.Host, "[") && options["host"] == u.Host {
		options["host"] = u.Hostname()
	}
	return options, err
}

// checkPGQuery reads the query itself, because pq.ParseURL keeps one value of
// a repeated parameter and drops a pair that it cannot read, both in silence.
func checkPGQuery(u *url.URL) error {
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return pgDSNError("the query of the URL is not valid")
	}
	for i, pair := range strings.Split(u.RawQuery, "&") {
		raw, _, _ := strings.Cut(pair, "=")
		if key, err := url.QueryUnescape(raw); err == nil && len(query[key]) > 1 {
			return pgDSNError("the query parameter %s occurs more than once", pgKeyName(key, i+1))
		}
	}
	return nil
}

// readPGOptions reads key=value pairs separated by whitespace. A value is
// bare, or quoted with \' and \\ as its only escapes.
func readPGOptions(text string) (map[string]string, error) {
	options := make(map[string]string)
	runes := []rune(text)
	i := 0
	for n := 1; ; n++ {
		for i < len(runes) && unicode.IsSpace(runes[i]) {
			i++
		}
		if i == len(runes) {
			return options, nil
		}
		start := i
		for i < len(runes) && runes[i] != '=' && !unicode.IsSpace(runes[i]) {
			i++
		}
		key := string(runes[start:i])
		name := pgKeyName(key, n)
		switch {
		case i == len(runes) || runes[i] != '=':
			return nil, pgDSNError("option %s has no = directly after its name. Write key=value pairs without spaces around =", name)
		case !pgKey.MatchString(key):
			return nil, pgDSNError("the name of option number %d is not valid. Names are lower case", n)
		}
		if _, ok := options[key]; ok {
			return nil, pgDSNError("option %s occurs more than once", name)
		}
		i++
		var value []rune
		switch {
		case i == len(runes) || unicode.IsSpace(runes[i]):
			return nil, pgDSNError("option %s has no value. Write %[1]s='' for an empty value", name)
		case runes[i] == '\'':
			closed := false
			for i++; i < len(runes) && !closed; i++ {
				switch r := runes[i]; r {
				case '\'':
					closed = true
				case '\\':
					i++
					if i == len(runes) || runes[i] != '\'' && runes[i] != '\\' {
						return nil, pgDSNError(`the value of option %s has a backslash that is not part of \' or \\`, name)
					}
					value = append(value, runes[i])
				default:
					value = append(value, r)
				}
			}
			if !closed {
				return nil, pgDSNError("the quoted value of option %s has no end", name)
			}
			if i < len(runes) && !unicode.IsSpace(runes[i]) {
				return nil, pgDSNError("the quoted value of option %s is not followed by a space", name)
			}
		default:
			for ; i < len(runes) && !unicode.IsSpace(runes[i]); i++ {
				if runes[i] == '\'' || runes[i] == '\\' {
					return nil, pgDSNError(`the value of option %s has a quote or a backslash. Quote the value and write \' and \\`, name)
				}
				value = append(value, runes[i])
			}
		}
		// A NUL ends a string of the startup packet, so what follows it would
		// be read as options of the session.
		if slices.Contains(value, 0) {
			return nil, pgDSNError("the value of option %s has a NUL character", name)
		}
		options[key] = string(value)
	}
}

func writePGDSN(options map[string]string) string {
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	var pairs []string
	for _, key := range slices.Sorted(maps.Keys(options)) {
		pairs = append(pairs, key+"='"+quote.Replace(options[key])+"'")
	}
	return strings.Join(pairs, " ")
}

// pgHostPort applies the driver's order: the DSN, the environment, a default.
func pgHostPort(options map[string]string) (host, port string) {
	host, ok := options["host"]
	if !ok {
		if host = os.Getenv("PGHOST"); host == "" {
			host = "localhost"
		}
	}
	port, ok = options["port"]
	if !ok {
		if port = os.Getenv("PGPORT"); port == "" {
			port = "5432"
		}
	}
	return host, port
}

// remotePGOptions sets the TLS options of a remote host. Both are always
// written, so the environment cannot change them.
func remotePGOptions(options map[string]string, caFile string) error {
	switch mode, ok := options["sslmode"]; {
	case !ok, mode == "require", mode == "verify-ca", mode == "verify-full":
	default:
		return usageError("a remote PostgreSQL server needs verified TLS. Remove sslmode from the DSN, or name a local proxy with --db-plaintext-host")
	}
	if _, ok := options["sslinline"]; ok {
		return usageError("kai ticket takes certificates from files. Remove sslinline from the DSN")
	}
	root, named := options["sslrootcert"]
	if caFile != "" {
		if named {
			return usageError("choose --db-ca-file or sslrootcert in the DSN, not both")
		}
		root = caFile
	}
	options["sslmode"], options["sslrootcert"] = "verify-full", root
	return nil
}

// newPGConnector turns the driver's panic on some PG variables into an error.
func newPGConnector(dsn string) (connector *pq.Connector, err error) {
	defer func() {
		if recover() == nil {
			return
		}
		connector, err = nil, usageError("the environment has a PG variable that the PostgreSQL driver does not support")
		for _, name := range unsupportedPGVariables {
			if _, ok := os.LookupEnv(name); ok {
				err = usageError("unset " + name + ". The PostgreSQL driver does not support it")
				return
			}
		}
	}()
	if connector, err = pq.NewConnector(dsn); err != nil {
		// The driver's text can hold a value of the DSN.
		return nil, pgDSNError("the driver refused an option. Check client_encoding, datestyle and the PG variables of the environment")
	}
	return connector, nil
}

var unsupportedPGVariables = []string{"PGHOSTADDR", "PGSERVICE", "PGSERVICEFILE", "PGREALM", "PGREQUIRESSL", "PGSSLCRL",
	"PGREQUIREPEER", "PGKRBSRVNAME", "PGGSSLIB", "PGSYSCONFDIR", "PGLOCALEDIR"}
