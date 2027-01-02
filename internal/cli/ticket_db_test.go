//go:build unix && !solaris && !aix

package cli

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"maps"
	"math/big"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lib/pq"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
)

func TestClassifyHost(t *testing.T) {
	for host, want := range map[string]hostClass{
		"localhost": loopbackHost, "LOCALHOST": loopbackHost, "127.0.0.1": loopbackHost, "127.8.9.10": loopbackHost, "::1": loopbackHost,
		"10.0.0.5": remoteHost, "db.internal": remoteHost, "localhost.evil.example": remoteHost, "": remoteHost, "localhost,db.internal": remoteHost,
		"::ffff:10.0.0.5": remoteHost, "127.0.0.1.evil.example": remoteHost, "0x7f.1": remoteHost, "\u017focalhost": remoteHost, "0.0.0.0": remoteHost,
	} {
		if got := classifyHost(host, false, ""); got != want {
			t.Errorf("%q: %d, want %d", host, got, want)
		}
	}
	if classifyHost("/var/run/postgresql", true, "") != socketHost || classifyHost("DB.internal", false, "db.INTERNAL") != proxyHost || classifyHost("other", false, "db") != remoteHost {
		t.Error("socket or proxy")
	}
}

func TestReadPGDSN(t *testing.T) {
	const marker = "m4rkerValue"
	accepted := map[string]map[string]string{
		"":                             {},
		"host=a user=b":                {"host": "a", "user": "b"},
		" host='a b=c'\t\nuser='' ":    {"host": "a b=c", "user": ""},
		`password='it\'s \\ x' port=1`: {"password": `it's \ x`, "port": "1"},
		"postgres://u:p%27%5C%20x@[::1]:5433/app?sslmode=require": {"user": "u", "password": `p'\ x`, "host": "::1", "port": "5433", "dbname": "app", "sslmode": "require"},
		// lib/pq keeps the brackets of a host that has no port after it.
		"postgres://u@[::1]/app":                             {"user": "u", "host": "::1", "dbname": "app"},
		"postgres://u@[::1]:5432/app":                        {"user": "u", "host": "::1", "port": "5432", "dbname": "app"},
		"postgres://u@[2001:db8::1]/app":                     {"user": "u", "host": "2001:db8::1", "dbname": "app"},
		"postgres://u@[2001:db8::1]:5432/app":                {"user": "u", "host": "2001:db8::1", "port": "5432", "dbname": "app"},
		"postgresql://[::1]?sslmode=disable":                 {"host": "::1", "sslmode": "disable"},
		"postgres://u@[fe80::1%25en0]/app":                   {"user": "u", "host": "fe80::1%en0", "dbname": "app"},
		"postgres://u@[fe80::1%25en0]:5432/app":              {"user": "u", "host": "fe80::1%en0", "port": "5432", "dbname": "app"},
		"postgresql://db.example.test/app?application_name=": {"host": "db.example.test", "dbname": "app"}, // the converter drops an empty value
		"postgres://db.example.test?a%3Db%20sslmode=disable": {"host": "db.example.test", "a": "b", "sslmode": "disable"},
	}
	for dsn, want := range accepted {
		got, err := readPGDSN(dsn)
		if err != nil || !maps.Equal(got, want) {
			t.Errorf("%q: %v %v", dsn, got, err)
		}
		// The driver reads the written text as the same options.
		if again, err := readPGOptions(writePGDSN(got)); err != nil || !maps.Equal(again, got) {
			t.Errorf("%q: written %q, read %v %v", dsn, writePGDSN(got), again, err)
		}
	}
	for dsn, want := range map[string]string{
		"password=" + marker + " application_name=":                                   "option application_name has no value",
		"password=" + marker + " application_name= user=x":                            "option application_name has no value",
		"password=" + marker + " user =x":                                             "option user has no = directly",
		"password=" + marker + " user= x":                                             "option user has no value",
		"user=" + marker + "'x":                                                       "option user has a quote or a backslash",
		"user=" + marker + `\x`:                                                       "option user has a quote or a backslash",
		"password='" + marker:                                                         "option password has no end",
		"password='" + marker + "'user=x":                                             "option password is not followed by a space",
		"password='" + marker + `\n'`:                                                 "option password has a backslash",
		"password='" + marker + `\`:                                                   "option password has a backslash",
		"PASSWORD=" + marker:                                                          "option number 1",
		"host=a password=" + marker + " host=b":                                       "option host occurs more than once",
		"password=my " + marker + "=x " + marker + "=y":                               "option number 2",
		"password='" + marker + "\x00user'":                                           "NUL",
		"password=" + marker + "\xff":                                                 "UTF-8",
		"password=" + marker + " " + strings.ToLower("secret2"):                       "option number 2",
		"postgres://u:" + marker + "@a.example.test?host=b":                           "option host occurs more than once",
		"postgres://u@a?a%3Db%20sslmode=" + marker + "&sslmode=verify-full":           "option sslmode occurs more than once",
		"postgres://u:" + marker + "@a?sslmode=disable&sslmode=verify-full":           "query parameter sslmode occurs more than once",
		"postgres://u:" + marker + "@a?sslmode=verify-full&sslmode=disable":           "query parameter sslmode occurs more than once",
		"postgres://u:" + marker + "@a?sslmode=verify-full&ssl%6Dode=disable":         "query parameter sslmode occurs more than once",
		"postgres://u:" + marker + "@a?sslmode=&sslmode=disable":                      "query parameter sslmode occurs more than once",
		"postgres://u:" + marker + "@a?connect_timeout=1&connect_timeout=2":           "query parameter connect_timeout occurs more than once",
		"postgres://?password=" + marker + "&host=a.example.test&host=b.example.test": "query parameter host occurs more than once",
		"postgres://u@a?" + marker + "=1&" + marker + "=2":                            "query parameter number 1 occurs more than once",
		"postgres://u:" + marker + "@a?sslmode=disable;x=1":                           "the query of the URL is not valid",
		"postgres://u:" + marker + "@a?sslmode=%zz":                                   "the query of the URL is not valid",
		"postgres://u:" + marker + "%zz@a":                                            "the URL is not valid",
		"postgres://u:" + marker + "@a:port":                                          "the URL is not valid",
	} {
		options, err := readPGDSN(dsn)
		var usage usageError
		if options != nil || !errors.As(err, &usage) || !strings.Contains(err.Error(), want) || strings.Contains(strings.ToLower(err.Error()), strings.ToLower(marker)) {
			t.Errorf("%q: %v %v, want %q", dsn, options, err, want)
		}
	}
}

// startupOf returns what the real driver sends first for a DSN.
func startupOf(t *testing.T, dsn string) (address string, ssl bool, parameters map[string]string) {
	t.Helper()
	connector, err := newPGConnector(dsn)
	if err != nil {
		t.Fatalf("%q: %v", dsn, err)
	}
	client, server := net.Pipe()
	connector.Dialer(dialFunc(func(_, a string) (net.Conn, error) { address = a; return client, nil }))
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer server.Close()
		packet := readStartup(server)
		if len(packet) == 4 {
			ssl = binary.BigEndian.Uint32(packet) == 80877103
			return
		}
		parameters = make(map[string]string)
		parts := strings.Split(string(packet[4:]), "\x00")
		for i := 0; i+1 < len(parts) && parts[i] != ""; i += 2 {
			parameters[parts[i]] = parts[i+1]
		}
	}()
	if conn, err := connector.Connect(t.Context()); err == nil {
		conn.Close()
		t.Fatal("connected to nothing")
	}
	<-done
	return address, ssl, parameters
}

// readStartup returns a packet that has no type byte, without its length.
func readStartup(conn net.Conn) []byte {
	var size [4]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil
	}
	packet := make([]byte, min(binary.BigEndian.Uint32(size[:]), 1<<16)-4)
	if _, err := io.ReadFull(conn, packet); err != nil {
		return nil
	}
	return packet
}

type dialFunc func(network, address string) (net.Conn, error)

func (f dialFunc) Dial(network, address string) (net.Conn, error) { return f(network, address) }
func (f dialFunc) DialTimeout(network, address string, _ time.Duration) (net.Conn, error) {
	return f(network, address)
}

func TestDriverReadsWhatKaiWrote(t *testing.T) {
	clearPGEnvironment(t)
	var printable strings.Builder
	for r := rune(' '); r < 0x7f; r++ {
		printable.WriteRune(r)
	}
	values := []string{"", " ", "\t\n", `'`, `\`, `\'`, `'' x='`, "a=b sslmode=disable", "sslmode='disable'", printable.String(), "\u00e9\u4e16", "postgres://x"}
	for _, first := range values {
		for _, second := range values {
			options := map[string]string{"host": "h.example.test", "port": "6000", "sslmode": "disable", "user": first, "application_name": second, "dbname": first + second, "password": second}
			address, ssl, got := startupOf(t, writePGDSN(options))
			want := map[string]string{"user": first, "application_name": second, "database": first + second, "client_encoding": "UTF8", "datestyle": "ISO, MDY", "extra_float_digits": "2"}
			if address != "h.example.test:6000" || ssl || !maps.Equal(got, want) {
				t.Fatalf("%q: %s ssl=%t %q", writePGDSN(options), address, ssl, got)
			}
		}
	}
	// A URL, through the reader, the TLS rule and the writer.
	options, err := readPGDSN("postgres://u:p%27x@db.example.test:7000/app?application_name=a%20b")
	if err != nil || remotePGOptions(options, "") != nil {
		t.Fatal(err)
	}
	if dsn := writePGDSN(options); dsn != `application_name='a b' dbname='app' host='db.example.test' password='p\'x' port='7000' sslmode='verify-full' sslrootcert='' user='u'` {
		t.Fatal(dsn)
	} else if address, ssl, _ := startupOf(t, dsn); address != "db.example.test:7000" || !ssl {
		t.Fatal(address, ssl)
	}
}

func clearPGEnvironment(t *testing.T) {
	for _, name := range append([]string{"PGHOST", "PGPORT", "PGUSER", "PGPASSWORD", "PGDATABASE", "PGSSLMODE", "PGSSLROOTCERT", "PGSSLCERT", "PGSSLKEY", "PGOPTIONS", "PGAPPNAME", "PGTZ", "PGDATESTYLE", "PGCLIENTENCODING", "PGCONNECT_TIMEOUT", "PGGEQO", "PGSSLSNI", "PGPASSFILE"}, unsupportedPGVariables...) {
		t.Setenv(name, "") // so that the value comes back
		unsetenv(t, name)
	}
}

// testAuthority signs certificates for host names.
type testAuthority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
	file string // PEM
}

func newAuthority(t *testing.T) *testAuthority {
	t.Helper()
	a := &testAuthority{}
	var err error
	if a.key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &a.key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	if a.cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	a.file = filepath.Join(t.TempDir(), "ca-m4rkerPath.pem")
	writeTicketFile(t, a.file, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	return a
}

func (a *testAuthority) issue(t *testing.T, host string) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

// dbServer answers a login of either engine over a pipe.
type dbServer struct {
	tls       *tls.Config // nil: no TLS offered
	mysql     bool
	dialed    []string
	encrypted bool   // the login came over TLS
	sni       string // the name in the handshake
	loggedIn  bool
}

func (s *dbServer) install(t *testing.T) {
	old := dialDatabase
	t.Cleanup(func() { dialDatabase = old })
	dialDatabase = func(_ context.Context, network, address string) (net.Conn, error) {
		s.dialed = append(s.dialed, network+" "+address)
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if s.mysql {
				s.serveMySQL(server)
			} else {
				s.servePostgres(server)
			}
		}()
		return client, nil
	}
}

func (s *dbServer) upgrade(conn net.Conn) net.Conn {
	secure := tls.Server(conn, s.tls)
	if secure.Handshake() != nil {
		return nil
	}
	s.encrypted, s.sni = true, secure.ConnectionState().ServerName
	return secure
}

func (s *dbServer) servePostgres(conn net.Conn) {
	packet := readStartup(conn)
	if len(packet) == 4 { // an SSL request
		if s.tls == nil {
			_, _ = conn.Write([]byte("N"))
			return
		}
		_, _ = conn.Write([]byte("S"))
		if conn = s.upgrade(conn); conn == nil {
			return
		}
		packet = readStartup(conn)
	}
	if len(packet) > 4 {
		s.loggedIn = true
		_, _ = conn.Write([]byte("R\x00\x00\x00\x08\x00\x00\x00\x00Z\x00\x00\x00\x05I"))
		_, _ = io.Copy(io.Discard, conn)
	}
}

func (s *dbServer) serveMySQL(conn net.Conn) {
	flags := uint32(0x00000001 | 0x00000008 | 0x00000200 | 0x00002000 | 0x00008000 | 0x00080000)
	if s.tls != nil {
		flags |= 0x00000800
	}
	greeting := append([]byte("\x0a8.0.40\x00\x01\x00\x00\x00abcdefgh\x00"), byte(flags), byte(flags>>8), 45, 2, 0, byte(flags>>16), byte(flags>>24), 21)
	greeting = append(greeting, make([]byte, 10)...)
	greeting = append(greeting, "ijklmnopqrst\x00mysql_native_password\x00"...)
	send := func(seq byte, data []byte) {
		_, _ = conn.Write(append([]byte{byte(len(data)), byte(len(data) >> 8), byte(len(data) >> 16), seq}, data...))
	}
	receive := func() (byte, []byte) {
		var header [4]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			return 0, nil
		}
		data := make([]byte, int(header[0])|int(header[1])<<8|int(header[2])<<16)
		_, _ = io.ReadFull(conn, data)
		return header[3], data
	}
	send(0, greeting)
	seq, data := receive()
	if len(data) == 32 { // an SSL request
		if conn = s.upgrade(conn); conn == nil {
			return
		}
		seq, data = receive()
	}
	for ; data != nil; seq, data = receive() {
		s.loggedIn = true
		send(seq+1, []byte{0, 0, 0, 2, 0, 0, 0})
	}
}

// connects opens a database as kai ticket does and logs in.
func connects(t *testing.T, dsn string, isMySQL bool, flags databaseFlags) (diag string, err error) {
	t.Helper()
	var text strings.Builder
	c := &command{}
	c.diag.W = &text
	db, err := c.openDatabase(dsn, isMySQL, flags)
	if err == nil {
		defer db.Close()
		err = db.connect(t.Context())
	}
	if err != nil {
		text.WriteString(err.Error())
	}
	return text.String(), err
}

func TestPostgresTLS(t *testing.T) {
	const host = "db.example.test"
	clearPGEnvironment(t)
	ca := newAuthority(t)
	good, wrongName := ca.issue(t, host), ca.issue(t, "other.example.test")
	forms := func(option string) []string {
		return []string{strings.TrimSpace("host=" + host + " user=u password=m4rkerPass " + option), strings.TrimSuffix("postgres://u:m4rkerPass@"+host+"/?"+option, "?")}
	}
	check := func(t *testing.T, server *dbServer, dsn string, flags databaseFlags) (string, error) {
		t.Helper()
		server.install(t)
		diag, err := connects(t, dsn, false, flags)
		lacks(t, diag, "m4rker")
		if server.loggedIn && !server.encrypted {
			t.Fatalf("%s: logged in without TLS", dsn)
		}
		return diag, err
	}
	for _, option := range []string{"", "sslmode=require", "sslmode=verify-ca", "sslmode=verify-full"} {
		for _, dsn := range forms(option) {
			server := &dbServer{tls: good}
			diag, err := check(t, server, dsn, databaseFlags{caFile: ca.file})
			if err != nil || !server.loggedIn || server.sni != host || len(server.dialed) != 1 || server.dialed[0] != "tcp "+host+":5432" {
				t.Fatalf("%s: %v %+v", dsn, err, server)
			}
			contains(t, diag, "Connecting to "+host+" with sslmode=verify-full.\n")
			// The host name and the authority both count, whatever sslmode asked for.
			for _, bad := range []struct {
				server *dbServer
				flags  databaseFlags
				want   string
			}{
				{&dbServer{tls: wrongName}, databaseFlags{caFile: ca.file}, "not valid for the host"},
				{&dbServer{tls: good}, databaseFlags{}, "The server's certificate could not be verified. Pass the provider's CA bundle with --db-ca-file."},
				{&dbServer{}, databaseFlags{caFile: ca.file}, "does not offer TLS"},
			} {
				diag, err := check(t, bad.server, dsn, bad.flags)
				var usage usageError
				if err == nil || errors.As(err, &usage) || bad.server.loggedIn {
					t.Fatalf("%s: %v", dsn, err)
				}
				contains(t, diag, bad.want)
			}
		}
	}
	rooted := forms("sslrootcert=" + ca.file)
	for _, dsn := range rooted {
		if _, err := check(t, &dbServer{tls: good}, dsn, databaseFlags{}); err != nil {
			t.Fatal(err)
		}
		if diag, err := check(t, &dbServer{tls: good}, dsn, databaseFlags{caFile: ca.file}); err == nil || !strings.Contains(diag, "choose --db-ca-file or sslrootcert") {
			t.Fatal(diag, err)
		}
	}

	refused := func(dsn string, flags databaseFlags) {
		t.Helper()
		server := &dbServer{tls: good}
		_, err := check(t, server, dsn, flags)
		var usage usageError
		if !errors.As(err, &usage) || server.dialed != nil {
			t.Fatalf("%s: %v, dialed %v", dsn, err, server.dialed)
		}
	}
	for _, option := range []string{"sslmode=disable", "sslmode=allow", "sslmode=prefer", "sslmode=x", "sslinline=true", "sslmode=disable sslmode=verify-full"} {
		refused(forms(option)[0], databaseFlags{caFile: ca.file})
		refused(forms(strings.Replace(option, " ", "&", 1))[1], databaseFlags{caFile: ca.file})
	}
	for _, dsn := range []string{
		"host=" + host + " user=u sslmode=disable application_name=", "host=" + host + " user=u application_name=",
		"host=" + host + ",localhost user=u sslmode=disable", "host='' user=u sslmode=disable",
	} {
		refused(dsn, databaseFlags{})
	}
	refused(forms("")[0], databaseFlags{caFile: filepath.Join(t.TempDir(), "missing")})
	refused(forms("")[0], databaseFlags{caFile: writeTicketFile(t, filepath.Join(t.TempDir(), "empty"), "no certificate")})
	refused(forms("")[0], databaseFlags{caFile: t.TempDir()})
	refused(forms("")[0], databaseFlags{plaintextHost: "other.example.test"})

	t.Run("environment", func(t *testing.T) {
		t.Setenv("PGSSLMODE", "disable")
		server := &dbServer{tls: good}
		if _, err := check(t, server, forms("")[0], databaseFlags{caFile: ca.file}); err != nil || !server.encrypted {
			t.Fatal(err)
		}
		t.Setenv("PGSSLROOTCERT", ca.file)
		if _, err := check(t, &dbServer{tls: good}, forms("")[0], databaseFlags{}); err == nil {
			t.Fatal("PGSSLROOTCERT was used")
		}
		t.Setenv("PGHOST", "elsewhere.example.test")
		server = &dbServer{tls: good}
		if _, err := check(t, server, forms("")[0], databaseFlags{caFile: ca.file}); err != nil || server.dialed[0] != "tcp "+host+":5432" {
			t.Fatal(err, server.dialed)
		}
		t.Setenv("PGHOST", host)
		t.Setenv("PGPORT", "6543")
		server = &dbServer{tls: good}
		if _, err := check(t, server, "user=u", databaseFlags{caFile: ca.file}); err != nil || !server.encrypted || server.dialed[0] != "tcp "+host+":6543" {
			t.Fatal(err, server.dialed)
		}
		refused("user=u sslmode=disable", databaseFlags{})
		t.Setenv("PGSERVICE", "m4rker")
		if diag, err := check(t, &dbServer{tls: good}, forms("")[0], databaseFlags{}); err == nil || !strings.Contains(diag, "unset PGSERVICE") {
			t.Fatal(diag)
		}
	})
	t.Run("not remote", func(t *testing.T) {
		for dsn, address := range map[string]string{
			"host=localhost user=u sslmode=disable": "tcp localhost:5432", "host=127.0.0.1 port=6000 user=u sslmode=disable": "tcp 127.0.0.1:6000",
			"user=u sslmode=disable": "tcp localhost:5432", "host=/var/run/postgresql user=u": "unix /var/run/postgresql/.s.PGSQL.5432",
			"host=::1 user=u sslmode=disable": "tcp [::1]:5432",
		} {
			server := &dbServer{}
			server.install(t)
			diag, err := connects(t, dsn, false, databaseFlags{})
			if err != nil || !server.loggedIn || server.dialed[0] != address || diag != "" {
				t.Fatalf("%s: %v %v %s", dsn, err, server.dialed, diag)
			}
			refused(dsn, databaseFlags{caFile: ca.file})
			refused(dsn, databaseFlags{plaintextHost: host})
		}
	})
	// An IPv6 address in a URL is classified, dialed and verified without its
	// brackets, and with a port or without one.
	t.Run("IPv6 URL", func(t *testing.T) {
		const remote = "2001:db8::1"
		for _, port := range []string{"", ":5432"} {
			local := &dbServer{}
			local.install(t)
			dsn := "postgres://u:m4rkerPass@[::1]" + port + "/app?sslmode=disable"
			if diag, err := connects(t, dsn, false, databaseFlags{}); err != nil || !local.loggedIn || local.dialed[0] != "tcp [::1]:5432" || diag != "" {
				t.Fatalf("%s: %v %v %s", dsn, err, local.dialed, diag)
			}
			refused(dsn, databaseFlags{caFile: ca.file})

			dsn = "postgres://u:m4rkerPass@[" + remote + "]" + port + "/app"
			server := &dbServer{tls: ca.issue(t, remote)}
			diag, err := check(t, server, dsn, databaseFlags{caFile: ca.file})
			if err != nil || !server.loggedIn || !server.encrypted || server.dialed[0] != "tcp ["+remote+"]:5432" {
				t.Fatalf("%s: %v %+v", dsn, err, server)
			}
			contains(t, diag, "Connecting to "+remote+" with sslmode=verify-full.\n")
			server = &dbServer{tls: ca.issue(t, "2001:db8::2")}
			if diag, err = check(t, server, dsn, databaseFlags{caFile: ca.file}); err == nil || server.loggedIn {
				t.Fatalf("%s: another address passed", dsn)
			}
			contains(t, diag, "not valid for the host")
			refused(dsn+"?sslmode=disable", databaseFlags{})
			proxy := &dbServer{}
			proxy.install(t)
			if _, err := connects(t, dsn+"?sslmode=disable", false, databaseFlags{plaintextHost: remote}); err != nil || proxy.dialed[0] != "tcp ["+remote+"]:5432" {
				t.Fatalf("%s: %v %v", dsn, err, proxy.dialed)
			}
		}
	})
	t.Run("named proxy", func(t *testing.T) {
		server := &dbServer{}
		server.install(t)
		diag, err := connects(t, "host=proxy.internal user=u sslmode=disable", false, databaseFlags{plaintextHost: "PROXY.internal"})
		if err != nil || !server.loggedIn {
			t.Fatal(err)
		}
		contains(t, diag, "Warning: connecting to proxy.internal without verified TLS because of --db-plaintext-host. Use this only for a proxy on your own machine or pod network.\n")
		refused("host=proxy.internal user=u sslmode=disable", databaseFlags{plaintextHost: "proxy.internal", caFile: ca.file})
	})
}

// This guard is about the address only. It shows nothing about TLS.
func TestAddressGuard(t *testing.T) {
	(&dbServer{}).install(t)
	d := &checkedDialer{network: "tcp", address: "db.example.test:5432"}
	for _, address := range []string{"other.example.test:5432", "db.example.test:5433"} {
		if _, err := d.Dial("tcp", address); err == nil {
			t.Fatal("dialed", address)
		}
	}
	if _, err := d.DialTimeout("unix", "db.example.test:5432", time.Second); err == nil {
		t.Fatal("dialed another network")
	}
	connector, err := pq.NewConnector("host=other.example.test user=u sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	connector.Dialer(d)
	if _, err := connector.Connect(t.Context()); err == nil || !strings.Contains(err.Error(), "not checked") {
		t.Fatal(err)
	}
}

func TestMySQLTLS(t *testing.T) {
	const host = "db.example.test"
	ca := newAuthority(t)
	good, wrongName := ca.issue(t, host), ca.issue(t, "other.example.test")
	const dsn = "u:m4rkerPass@tcp(" + host + ":3306)/app"
	for name, tc := range map[string]struct {
		dsn    string
		server *dbServer
		flags  databaseFlags
		want   string // "" connects
		usage  bool
	}{
		"verified":          {dsn, &dbServer{tls: good}, databaseFlags{caFile: ca.file}, "", false},
		"tls=true":          {dsn + "?tls=true", &dbServer{tls: good}, databaseFlags{caFile: ca.file}, "", false},
		"wrong name":        {dsn, &dbServer{tls: wrongName}, databaseFlags{caFile: ca.file}, "not valid for the host", false},
		"unknown authority": {dsn, &dbServer{tls: good}, databaseFlags{}, "could not be verified. Pass the provider's CA bundle with --db-ca-file.", false},
		"no TLS":            {dsn, &dbServer{}, databaseFlags{caFile: ca.file}, "does not offer TLS", false},
		"tls=false":         {dsn + "?tls=false", &dbServer{tls: good}, databaseFlags{}, "a remote MySQL server needs verified TLS. Remove tls=false, or name a local proxy with --db-plaintext-host", true},
		"tls=skip-verify":   {dsn + "?tls=skip-verify", &dbServer{tls: good}, databaseFlags{}, "does not verify", true},
		"loopback":          {"u:m4rkerPass@tcp(127.0.0.1:3306)/app", &dbServer{}, databaseFlags{}, "", false},
		"loopback and CA":   {"u:m4rkerPass@tcp(127.0.0.1:3306)/app", &dbServer{}, databaseFlags{caFile: ca.file}, "remote database server only", true},
		"socket":            {"u:m4rkerPass@unix(/tmp/mysql.sock)/app", &dbServer{}, databaseFlags{}, "", false},
		"proxy":             {dsn + "?tls=false", &dbServer{}, databaseFlags{plaintextHost: host}, "", false},
		"other proxy":       {dsn, &dbServer{}, databaseFlags{plaintextHost: "other"}, "must be the host that the DSN names", true},
		"bad DSN":           {"m4rker", &dbServer{}, databaseFlags{}, "MySQL", true},
	} {
		t.Run(name, func(t *testing.T) {
			tc.server.mysql = true
			tc.server.install(t)
			diag, err := connects(t, tc.dsn, true, tc.flags)
			lacks(t, diag, "m4rker")
			var usage usageError
			if (err == nil) != (tc.want == "") || errors.As(err, &usage) != tc.usage || !strings.Contains(diag, tc.want) {
				t.Fatal(diag, err)
			}
			if tc.usage && tc.server.dialed != nil || tc.want != "" && tc.server.loggedIn {
				t.Fatalf("%+v", tc.server)
			}
			if strings.Contains(tc.dsn, host) && tc.flags.plaintextHost == "" && tc.want == "" && (!tc.server.encrypted || tc.server.sni != host) {
				t.Fatalf("%+v", tc.server)
			}
		})
	}
}

// A server that accepts and says nothing must not hold kai.
func TestSilentServer(t *testing.T) {
	clearPGEnvironment(t)
	old := dialDatabase
	t.Cleanup(func() { dialDatabase = old })
	closed := make(chan struct{})
	dialDatabase = func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			_, _ = io.Copy(io.Discard, server)
			close(closed)
		}()
		return client, nil
	}
	c := &command{}
	c.diag.W = io.Discard
	db, err := c.openDatabase("host=db.example.test user=u", false, databaseFlags{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if err := db.connect(ctx); err == nil {
		t.Fatal("connected")
	}
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the socket is still open")
	}
}

func TestTicketConnectionFlags(t *testing.T) {
	clearPGEnvironment(t)
	a := newAPI(t)
	d := newTicketDB(t)
	opened := 0
	inner := openTicketDB
	openTicketDB = func(c driver.Connector) *sql.DB { opened++; return inner(c) }
	a.probed()
	proxied := with(dbArgs, "--yes", "--db-plaintext-host", "vpc.internal")
	_, diag := runTicket(t, 0, "", proxied...)
	contains(t, diag, "Warning: connecting to vpc.internal without verified TLS")
	lacks(t, fileText(t, config.TicketFilename)+fileText(t, trustFile()), "vpc.internal")
	a.reset()
	d.statements = nil
	opened = 0
	for flags, want := range map[string]string{
		"--db-plaintext-host other":     "must be the host that the DSN names",
		"--db-ca-file missing.pem":      "--db-ca-file must be a regular file",
		"--dialect mysql --yes":         "MySQL",
		"--db-plaintext-host 127.0.0.1": "must be the host",
	} {
		_, diag := runTicket(t, 2, "", with(dbArgs, append(strings.Fields(flags), "--force")...)...)
		contains(t, diag, want)
	}
	t.Setenv("LOCAL_DB", localDSN+"?sslmode=disable")
	_, diag = runTicket(t, 2, "", with(dbArgs, "--force")...)
	contains(t, diag, "a remote PostgreSQL server needs verified TLS. Remove sslmode from the DSN, or name a local proxy with --db-plaintext-host")
	if opened != 0 || d.statements != nil {
		t.Fatal("opened")
	}
	a.want()
}

// kai ticket's connection rule does not change kai schema export.
func TestSchemaExportStillTakesRemoteDSN(t *testing.T) {
	setupExport(t)
	run(t, 0, "", "schema", "export", "--db-env", "LOCAL_DB", "--name", "x", "--dry-run")
}
