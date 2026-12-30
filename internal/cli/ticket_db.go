package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/kaizen-ai-systems/kai-cli/internal/introspect"
	"github.com/lib/pq"
)

// A database that is not local is reached only over TLS that verifies the
// certificate and the host name. For PostgreSQL that rests on the DSN that kai
// writes. For MySQL it rests on the tls.Config in the driver's own config. The
// dialer below checks the address only and shows nothing about TLS.

// Tests replace these two.
var (
	dialDatabase = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
	openTicketDB = sql.OpenDB
)

const databaseConnectTimeout = 30 * time.Second

type hostClass int

const (
	remoteHost hostClass = iota // also for every host that is not understood
	socketHost
	loopbackHost
	proxyHost
)

// asciiLower does not fold other letters, unlike strings.EqualFold.
func asciiLower(s string) string {
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, s)
}

func classifyHost(host string, socket bool, plaintextHost string) hostClass {
	if socket {
		return socketHost
	}
	if ip, err := netip.ParseAddr(host); asciiLower(host) == "localhost" || err == nil && ip.IsLoopback() {
		return loopbackHost
	}
	if plaintextHost != "" && asciiLower(host) == asciiLower(plaintextHost) {
		return proxyHost
	}
	return remoteHost
}

// checkedDialer dials the address that was classified and refuses any other.
type checkedDialer struct {
	network, address string
	// lib/pq does not watch the context while it waits for the server's first
	// answer. Until connect returns, the end of this context closes the socket.
	startup context.Context
	stop    func() bool
}

func (d *checkedDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != d.network || address != d.address {
		return nil, errors.New("refusing to dial an address that was not checked")
	}
	conn, err := dialDatabase(ctx, network, address)
	if err == nil && d.startup != nil {
		d.stop = context.AfterFunc(d.startup, func() { conn.Close() })
	}
	return conn, err
}

func (d *checkedDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

func (d *checkedDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return d.DialContext(ctx, network, address)
}

// ticketDatabase is the database of a Mode 2 run. It has one connection.
type ticketDatabase struct {
	*sql.DB
	dialer *checkedDialer
	name   string // the database of a MySQL DSN
}

type databaseFlags struct{ caFile, plaintextHost string }

// openDatabase applies the connection rule. It sends nothing.
func (c *command) openDatabase(dsn string, isMySQL bool, flags databaseFlags) (*ticketDatabase, error) {
	if flags.caFile != "" {
		c.diag.Secrets = append(c.diag.Secrets, flags.caFile)
	}
	classify := func(host string, socket bool) (hostClass, *x509.CertPool, error) {
		class := classifyHost(host, socket, flags.plaintextHost)
		if flags.plaintextHost != "" && (socket || asciiLower(host) != asciiLower(flags.plaintextHost)) {
			return class, nil, usageError("--db-plaintext-host must be the host that the DSN names")
		}
		if class == proxyHost {
			fmt.Fprintf(&c.diag, "Warning: connecting to %s without verified TLS because of --db-plaintext-host. Use this only for a proxy on your own machine or pod network.\n", host)
		}
		if flags.caFile == "" {
			return class, nil, nil
		}
		if class != remoteHost {
			return class, nil, usageError("--db-ca-file is for a remote database server only")
		}
		roots, err := readCAFile(flags.caFile)
		return class, roots, err
	}

	var connector driver.Connector
	out := &ticketDatabase{dialer: &checkedDialer{network: "tcp"}}
	if isMySQL {
		cfg, err := introspect.MySQLConfig(dsn)
		if err != nil {
			return nil, usageError(err.Error())
		}
		if cfg.Passwd != "" {
			c.diag.Secrets = append(c.diag.Secrets, cfg.Passwd)
		}
		host, _, err := net.SplitHostPort(cfg.Addr)
		if err != nil {
			host = cfg.Addr
		}
		class, roots, err := classify(host, cfg.Net == "unix")
		if err != nil {
			return nil, err
		}
		if class == remoteHost {
			if cfg.TLSConfig == "false" {
				return nil, usageError("a remote MySQL server needs verified TLS. Remove tls=false, or name a local proxy with --db-plaintext-host")
			}
			cfg.TLS = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}
			fmt.Fprintf(&c.diag, "Connecting to %s with verified TLS.\n", host)
		}
		out.name, out.dialer.network, out.dialer.address = cfg.DBName, cfg.Net, cfg.Addr
		cfg.DialFunc = out.dialer.DialContext
		if connector, err = mysql.NewConnector(cfg); err != nil {
			return nil, usageError("cannot read the MySQL DSN")
		}
	} else {
		options, err := readPGDSN(dsn)
		if err != nil {
			return nil, err
		}
		if options["password"] != "" {
			c.diag.Secrets = append(c.diag.Secrets, options["password"])
		}
		host, port := pgHostPort(options)
		socket := strings.HasPrefix(host, "/")
		class, _, err := classify(host, socket)
		if err != nil {
			return nil, err
		}
		if class == remoteHost {
			if err := remotePGOptions(options, flags.caFile); err != nil {
				return nil, err
			}
			fmt.Fprintf(&c.diag, "Connecting to %s with sslmode=verify-full.\n", host)
		}
		options["host"], options["port"] = host, port
		postgres, err := newPGConnector(writePGDSN(options))
		if err != nil {
			return nil, err
		}
		out.dialer.address = net.JoinHostPort(host, port)
		if socket {
			out.dialer.network, out.dialer.address = "unix", path.Join(host, ".s.PGSQL."+port)
		}
		postgres.Dialer(out.dialer)
		connector = postgres
	}
	out.DB = openTicketDB(connector)
	out.SetMaxOpenConns(1)
	return out, nil
}

// connect opens the connection, so that a failure can be explained. The later
// errors of introspect carry a code only.
func (d *ticketDatabase) connect(ctx context.Context) error {
	conn, err := d.open(ctx)
	if err == nil {
		err = conn.Close()
	}
	return err
}

func (d *ticketDatabase) open(ctx context.Context) (*sql.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, databaseConnectTimeout)
	defer cancel()
	d.dialer.startup = ctx
	conn, err := d.Conn(ctx)
	if d.dialer.stop != nil && !d.dialer.stop() && err == nil {
		err = ctx.Err()
	}
	d.dialer.startup, d.dialer.stop = nil, nil
	if err != nil && conn != nil {
		conn.Close()
	}
	var name x509.HostnameError
	var chain *tls.CertificateVerificationError
	var authority x509.UnknownAuthorityError
	switch {
	case err == nil:
		return conn, nil
	case errors.As(err, &name):
		return nil, errors.New("the server's certificate is not valid for the host in the DSN")
	case errors.As(err, &chain), errors.As(err, &authority):
		return nil, errors.New("The server's certificate could not be verified. Pass the provider's CA bundle with --db-ca-file.")
	case errors.Is(err, pq.ErrSSLNotSupported), errors.Is(err, mysql.ErrNoTLS):
		return nil, errors.New("the database server does not offer TLS, and kai ticket reaches a remote server only over verified TLS")
	}
	return nil, errors.New("cannot connect to the database. Check the DSN and access (" + introspect.ErrorCode(err) + ")")
}

func readCAFile(name string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	if info, err := os.Stat(name); err == nil && info.Mode().IsRegular() {
		if data, err := os.ReadFile(name); err == nil && pool.AppendCertsFromPEM(data) {
			return pool, nil
		}
	}
	return nil, usageError("--db-ca-file must be a regular file with at least one PEM certificate")
}
