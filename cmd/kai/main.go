package main

import (
	"context"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/kaizen-ai-systems/kai-cli/internal/cli"
	"github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

// Version may be set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func buildVersion(version string, info *debug.BuildInfo) string {
	if version == "dev" && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

func main() {
	// The SDK creates its own http.Client with a nil Transport and no
	// CheckRedirect hook. This transport rejects a redirect before that client can
	// replay a credential or a request body. Install it once, before any I/O.
	http.DefaultTransport = transport.New(http.DefaultTransport, cli.Ledger)
	// kai does not use the standard logger. net/http does: it writes the bytes
	// that a server sends out of turn to it, and so to stderr.
	log.SetOutput(io.Discard)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	// Restore normal SIGINT handling even if a synchronous file read blocks.
	context.AfterFunc(ctx, stop)
	info, _ := debug.ReadBuildInfo()
	code := cli.Run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, buildVersion(Version, info))
	if ctx.Err() != nil {
		code = 130
	}
	stop()
	os.Exit(code)
}
