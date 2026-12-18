package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"

	"github.com/kaizen-ai-systems/kai-cli/internal/cli"
)

// Version may be set at build time with -ldflags "-X main.Version=...".
var Version = "dev"

func buildVersion(version string, info *debug.BuildInfo) string {
	if version == "dev" && info != nil && info.Main.Version != "" && info.Main.Version != "(devel)" {
		return info.Main.Version
	}
	return version
}

// The SDK creates its own http.Client with a nil Transport and no
// CheckRedirect hook. Reject redirects before that client can replay a
// credential or request body. Install once at CLI startup, before any I/O.
type noRedirects struct{ http.RoundTripper }

func (t noRedirects) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.RoundTripper.RoundTrip(req)
	if err == nil && resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if resp.Body != nil {
			resp.Body.Close()
		}
		return nil, errors.New("redirects are not allowed")
	}
	return resp, err
}

func main() {
	http.DefaultTransport = noRedirects{http.DefaultTransport}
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
