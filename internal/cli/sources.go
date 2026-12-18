package cli

import (
	"errors"
	"os"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/output"
	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func (c *command) readSecretLine(terminalError usageError) (string, error) {
	if file, ok := c.in.(*os.File); ok {
		info, err := file.Stat()
		if err != nil {
			return "", err
		}
		if info.Mode()&os.ModeCharDevice != 0 {
			return "", terminalError
		}
	}
	return c.readLine()
}

func (c *command) auth(args []string) (any, error) {
	var stdin bool
	if c.name == "auth login" {
		c.flags.BoolVar(&stdin, "api-key-stdin", false, "read one API key from a pipe or redirected file")
	}
	if err := c.parse(args, 0); err != nil {
		return nil, err
	}
	switch c.name {
	case "auth login":
		if stdin {
			if c.has("api-key") {
				return nil, usageError("choose --api-key or --api-key-stdin")
			}
			key, err := c.readSecretLine("refusing to read an API key from a terminal where it could be echoed. Pipe the key to 'kai auth login --api-key-stdin' or redirect a file")
			if err != nil {
				return nil, err
			}
			if key == "" {
				return nil, usageError("empty API key on stdin")
			}
			c.settings.APIKey = key
		} else if !c.has("api-key") {
			c.settings.APIKey = os.Getenv("KAIZEN_API_KEY")
		}
		c.settings.APIKey = strings.TrimSpace(c.settings.APIKey)
		if c.settings.APIKey == "" {
			return nil, usageError("provide --api-key-stdin or KAIZEN_API_KEY")
		}
		c.diag.Secrets = append(c.diag.Secrets, c.settings.APIKey)
		return "Saved profile " + c.profile, c.cfg.Login(c.ctx, c.profile, c.settings)
	case "auth logout":
		err := c.cfg.Logout(c.ctx, c.profile)
		if errors.Is(err, config.ErrProfileNotFound) {
			return "No saved credentials for " + c.profile, nil
		}
		return "Removed saved credentials for " + c.profile, err
	default:
		// NewClient falls back to KAIZEN_API_KEY even with an empty key.
		// Clear it explicitly before the unauthenticated reachability check.
		c.client.SetAPIKey("")
		health, err := c.client.Health(c.ctx)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"profile":               c.profile,
			"baseUrl":               c.settings.BaseURL,
			"keyConfigured":         c.settings.APIKey != "",
			"keyPrefix":             output.KeyPrefix(c.settings.APIKey),
			"apiReachable":          true,
			"health":                health,
			"authenticationChecked": false,
		}, nil
	}
}

func validDialect(d string) bool {
	return kaizen.SQLDialect(d) == kaizen.DialectPostgres || kaizen.SQLDialect(d) == kaizen.DialectMySQL
}

func (c *command) sources(args []string) (any, error) {
	var name, dialect, env string
	var stdin bool
	n := 0
	switch c.name {
	case "sources create":
		c.flags.StringVar(&name, "name", "", "source name")
		c.flags.StringVar(&dialect, "dialect", "", "postgres or mysql")
		c.flags.StringVar(&env, "dsn-env", "", "environment variable holding the DSN")
		c.flags.BoolVar(&stdin, "dsn-stdin", false, "read one DSN from a pipe or redirected file")
	case "sources sync", "sources delete":
		n = 1
	}
	if err := c.parse(args, n); err != nil {
		return nil, err
	}
	a := c.client.Akuma
	switch c.name {
	case "sources list":
		list, err := a.ListSources(c.ctx)
		if err != nil {
			return nil, err
		}
		for i := range list.Sources {
			list.Sources[i].LastError = c.diag.Redact(list.Sources[i].LastError)
		}
		return list, nil
	case "sources sample":
		return c.sourceResult(a.CreateSampleSource(c.ctx))
	case "sources sync":
		return c.sourceResult(a.SyncSource(c.ctx, c.args[0]))
	case "sources delete":
		return c.sourceResult(a.DeleteSource(c.ctx, c.args[0]))
	}
	if name == "" || !validDialect(dialect) || (env != "") == stdin {
		return nil, usageError("sources create requires --name, --dialect postgres|mysql, and exactly one of --dsn-env or --dsn-stdin")
	}
	var dsn string
	if stdin {
		var err error
		dsn, err = c.readSecretLine("refusing to read a DSN from a terminal where it could be echoed. Pipe the DSN to 'kai sources create --dsn-stdin' or redirect a file")
		if err != nil {
			return nil, err
		}
	} else {
		dsn = strings.TrimSpace(os.Getenv(env))
	}
	if dsn == "" {
		return nil, errors.New("DSN input is empty or unset")
	}
	c.diag.Secrets = append(c.diag.Secrets, dsn)
	return c.sourceResult(a.CreateSource(c.ctx, &kaizen.AkumaCreateSourceRequest{
		Name: name, Dialect: kaizen.SQLDialect(dialect), ConnectionString: dsn,
	}))
}

func (c *command) sourceResult(r *kaizen.AkumaSourceMutationResponse, err error) (any, error) {
	if err != nil {
		return nil, err
	}
	if r.Source != nil {
		r.Source.LastError = c.diag.Redact(r.Source.LastError)
	}
	return r, nil
}
