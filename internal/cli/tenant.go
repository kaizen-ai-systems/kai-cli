package cli

import (
	"unicode/utf8"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func (c *command) tenant(args []string) (any, error) {
	f := c.flags
	var path, value, schema, window, scope string
	var ttl, limit int
	switch c.name {
	case "tenant-policy set":
		f.StringVar(&path, "file", "", "tenant policy JSON file")
	case "mint-token":
		f.StringVar(&value, "tenant-value", "", "tenant column value")
		f.StringVar(&schema, "tenant-schema", "", "tenant schema")
		f.IntVar(&ttl, "ttl", 3600, "lifetime in seconds")
		f.Int("max-rows", 0, "unsupported for tenant tokens")
	case "unanswered":
		f.StringVar(&window, "window", "7d", "24h, 7d or 30d")
		f.StringVar(&scope, "scope", "all", "all, scoped or unscoped")
		f.IntVar(&limit, "limit", 50, "number of groups (1-100)")
	}
	if err := c.parse(args, 1); err != nil {
		return nil, err
	}
	id := c.args[0]
	a := c.client.Akuma
	switch c.name {
	case "tenant-policy get":
		return a.GetTenantPolicy(c.ctx, id)
	case "tenant-policy delete":
		return "Deleted tenant policy", a.DeleteTenantPolicy(c.ctx, id)
	case "tenant-policy set":
		if path == "" {
			return nil, usageError("tenant-policy set requires --file PATH")
		}
		var p kaizen.AkumaTenantPolicyInput
		nullable := []string{"tenantColumn", "tenantValueType", "rlsSessionSetting", "tenantSchemaPrefix"}
		if err := readJSON(path, &p, nullable, nil); err != nil {
			return nil, err
		}
		return a.UpsertTenantPolicy(c.ctx, id, &p)
	case "unanswered":
		return a.ListUnansweredQuestions(c.ctx, id, &kaizen.AkumaListUnansweredQuestionsRequest{Window: &window, Scope: &scope, Limit: &limit})
	}
	// The token API binds a tenant and lifetime only. Never mint a more
	// permissive credential than the caller asked for.
	if c.has("max-rows") {
		return nil, usageError("tenant tokens cannot enforce --max-rows")
	}
	if (value == "") == (schema == "") {
		return nil, usageError("choose exactly one of --tenant-value or --tenant-schema")
	}
	req := kaizen.AkumaTenantTokenRequest{TTLSeconds: &ttl}
	if value != "" {
		if !utf8.ValidString(value) {
			return nil, usageError("--tenant-value must be valid UTF-8")
		}
		req.TenantValue = &value
	} else {
		req.TenantSchema = &schema
	}
	return a.MintTenantToken(c.ctx, id, &req)
}
