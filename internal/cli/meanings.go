package cli

import (
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/sdk-go/kaizen"
)

func (c *command) meanings(args []string) (any, error) {
	f := c.flags
	var table, verification, key string
	var version int
	n := 1
	switch c.name {
	case "meanings check":
		return c.check(args)
	case "meanings draft":
		return c.draftMeanings(args)
	case "meanings push":
		return c.pushMeanings(args)
	case "meanings pull":
		return c.pullMeanings(args)
	case "meanings suggest":
		f.StringVar(&table, "table", "", "filter discovery by table or schema.table. With --column: the schema.table of the column")
		column := f.String("column", "", "add the codes of this column to the meanings file. Takes no SOURCE and makes no request")
		file := f.String("file", meaningsFilename, "with --column: the meanings file")
		write := f.Bool("write", false, "with --column: change the file. Without it kai prints a diff")
		r := c.codeReader()
		if err := c.parseArgs(args, -1); err != nil {
			return nil, err
		}
		if c.has("column") {
			if len(c.args) != 0 {
				return nil, usageError("kai meanings suggest --column works on a local file and takes no source ID")
			}
			return c.suggestColumn(r, table, *column, *file, *write)
		}
		for _, name := range []string{"file", "write", "exact", "dialect", "tenant-col", "db-env", "db-ca-file", "db-plaintext-host"} {
			if c.has(name) {
				return nil, usageError("--" + name + " needs --column")
			}
		}
		args, c.args = append([]string{"--"}, c.args...), nil // the flags are read
	case "meanings confirm":
		f.StringVar(&verification, "verification-id", "", "verification ID from check")
		f.StringVar(&key, "idempotency-key", "", "UUIDv4 to reuse when retrying")
		f.IntVar(&version, "expected-version", -1, "expected active version from check")
	case "meanings revoke":
		n = 2
		f.IntVar(&version, "expected-version", 0, "active version to revoke")
	}
	if err := c.parse(args, n); err != nil {
		return nil, err
	}
	id := c.args[0]
	a := c.client.Akuma
	switch c.name {
	case "meanings list":
		return a.ListConfirmedDecodes(c.ctx, id)
	case "meanings suggest":
		// Discovery has no table-only request. Filter the SDK-validated candidates.
		r, err := a.SuggestConfirmedDecodes(c.ctx, id, nil)
		if err != nil || table == "" {
			return r, err
		}
		remove := func(schema, name string) bool { return table != name && table != schema+"."+name }
		r.LookupCandidates = slices.DeleteFunc(r.LookupCandidates, func(v kaizen.AkumaSuggestedLookupCandidate) bool { return remove(v.SourceSchema, v.SourceTable) })
		r.InlineCandidates = slices.DeleteFunc(r.InlineCandidates, func(v kaizen.AkumaSuggestedInlineCandidate) bool { return remove(v.SourceSchema, v.SourceTable) })
		return r, nil
	case "meanings revoke":
		if version < 1 {
			return nil, usageError("revoke requires --expected-version >= 1")
		}
		return a.RevokeConfirmedDecode(c.ctx, id, c.args[1], &kaizen.AkumaRevokeConfirmedDecodeRequest{ExpectedActiveVersion: version})
	}
	if verification == "" || version < 0 {
		return nil, usageError("confirm requires --verification-id and --expected-version >= 0")
	}
	key, err := idempotencyKey(key)
	if err != nil {
		return nil, err
	}
	return a.ConfirmConfirmedDecode(c.ctx, id, &kaizen.AkumaConfirmConfirmedDecodeRequest{
		VerificationID: verification, ExpectedActiveVersion: version, IdempotencyKey: key,
	})
}

func (c *command) check(args []string) (any, error) {
	f := c.flags
	lookup := f.String("lookup-file", "", "lookup check request JSON")
	inline := f.String("inline-file", "", "inline check request JSON")
	var req kaizen.AkumaCheckConfirmedDecodeRequest
	f.StringVar(&req.SourceSchema, "source-schema", "", "source schema")
	f.StringVar(&req.SourceTable, "source-table", "", "source table")
	f.StringVar(&req.SourceColumn, "source-column", "", "source column")
	f.StringVar(&req.LookupSchema, "lookup-schema", "", "lookup schema")
	f.StringVar(&req.LookupTable, "lookup-table", "", "lookup table")
	f.StringVar(&req.CodeColumn, "code-column", "", "lookup code column")
	f.StringVar(&req.LabelColumn, "label-column", "", "lookup label column")
	f.StringVar(&req.ScopeColumn, "scope-column", "", "lookup scope column")
	scope := f.String("category-or-scope", "", "lookup category or scope")
	f.Func("pair", "inline CODE=MEANING (repeatable)", func(s string) error {
		code, label, ok := strings.Cut(s, "=")
		if !ok || strings.TrimSpace(code) == "" || strings.TrimSpace(label) == "" {
			return usageError("expected CODE=MEANING")
		}
		if req.CodeToMeaning == nil {
			req.CodeToMeaning = make(map[string]string)
		}
		if _, exists := req.CodeToMeaning[code]; exists {
			return usageError("duplicate code")
		}
		req.CodeToMeaning[code] = label
		req.Kind = "inline_dictionary"
		return nil
	})
	if err := c.parse(args, 1); err != nil {
		return nil, err
	}
	if *scope != "" {
		req.CategoryOrScope = scope
	}
	if *lookup != "" || *inline != "" {
		if (*lookup != "" && *inline != "") || req.SourceSchema != "" || req.SourceTable != "" || req.SourceColumn != "" ||
			req.LookupSchema != "" || req.LookupTable != "" || req.CodeColumn != "" || req.LabelColumn != "" || req.ScopeColumn != "" || req.CategoryOrScope != nil || req.CodeToMeaning != nil {
			return nil, usageError("choose one check file or specify the binding with flags")
		}
		path, kind := *lookup, "lookup_table"
		nullable := []string{"categoryOrScope"}
		var forbidden []string
		if *inline != "" {
			path, kind = *inline, "inline_dictionary"
			nullable = nil
			// Check field presence before the SDK's string fields lose
			// the distinction between omitted and explicitly empty.
			forbidden = []string{"lookupschema", "lookuptable", "codecolumn", "labelcolumn", "scopecolumn", "categoryorscope"}
		}
		if err := readJSON(path, &req, nullable, forbidden); err != nil {
			return nil, err
		}
		if req.Kind != "" && req.Kind != kind {
			return nil, usageError("file kind does not match the selected check")
		}
		req.Kind = kind
	}
	return c.client.Akuma.CheckConfirmedDecode(c.ctx, c.args[0], &req)
}
