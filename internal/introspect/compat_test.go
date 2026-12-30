package introspect

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
)

type tenantTypeRow struct {
	Dialect, ColumnType, ValueType string
	Supported                      bool
}

func tenantTypeRows(t *testing.T) []tenantTypeRow {
	t.Helper()
	data, err := os.ReadFile("testdata/tenant_types.json")
	if err != nil {
		t.Fatal(err)
	}
	var rows []tenantTypeRow
	if err := json.Unmarshal(data, &rows); err != nil || len(rows) == 0 {
		t.Fatal("no rows", err)
	}
	return rows
}

// akuma/sqlrefs/kai_ticket_vectors_test.go in the platform repository checks
// the same rows against the rule of the prover.
func TestTenantTypeVectors(t *testing.T) {
	for _, row := range tenantTypeRows(t) {
		if got := slices.Contains(TenantTypes(row.Dialect, row.ColumnType), row.ValueType); got != row.Supported {
			t.Errorf("%s %s for %s: %t, want %t", row.Dialect, row.ColumnType, row.ValueType, got, row.Supported)
		}
	}
}
