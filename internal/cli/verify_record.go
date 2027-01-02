package cli

import (
	"encoding/json"
	"regexp"
	"slices"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

// verifyRecordFile is what the last run of kai verify leaves. kai verify, which
// needs the next SDK, writes it. kai pilot shows it only when the whole of it is
// plausible and it belongs to the saved setup and to the suite on disk.
const verifyRecordFile = ".kai/verify-last.json"

const verifyRecordSchema = "kaizen.verify_record/v1"

type verifyRecord struct {
	Schema         string       `json:"schema"`
	FinishedAt     string       `json:"finishedAt"`
	KaiVersion     string       `json:"kaiVersion"`
	APIOrigin      string       `json:"apiOrigin"`
	APIPathSHA256  string       `json:"apiPathSha256"`
	SourceID       string       `json:"sourceId"`
	SuiteSHA256    string       `json:"suiteSha256"`
	PolicyRevision *int64       `json:"policyRevision"`
	SchemaRevision *int64       `json:"schemaRevisionAtPreflight"`
	Result         string       `json:"result"`
	Counts         verifyCounts `json:"counts"`
}

type verifyCounts struct {
	Cases       int `json:"cases"`
	Controls    int `json:"controls"`
	Verified    int `json:"verified"`
	NotVerified int `json:"notVerified"`
	Unresolved  int `json:"unresolved"`
	Unexpected  int `json:"unexpected"`
}

var kaiVersion = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)

// readVerifyRecord takes a record with exactly the members of the schema, or
// returns nil.
func readVerifyRecord(data []byte) *verifyRecord {
	exactly := func(data []byte, names ...string) map[string]json.RawMessage {
		members, ok := exactMembers(data, names...)
		if !ok || len(members) != len(names) || slices.ContainsFunc(names, func(name string) bool { return members[name] == nil }) {
			return nil
		}
		return members
	}
	members := exactly(data, "schema", "finishedAt", "kaiVersion", "apiOrigin", "apiPathSha256", "sourceId", "suiteSha256", "policyRevision", "schemaRevisionAtPreflight", "result", "counts")
	r := &verifyRecord{}
	if !strictjson.Check(data, []string{"policyRevision", "schemaRevisionAtPreflight"}, nil) || members == nil ||
		exactly(members["counts"], "cases", "controls", "verified", "notVerified", "unresolved", "unexpected") == nil || json.Unmarshal(data, r) != nil {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, r.FinishedAt); err != nil || r.Schema != verifyRecordSchema || !kaiVersion.MatchString(r.KaiVersion) {
		return nil
	}
	return r
}

// plausible reports whether a run of a suite with these numbers of entries can have
// left the result with its counts.
func (r *verifyRecord) plausible(cases, controls int) bool {
	c := r.Counts
	outcomes := []int{c.Verified, c.NotVerified, c.Unresolved, c.Unexpected}
	if c.Cases != cases || c.Controls != controls || slices.Min(outcomes) < 0 {
		return false
	}
	switch r.Result {
	case "config_error", "interrupted":
		return slices.Max(outcomes) == 0 && (r.Result == "config_error" || r.PolicyRevision == nil && r.SchemaRevision == nil)
	case "passed":
		if c.Unresolved != 0 || c.Unexpected != 0 || c.Verified != controls || c.NotVerified != cases {
			return false
		}
	case "failed":
		if c.Unexpected == 0 {
			return false
		}
	case "unresolved":
		if c.Unexpected != 0 || c.Unresolved == 0 {
			return false
		}
	default:
		return false
	}
	if c.Verified+c.NotVerified+c.Unresolved != cases+controls || c.Unexpected > cases+controls {
		return false
	}
	// Some split of the unexpected outcomes has to explain the counts: a of them are
	// cases that were verified, and the others are controls that were not.
	for a := 0; a <= c.Unexpected; a++ {
		other := c.Unexpected - a
		goodControls, goodCases := c.Verified-a, c.NotVerified-other
		if goodControls >= 0 && goodCases >= 0 && cases-a-goodCases >= 0 && controls-other-goodControls >= 0 {
			return true
		}
	}
	return false
}

// of reports whether the record is about the source and the policy of the setup and
// about the suite with this digest.
func (r *verifyRecord) of(s config.TicketSetup, suiteSHA256 string) bool {
	return r.APIOrigin == s.APIOrigin && r.APIPathSHA256 == s.APIPathSHA256 && r.SourceID == s.SourceID && r.SuiteSHA256 == suiteSHA256 &&
		r.PolicyRevision != nil && *r.PolicyRevision == s.PolicyRevision
}
