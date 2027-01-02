package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

// planDocument is what kai init and kai meanings push will send and where it
// goes. It is complete before the first request, and no reply changes it. So a
// dry run and the live run on the same inputs have the same hash.
type planDocument struct {
	Schema      string          `json:"schema"`
	Destination planDestination `json:"destination"`
	Target      string          `json:"target"`    // create or a source ID
	Reads       []string        `json:"reads"`     // routes before the consent, each one once
	Envelopes   []planEnvelope  `json:"envelopes"` // in the order of the requests
	*planCounts
	SHA256 string `json:"sha256"`
}

// planDestination has no text of the path, which can hold a secret.
type planDestination struct {
	Origin     string `json:"origin"`
	PathSHA256 string `json:"pathSha256"`
}

// planEnvelope is one request with a body. Bytes and SHA256 are of the body
// without the members that Live names. The server issues those, so only a live
// run knows them.
type planEnvelope struct {
	Kind   string   `json:"kind"`
	Method string   `json:"method"`
	Route  string   `json:"route"`
	Bytes  int      `json:"bytes"`
	SHA256 string   `json:"sha256"`
	Live   []string `json:"live"`
}

// planCounts is what the bodies hold.
type planCounts struct {
	Tables          int `json:"tables"`
	Columns         int `json:"columns"`
	NativeEnumTypes int `json:"nativeEnumTypes"`
	Rows            int `json:"rows"`
	Credentials     int `json:"credentials"`
}

const (
	routeSources  = "GET /v1/akuma/sources"
	routePolicy   = "GET /v1/akuma/sources/{id}/tenant-policy"
	routeContract = "GET /v1/akuma/sources/{id}/reporting-contract"
)

func envelope(kind, method, route string, body []byte, live ...string) planEnvelope {
	if live == nil {
		live = []string{}
	}
	return planEnvelope{Kind: kind, Method: method, Route: route, Bytes: len(body), SHA256: sha256Hex(body), Live: live}
}

// seal sets the approval hash. base is the whole base URL of the run, so the
// hash also binds the path that the document does not show.
func (p *planDocument) seal(base string) error {
	origin, path, err := config.TicketEndpoint(base)
	if err != nil {
		return err
	}
	p.Destination = planDestination{origin, config.TicketPathDigest(path)}
	p.SHA256 = ""
	data, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(append([]byte(origin+path+"\n"), data...))
	p.SHA256 = hex.EncodeToString(sum[:])
	return nil
}

// text is the document as a dry run prints it.
func (p *planDocument) text() string {
	data, _ := json.MarshalIndent(p, "", "  ")
	return string(data) + "\n"
}

// uploads is one line about what leaves the machine, counted from the envelopes.
func (p *planDocument) uploads() string {
	if len(p.Envelopes) == 0 {
		return "Uploads: nothing."
	}
	line := "Uploads: "
	for i, e := range p.Envelopes {
		if i > 0 {
			line += " and "
		}
		switch e.Kind {
		case egress.Schema:
			line += fmt.Sprintf("schema metadata (%s, %s, %s bytes)", counted(p.Tables, "table"), counted(p.Columns, "column"), thousands(e.Bytes))
		case egress.Policy:
			line += fmt.Sprintf("tenant policy (%s bytes)", thousands(e.Bytes))
		default:
			line += fmt.Sprintf("reporting contract (%s bytes)", thousands(e.Bytes))
		}
	}
	line += ". 0 rows, 0 credentials."
	if p.planCounts != nil && p.NativeEnumTypes > 0 {
		line += fmt.Sprintf("\nIncludes %d native enum or set type definitions with their member lists.", p.NativeEnumTypes)
	}
	return line
}

func counted(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return thousands(n) + " " + noun
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// expected refuses a plan that is not the one of --expect-sha256.
func (p *planDocument) expected(hash string) error {
	if hash == "" || hash == p.SHA256 {
		return nil
	}
	return ticketFailure(exitDeclined, "this plan has the SHA-256 %s, and --expect-sha256 is %s. Nothing was sent. Look at the new plan with --dry-run", p.SHA256, hash)
}
