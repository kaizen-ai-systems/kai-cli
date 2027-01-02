package scan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/strictjson"
)

const unavailable = "The Kaizen API could not complete the scan. Nothing is claimed about these tables."

// The codes of a request that was not accepted for its form.
var notAccepted = map[int]string{405: "try_method_not_allowed", 408: "try_body_timeout", 413: "try_body_too_large", 415: "try_content_type"}

// problemPath has the places of a request, each with the indexes that maxTables and the
// other bounds allow. The empty path is the request itself. problemCode has the codes
// that the API documents for a 400.
var (
	problemPath = regexp.MustCompile(`^(/(schemaVersion|dialect|tenantColumn|tenantValueType|tables(/` + index100 + `(/(name` +
		`|columns(/` + index64 + `(/(name|class))?)?` +
		`|primaryKey(/` + index16 + `)?` +
		`|foreignKeys(/` + index32 + `(/(refTable|(columns|refColumns)(/` + index16 + `)?))?)?))?)?))?$`)
	problemCode = regexp.MustCompile(`^(syntax|too_deep|wrong_type|unknown_member|duplicate_member|missing_member|too_few|too_many|value|duplicate|tenant_class|missing_tenant_column|too_many_columns|too_many_foreign_keys|wrong_length|unknown_table|unknown_column)$`)
	wholeNumber = regexp.MustCompile(`^[1-9][0-9]{0,3}$`)
)

const (
	index16  = `([0-9]|1[0-5])`
	index32  = `([0-9]|[12][0-9]|3[01])`
	index64  = `([0-9]|[1-5][0-9]|6[0-3])`
	index100 = `([0-9]|[1-9][0-9])`
)

// Refused says what an answer other than a report means. The sentence depends on
// the status and a closed code. No other text of the answer is in it.
func Refused(status int, retryAfter string, body []byte) (code, sentence string) {
	var reply struct {
		Error    string    `json:"error"`
		Code     string    `json:"code"`
		Problems []Problem `json:"problems,omitempty"`
	}
	// A longer body was cut, so it is no whole answer, whatever its beginning says.
	// exact refuses a member that is unknown, missing or spelled in another case.
	if len(body) <= MaxAnswerBytes && strictjson.Check(body, nil, nil) && json.Unmarshal(body, &reply) == nil && exact(reply, body) && reply.Error != "" && (reply.Problems != nil) == (status == 400) {
		switch {
		case status == 400 && reply.Code == "try_request_invalid":
			if lines, ok := problemLines(reply.Problems); ok {
				return reply.Code, "The Kaizen API refused the scan request.\n" + lines + "Nothing is claimed about these tables."
			}
		case notAccepted[status] != "" && reply.Code == notAccepted[status]:
			return reply.Code, "The Kaizen API did not accept the scan request (" + reply.Code + ")."
		case status == 429 && reply.Code == "try_rate_limited":
			return reply.Code, strings.TrimSpace("Too many scans from this network address. " + again(retryAfter))
		case status == 429 && reply.Code == "try_already_running":
			return reply.Code, "Another scan from this network address is still running."
		case status == 503 && reply.Code == "try_overloaded":
			return reply.Code, "The scan service is at capacity. Try again in a moment."
		case status == 503 && reply.Code == "try_unavailable":
			return reply.Code, unavailable
		}
	}
	return "not_a_scan_service", fmt.Sprintf("This API did not answer as a scan service (HTTP %d).", status)
}

func problemLines(problems []Problem) (string, bool) {
	var b strings.Builder
	for _, p := range problems {
		if !problemPath.MatchString(p.Path) || !problemCode.MatchString(p.Code) {
			return "", false
		}
		if p.Path == "" {
			p.Path = "the request"
		}
		fmt.Fprintf(&b, "  %s: %s\n", p.Path, p.Code)
	}
	return b.String(), len(problems) > 0 && len(problems) <= maxProblems
}

func again(retryAfter string) string {
	n, _ := strconv.Atoi(retryAfter)
	if !wholeNumber.MatchString(retryAfter) || n > 3600 {
		return ""
	}
	return "Try again in " + count(n, "second", "seconds") + "."
}
