package cli

import (
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/config"
	"github.com/kaizen-ai-systems/kai-cli/internal/scan"
	egress "github.com/kaizen-ai-systems/kai-cli/internal/transport"
)

// kai pilot writes a file for the security review of a pilot: a fixed text and the
// facts of this directory.
//
// Invariants:
//
//	G1  It makes no request and opens no connection. It needs no key.
//	G2  The numbers are those of the ledger, and the text says what the ledger does
//	    not hold. An attempt without a reply is never called delivered.
//	G3  A verification is shown only when its record is valid and bound to the saved
//	    setup and to the suite on disk. Otherwise one fixed sentence stands there.
//	G4  The part about compliance is fixed text of the template.

const pilotHelp = `Usage: kai pilot [flags]

Writes security-review.md, a file for the people who review Kaizen before a pilot: where your data goes, what kai has sent from this directory, what the SDK runner enforces, the last verification of tenant isolation, and the compliance status.

kai pilot makes no request and opens no database. It reads ` + config.TicketFilename + ` and .kai/egress.jsonl, which kai init or kai ticket have written, and .kai/verify-last.json when there is one.
Read the file before you pass it on. It names your API origin, your source ID and your tenant column.

kai pilot does not replace a file. When security-review.md, or the file of --out, exists, it stops with exit 2 and leaves that file as it is. With --force it replaces the whole file, with everything that was added to it by hand.

Exit codes:
  0  the file was written
  1  the file could not be written
  2  a flag is not valid, the file exists and --force is missing, or the saved setup or the ledger is missing

Flags:`

//go:embed security_review.md
var securityReview string

const noEvidence = "Isolation evidence: not available. The last verification is missing, invalid, did not finish, or was for another source, suite or policy revision. Run kai verify."

func (c *command) pilot(args []string) (any, error) {
	out := c.flags.String("out", "security-review.md", "file to write")
	force := c.flags.Bool("force", false, "replace the file of --out when it exists. Without it, kai pilot stops with exit 2")
	suite := c.flags.String("suite", ".kai/tenant-tests.json", "suite of kai scan that the last verification ran")
	if err := c.parseArgs(args, 0); err != nil {
		return nil, err
	}
	exists := usageError(*out + " exists. Name another file with --out, or replace it with --force")
	_, err := os.Lstat(*out)
	replace := err == nil
	if replace && !*force {
		return nil, exists
	}
	setup, err := config.LoadTicket(config.TicketFilename)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, usageError("kai pilot needs the saved setup " + config.TicketFilename + ". Run kai init first")
	} else if err != nil {
		return nil, err
	}
	totals, skipped, err := Ledger.Totals()
	if errors.Is(err, fs.ErrNotExist) {
		return nil, usageError("kai pilot needs the ledger " + Ledger.Path() + ", which has what kai sent from this directory. Run it where you ran kai init")
	} else if err != nil {
		return nil, usageError("cannot read " + Ledger.Path() + ": " + cause(err))
	}
	record := lastVerification(setup.TicketSetup, *suite)

	tables := fmt.Sprintf("Tenants can query %s, and %d of them are shared by all tenants.", counted(len(setup.Tables), "table"), len(setup.SharedTables))
	text := strings.NewReplacer(
		"{{version}}", c.build, "{{date}}", time.Now().UTC().Format("2006-01-02"),
		"{{origin}}", setup.APIOrigin, "{{source}}", setup.SourceID, "{{revision}}", fmt.Sprint(setup.PolicyRevision),
		"{{tables}}", tables, "{{column}}", setup.TenantCol, "{{ledger}}", Ledger.Path(),
		"{{totals}}", sentTable(totals, skipped), "{{evidence}}", evidence(record),
	).Replace(securityReview)
	if replace {
		err = replaceFile(*out, []byte(text))
	} else {
		err = writeNew(*out, []byte(text))
	}
	if err != nil {
		return nil, fmt.Errorf("cannot write %s: %w", *out, err)
	}

	type total struct {
		Kind      string `json:"kind"`
		Attempts  int    `json:"attempts"`
		BodyBytes int64  `json:"bodyBytes"`
		Unknown   int    `json:"unknownDeliveries"`
	}
	sent := []total{}
	for _, t := range totals {
		sent = append(sent, total{t.Kind, t.Attempts, t.Bytes, t.Unknown})
	}
	result := "not_available"
	if record != nil {
		result = record.Result
	}
	return &ticketResult{
		text: fmt.Sprintf("Wrote %s. Read it before you pass it on. Nothing was sent.\n", *out),
		body: map[string]any{"status": "written", "file": *out, "sent": sent, "isolationEvidence": result},
	}, nil
}

// sentTable is what the ledger has of each kind, and then the digests.
func sentTable(totals []egress.Total, skipped int) string {
	var b, digests strings.Builder
	if len(totals) == 0 {
		b.WriteString("The ledger has no request body.\n")
	} else {
		b.WriteString("| Kind | Attempts | Body bytes offered | Attempts with an unknown delivery |\n| --- | --- | --- | --- |\n")
	}
	for _, t := range totals {
		fmt.Fprintf(&b, "| `%s` | %d | %d | %d |\n", t.Kind, t.Attempts, t.Bytes, t.Unknown)
		for _, digest := range t.SHA256 {
			if !planHash.MatchString(digest) { // the ledger is a file that anyone can edit
				digest = "not a digest"
			}
			fmt.Fprintf(&digests, "- `%s`: `%s`\n", t.Kind, digest)
		}
	}
	if digests.Len() > 0 {
		b.WriteString("\nSHA-256 of each body, in the order of the attempts:\n\n" + digests.String())
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "\nkai could not read %s of the ledger, so the numbers can be too low.\n", counted(skipped, "line"))
	}
	return strings.TrimSuffix(b.String(), "\n")
}

// lastVerification is the record of the last verification, or nil when it is not
// evidence for the setup and the suite.
func lastVerification(setup config.TicketSetup, suitePath string) *verifyRecord {
	data, err := os.ReadFile(verifyRecordFile)
	if err != nil {
		return nil
	}
	suiteData, err := os.ReadFile(suitePath)
	if err != nil {
		return nil
	}
	suite, err := scan.ReadSuite(suiteData)
	if err != nil || !suite.Runnable {
		return nil
	}
	record := readVerifyRecord(data)
	if record == nil || !record.plausible(len(suite.Cases), len(suite.Controls)) || !record.of(setup, sha256Hex(suiteData)) {
		return nil
	}
	return record
}

func evidence(r *verifyRecord) string {
	if r == nil {
		return noEvidence
	}
	meaning := map[string]string{
		"passed":       "Every case of an escape was refused, and every control was verified.",
		"failed":       "At least one outcome was not the expected one.",
		"unresolved":   "No outcome was unexpected, and at least one has no answer.",
		"config_error": "The run stopped before its first case, so it shows nothing about isolation.",
	}[r.Result]
	c := r.Counts
	return fmt.Sprintf(`The last run of kai verify, as recorded: **%s**, on %s with kai %s. %s

| Cases | Controls | Verified | Not verified | Unresolved | Unexpected |
| --- | --- | --- | --- | --- | --- |
| %d | %d | %d | %d | %d | %d |

A case is SQL that reaches for the rows of another tenant, and the API has to refuse it. A control is SQL that stays inside its tenant, and the API has to verify it.

The record names the source and the policy revision of the saved setup, and the suite with the SHA-256 `+"`%s`"+`. kai pilot is offline, so it compared the record with the saved setup and not with the live source.`,
		r.Result, r.FinishedAt, r.KaiVersion, meaning, c.Cases, c.Controls, c.Verified, c.NotVerified, c.Unresolved, c.Unexpected, r.SuiteSHA256)
}
