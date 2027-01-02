package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const ledgerFile = "egress.jsonl"

// attempt is the line of a request body that is about to be offered.
type attempt struct {
	Event     string `json:"event"`
	ID        string `json:"id"`
	Time      string `json:"time"`
	Command   string `json:"command"`
	Method    string `json:"method"`
	Route     string `json:"route"`
	Kind      string `json:"kind"`
	BodyBytes int64  `json:"bodyBytes"`
	SHA256    string `json:"sha256,omitempty"`
}

// outcome is the line of an attempt that ended. An attempt without one has an
// unknown delivery.
type outcome struct {
	Event    string `json:"event"`
	ID       string `json:"id"`
	Status   int    `json:"status"`
	Delivery string `json:"delivery"`
}

// Ledger is egress.jsonl in a directory. Several processes can append to it: a
// line is one write to a file that is open for appending.
type Ledger struct {
	dir string

	mu   sync.Mutex
	file *os.File
	err  error // of the first line that could not be written. Nothing is sent after it
}

func NewLedger(dir string) *Ledger { return &Ledger{dir: dir} }

// Path is how kai names the file.
func (l *Ledger) Path() string { return filepath.ToSlash(filepath.Join(l.dir, ledgerFile)) }

// LedgerError is a ledger that kai cannot write.
type LedgerError struct{ text string }

func (e *LedgerError) Error() string { return e.text }

func (l *Ledger) failed(what string, err error) error {
	var path *fs.PathError
	if errors.As(err, &path) {
		err = path.Err
	}
	return &LedgerError{fmt.Sprintf("cannot %s the ledger %s: %v", what, l.Path(), err)}
}

// Open makes the ledger ready. A command that will send a body calls it first,
// and sends nothing when it fails.
func (l *Ledger) Open() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.open()
}

func (l *Ledger) open() error {
	if l.err != nil || l.file != nil {
		return l.err
	}
	f, err := openAppend(l.dir)
	if err != nil {
		return l.failed("open", err)
	}
	l.file = f
	return nil
}

func openAppend(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return nil, errors.Join(err, errors.New("its directory is not a directory, or is a symbolic link"))
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if info, err := root.Lstat(ledgerFile); err == nil && !info.Mode().IsRegular() {
		return nil, errors.New("it is not a regular file")
	}
	f, err := root.OpenFile(ledgerFile, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	// A process that was killed can have left a part of a line.
	info, err := f.Stat()
	last := []byte{'\n'}
	if err == nil && info.Size() > 0 {
		_, err = f.ReadAt(last, info.Size()-1)
	}
	if err == nil && last[0] != '\n' {
		_, err = f.Write([]byte{'\n'})
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// Close ends one run of a command. The next one opens the file again.
func (l *Ledger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		l.file.Close()
	}
	l.file, l.err = nil, nil
}

func (l *Ledger) stopped() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.err
}

func (l *Ledger) attempt(line attempt) error {
	line.Time = time.Now().UTC().Format(time.RFC3339)
	return l.append(line)
}

func (l *Ledger) outcome(line outcome) error { return l.append(line) }

func (l *Ledger) append(line any) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.open(); err != nil {
		return err
	}
	data, err := json.Marshal(line)
	if err == nil {
		_, err = l.file.Write(append(data, '\n'))
	}
	if err == nil {
		err = l.file.Sync()
	}
	if err != nil {
		l.err = l.failed("append to", err)
	}
	return l.err
}

var routeWord = regexp.MustCompile(`^[a-z][a-z-]*$`)

// route is the template of a path, without the ID in it and without the path of
// the base URL, which can hold a secret.
func route(path string) string {
	const api = "/v1/akuma/"
	at := strings.LastIndex(path, api)
	if at < 0 {
		return "other"
	}
	words := strings.Split(path[at+len(api):], "/")
	for i, word := range words {
		if i == 1 && words[0] == "sources" {
			words[i] = "{id}"
		} else if !routeWord.MatchString(word) {
			return "other"
		}
	}
	return api + strings.Join(words, "/")
}

var kinds = []string{Schema, Policy, Contract, ContractValidate, Mint, Ask, Verify}

// Total is what the ledger has of one kind.
type Total struct {
	Kind              string
	Attempts, Unknown int
	Bytes             int64
	SHA256            []string // in the order of the file
}

// Totals reads the ledger. skipped counts the lines that are not a whole line of
// kai. An error that is fs.ErrNotExist means that there is no ledger.
func (l *Ledger) Totals() (totals []Total, skipped int, err error) {
	data, err := os.ReadFile(filepath.Join(l.dir, ledgerFile))
	if err != nil {
		return nil, 0, err
	}
	type entry struct {
		attempt
		Status   int    `json:"status"`
		Delivery string `json:"delivery"`
	}
	byKind := make(map[string]*Total)
	attempts := make(map[string]string) // the kind of each ID
	replied := make(map[string]bool)
	for _, kind := range kinds {
		byKind[kind] = &Total{Kind: kind}
	}
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" {
			continue
		}
		var e entry
		total := (*Total)(nil)
		if json.Unmarshal([]byte(line), &e) == nil {
			total = byKind[e.Kind]
		}
		switch {
		case e.Event == "attempt" && total != nil && e.ID != "" && e.BodyBytes > 0 && attempts[e.ID] == "":
			attempts[e.ID] = e.Kind
			total.Attempts++
			total.Bytes += e.BodyBytes
			if e.SHA256 != "" {
				total.SHA256 = append(total.SHA256, e.SHA256)
			}
		case e.Event == "outcome" && attempts[e.ID] != "":
			if e.Delivery == Replied {
				replied[e.ID] = true
			}
		default:
			skipped++
		}
	}
	for id, kind := range attempts {
		if !replied[id] {
			byKind[kind].Unknown++
		}
	}
	for _, kind := range kinds {
		if byKind[kind].Attempts > 0 {
			totals = append(totals, *byKind[kind])
		}
	}
	return totals, skipped, nil
}
