package scan

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kaizen-ai-systems/kai-cli/internal/filelock"
)

// bothFiles are the files of one scan, each with its id.
func bothFiles(t *testing.T, id string) (suite, report []byte) {
	t.Helper()
	run := testRun
	run.ID = id
	a, r := scanned(t, "full.postgres"), answered(t, "full.postgres")
	p := plan(t, a)
	return NewSuite(run, p, r).Bytes(), (&Markdown{Run: run, Analysis: a, Plan: p, Report: r}).Bytes()
}

const (
	firstID  = "00000000000000aa"
	secondID = "00000000000000bb"
)

func save(t *testing.T, dir, id string) (saved, notes []string, err error) {
	t.Helper()
	files, err := CheckFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	suite, report := bothFiles(t, id)
	return files.Save(t.Context(), suite, report)
}

func content(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// ids are the scan ids of the two files, empty for one that kai did not write.
func ids(t *testing.T, dir string) (suite, report string) {
	t.Helper()
	if s, err := ReadSuite([]byte(content(t, filepath.Join(dir, suiteFile)))); err == nil {
		suite = s.ScanID
	}
	report, _ = reportID([]byte(content(t, filepath.Join(dir, reportFile))))
	return suite, report
}

// onStep replaces the hook of the save for one test.
func onStep(t *testing.T, step func(op, file string) error) {
	old := SaveStep
	t.Cleanup(func() { SaveStep = old })
	SaveStep = step
}

// noTemporary requires that a save left nothing but its files and the lock.
func noTemporary(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("%s was left", e.Name())
		}
	}
}

func TestScanSave(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, dir := range []string{".kai", "build/scan"} {
		for _, id := range []string{firstID, secondID} {
			saved, notes, err := save(t, dir, id)
			if err != nil || len(notes) != 0 || !slices.Equal(saved, []string{dir + "/tenant-tests.json", dir + "/kai-scan.md"}) {
				t.Fatalf("%v %v %v", saved, notes, err)
			}
			if suite, report := ids(t, dir); suite != id || report != id {
				t.Errorf("%s: %q %q", id, suite, report)
			}
			noTemporary(t, dir)
		}
	}
}

// symlink makes a symbolic link, and a test that needs one does not go on without it.
// Only Windows refuses one to an ordinary user. In CI the test fails there too, so
// that no run looks as if it had tried a link.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if info, statErr := os.Lstat(link); err == nil && (statErr != nil || info.Mode().Type() != os.ModeSymlink) {
		err = errors.New("the system reported a symbolic link and made none")
	}
	if err != nil && runtime.GOOS == "windows" && os.Getenv("CI") == "" {
		t.Skip("Windows did not let the test make a symbolic link:", err)
	}
	if err != nil {
		t.Fatal("cannot make a symbolic link:", err)
	}
}

// What kai did not write, or what was edited, stops the scan before the request.
func TestScanCheckFiles(t *testing.T) {
	t.Chdir(t.TempDir())
	const dir = ".kai"
	if _, _, err := save(t, dir, firstID); err != nil {
		t.Fatal(err)
	}
	suite, report := content(t, dir+"/"+suiteFile), content(t, dir+"/"+reportFile)
	for name, tc := range map[string]struct{ file, text string }{
		"an edited tests file": {suiteFile, strings.Replace(suite, "teb-01", "teb-02", 1)},
		"another schema":       {suiteFile, `{"schema":"kaizen.tenant_tests/v2"}`},
		"no JSON":              {suiteFile, "notes\n"},
		"an empty file":        {suiteFile, ""},
		"an edited report":     {reportFile, report + "\nReviewed.\n"},
		"a report of a person": {reportFile, "# Notes\n"},
	} {
		original := content(t, dir+"/"+tc.file)
		if err := os.WriteFile(dir+"/"+tc.file, []byte(tc.text), 0o600); err != nil {
			t.Fatal(err)
		}
		var refused FileError
		if _, err := CheckFiles(dir); !errors.As(err, &refused) || err.Error() != ".kai/"+tc.file+" is not an unedited file of kai. Move it, or pass --out-dir or --no-save" {
			t.Errorf("%s: %v", name, err)
		}
		if err := os.WriteFile(dir+"/"+tc.file, []byte(original), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := CheckFiles(dir); err != nil {
		t.Errorf("the restored files: %v", err)
	}
	if err := os.WriteFile("plain", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckFiles("plain"); err == nil {
		t.Error("a file was taken for the directory")
	}
}

func TestScanCheckFilesLinks(t *testing.T) {
	t.Chdir(t.TempDir())
	const dir = ".kai"
	if _, _, err := save(t, dir, firstID); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{suiteFile, reportFile} {
		if err := os.Mkdir("of "+file, 0o700); err != nil {
			t.Fatal(err)
		}
		symlink(t, "../"+dir+"/"+file, "of "+file+"/"+file)
		if _, err := CheckFiles("of " + file); err == nil || !strings.Contains(err.Error(), file+" is not an unedited file of kai") {
			t.Errorf("a linked %s: %v", file, err)
		}
	}
	symlink(t, dir, "link")
	for _, link := range []string{"link", "link/"} {
		if _, err := CheckFiles(link); err == nil {
			t.Errorf("%s was taken", link)
		}
	}
}

// Nothing is replaced when either target changed since the first check, and the
// report is read first.
func TestScanSaveRefusesBeforeAnyRename(t *testing.T) {
	for _, file := range []string{suiteFile, reportFile} {
		for _, exists := range []bool{true, false} {
			t.Chdir(t.TempDir())
			const dir = "build/scan"
			if exists {
				if _, _, err := save(t, dir, firstID); err != nil {
					t.Fatal(err)
				}
			} else if err := os.MkdirAll(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			files, err := CheckFiles(dir)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, file), []byte("edited"), 0o600); err != nil {
				t.Fatal(err)
			}
			suite, report := bothFiles(t, secondID)
			saved, _, err := files.Save(t.Context(), suite, report)
			if want := "build/scan/" + file + " changed while the scan ran, so kai did not replace it. No file was replaced. Run again, or pass --out-dir."; len(saved) != 0 || err == nil || err.Error() != want {
				t.Errorf("%s: %v %v", file, saved, err)
			}
			if content(t, filepath.Join(dir, file)) != "edited" {
				t.Errorf("%s was replaced", file)
			}
			other := map[string]string{suiteFile: reportFile, reportFile: suiteFile}[file]
			if data, err := os.ReadFile(filepath.Join(dir, other)); exists && !bytes.Contains(data, []byte(firstID)) || !exists && !errors.Is(err, os.ErrNotExist) {
				t.Errorf("%s was replaced: %v", other, err)
			}
			noTemporary(t, dir)
		}
	}

	t.Chdir(t.TempDir())
	var steps []string
	onStep(t, func(op, file string) error {
		steps = append(steps, op+" "+file)
		return nil
	})
	if _, _, err := save(t, ".kai", firstID); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(steps, ", "); got != "read kai-scan.md, read tenant-tests.json, rename tenant-tests.json, read kai-scan.md, rename kai-scan.md" {
		t.Error(got)
	}
}

// Between the two renames the tests file is new and the report is not.
func TestScanSavePartial(t *testing.T) {
	const marker = "<!-- kaizen.scan_report/v1 scan:" + firstID + " -->"
	for _, dir := range []string{".kai", "build/scan"} {
		for name, tc := range map[string]struct {
			noReport bool
			change   func(report string) error // between the renames
			fail     bool                      // of the second rename
			middle   string
			recovers bool
		}{
			"an edit that keeps the marker": {change: func(p string) error { return os.WriteFile(p, []byte(marker+"\nedited"), 0o600) }, middle: "Did not replace REPORT, which changed while the scan ran."},
			"an edit of everything":         {change: func(p string) error { return os.WriteFile(p, []byte("edited"), 0o600) }, middle: "Did not replace REPORT, which changed while the scan ran."},
			"a failed rename":               {fail: true, middle: "Could not replace REPORT.", recovers: true},
			"a link": {change: func(p string) error {
				if err := os.Remove(p); err != nil {
					return err
				}
				return os.Symlink(suiteFile, p)
			}, middle: "Did not replace REPORT, which changed while the scan ran."},
			"a new report": {noReport: true, change: func(p string) error { return os.WriteFile(p, []byte("edited"), 0o600) }, middle: "Did not replace REPORT, which changed while the scan ran."},
		} {
			t.Run(dir+" "+name, func(t *testing.T) {
				t.Chdir(t.TempDir())
				if name == "a link" {
					symlink(t, "target", "probe")
				}
				if _, _, err := save(t, dir, firstID); err != nil {
					t.Fatal(err)
				}
				report := filepath.Join(dir, reportFile)
				if tc.noReport {
					if err := os.Remove(report); err != nil {
						t.Fatal(err)
					}
				}
				renamed := false
				old := SaveStep
				onStep(t, func(op, file string) error {
					switch {
					case op == "rename" && file == suiteFile:
						renamed = true
					case op == "read" && renamed && tc.change != nil:
						if err := tc.change(report); err != nil {
							t.Fatal(err)
						}
					case op == "rename" && tc.fail:
						return errors.New("the report is open in another program")
					}
					return nil
				})
				saved, _, err := save(t, dir, secondID)
				suitePath, reportPath := dir+"/"+suiteFile, dir+"/"+reportFile
				want := "Saved " + suitePath + ". " + strings.Replace(tc.middle, "REPORT", reportPath, 1) + " Move or remove " + reportPath + " and run again, or pass --out-dir."
				if err == nil || err.Error() != want || !slices.Equal(saved, []string{suitePath}) {
					t.Errorf("%v\n got %v\nwant %s", saved, err, want)
				}
				noTemporary(t, dir)
				SaveStep = old
				suite, err := ReadSuite([]byte(content(t, filepath.Join(dir, suiteFile))))
				if err != nil || suite.ScanID != secondID {
					t.Errorf("the tests file is not the new one: %v", err)
				}
				switch name {
				case "a failed rename":
					if _, id := ids(t, dir); id != firstID {
						t.Errorf("report of scan %q", id)
					}
				case "a link":
					if target, err := os.Readlink(report); err != nil || target != suiteFile {
						t.Errorf("the link is %q: %v", target, err)
					}
				case "an edit that keeps the marker":
					if got := content(t, report); got != marker+"\nedited" {
						t.Errorf("%q", got)
					}
				default:
					if got := content(t, report); got != "edited" {
						t.Errorf("%q", got)
					}
				}
				_, err = CheckFiles(dir)
				if (err == nil) != tc.recovers || err != nil && !strings.HasPrefix(err.Error(), reportPath+" ") && !strings.HasPrefix(err.Error(), filepath.ToSlash(report)) {
					t.Errorf("the next scan: %v", err)
				}
				if tc.recovers {
					if _, _, err := save(t, dir, firstID); err != nil {
						t.Error(err)
					}
					if suite, report := ids(t, dir); suite != firstID || report != firstID {
						t.Errorf("after the next scan: %q %q", suite, report)
					}
				}
			})
		}
	}
}

// An interrupt in any step stops the next rename. Nothing else fails here.
func TestScanSaveInterrupted(t *testing.T) {
	for step := 1; step <= 5; step++ {
		for _, exists := range []bool{true, false} {
			t.Chdir(t.TempDir())
			const dir = "build/scan"
			if exists {
				if _, _, err := save(t, dir, firstID); err != nil {
					t.Fatal(err)
				}
			}
			files, err := CheckFiles(dir)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			n := 0
			onStep(t, func(string, string) error {
				if n++; n == step {
					cancel()
				}
				return nil
			})
			suite, report := bothFiles(t, secondID)
			saved, _, err := files.Save(ctx, suite, report)
			cancel()
			// A read that saw the interrupt is the last step before the first rename.
			if want := []int{1, 2, 3, 5, 5}[step-1]; n != want {
				t.Errorf("step %d: %d steps ran, want %d", step, n, want)
			}
			wantSuite, wantReport := "", ""
			if exists {
				wantSuite, wantReport = firstID, firstID
			}
			if step <= 3 { // before the rename of the tests file
				if len(saved) != 0 || !errors.Is(err, context.Canceled) || !strings.HasSuffix(err.Error(), "No file was replaced") {
					t.Errorf("step %d: %v %v", step, saved, err)
				}
			} else {
				const want = "Saved build/scan/tenant-tests.json. Did not replace build/scan/kai-scan.md, because the scan was interrupted. Run again to replace both."
				if !slices.Equal(saved, []string{dir + "/" + suiteFile}) || err == nil || err.Error() != want {
					t.Errorf("step %d: %v %v", step, saved, err)
				}
				wantSuite = secondID
			}
			for file, want := range map[string]string{suiteFile: wantSuite, reportFile: wantReport} {
				data, err := os.ReadFile(filepath.Join(dir, file))
				if want == "" && !errors.Is(err, os.ErrNotExist) || want != "" && !bytes.Contains(data, []byte(want)) {
					t.Errorf("step %d: %s is not of scan %q: %v", step, file, want, err)
				}
			}
			noTemporary(t, dir)
		}
	}
}

func TestScanSaveLeftovers(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".kai", 0o700); err != nil {
		t.Fatal(err)
	}
	const left = ".kai-scan-ABCDEFGHIJKLMNOPQRSTUVWX27.tmp"
	others := []string{".kai-scan-ABCDEFGHIJKLMNOPQRSTUVWX2.tmp", ".kai-scan-ABCDEFGHIJKLMNOPQRSTUVWX28.tmp", ".kai-scan-ABCDEFGHIJKLMNOPQRSTUVWX27.tmp1", "kai-scan-ABCDEFGHIJKLMNOPQRSTUVWX27.tmp"}
	for _, name := range append(others, left) {
		if err := os.WriteFile(".kai/"+name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dir := ".kai/.kai-scan-DIRECTORYMNOPQRSTUVWXYZ234.tmp"
	if !temporaryFile.MatchString(filepath.Base(dir)) {
		t.Fatal("not a name that the sweep would take")
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	_, notes, err := save(t, ".kai", firstID)
	if err != nil || !slices.Equal(notes, []string{"Removed .kai/" + left + ", which an interrupted scan left."}) {
		t.Fatalf("%v %v", notes, err)
	}
	if _, err := os.Lstat(".kai/" + left); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s is still there", left)
	}
	for _, name := range append(others, filepath.Base(dir)) {
		if _, err := os.Lstat(".kai/" + name); err != nil {
			t.Errorf("%s is gone", name)
		}
	}
}

func TestScanSaveEnds(t *testing.T) {
	t.Chdir(t.TempDir())
	files, err := CheckFiles(".kai")
	if err != nil {
		t.Fatal(err)
	}
	suite, report := bothFiles(t, firstID)
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if saved, _, err := files.Save(stopped, suite, report); len(saved) != 0 || !errors.Is(err, context.Canceled) || !strings.HasSuffix(err.Error(), "No file was replaced") {
		t.Errorf("after an interrupt: %v %v", saved, err)
	}
	noTemporary(t, ".kai")

	root, err := os.OpenRoot(".kai")
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := filelock.Lock(t.Context(), root, lockFile)
	if err != nil {
		t.Fatal(err)
	}
	defer func(old time.Duration) { filelock.Wait = old }(filelock.Wait)
	filelock.Wait = 50 * time.Millisecond
	if saved, _, err := files.Save(t.Context(), suite, report); len(saved) != 0 || err == nil || err.Error() != "another kai scan is saving in this directory. No file was replaced" {
		t.Errorf("with another kai: %v %v", saved, err)
	}
	filelock.Wait = time.Minute
	waited := make(chan error, 1)
	go func() {
		_, _, err := files.Save(context.Background(), suite, report)
		waited <- err
	}()
	time.Sleep(50 * time.Millisecond)
	if _, err := os.Lstat(".kai/" + suiteFile); err == nil {
		t.Error("saved without the lock")
	}
	lock.Close()
	if err := <-waited; err != nil {
		t.Errorf("after the other kai: %v", err)
	}

	old := syncDir
	defer func() { syncDir = old }()
	syncDir = func(*os.Root) error { return &os.PathError{Op: "sync", Path: "/private/dir", Err: syscall.EIO} }
	saved, notes, err := save(t, ".kai", secondID)
	if err != nil || len(saved) != 2 || len(notes) != 1 || !strings.HasPrefix(notes[0], "Warning: the directory could not be synced (") || strings.Contains(notes[0], "private") {
		t.Errorf("%v %v %v", saved, notes, err)
	}
}
