package kai_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

const module = "github.com/kaizen-ai-systems/kai-cli"

// The verifier never ships. On every target of a release the packages of kai are its
// own, those of the standard library and those of the modules below. So none is of
// the private repository, and none parses SQL.
func TestImportBoundary(t *testing.T) {
	allowed := []string{module, "github.com/kaizen-ai-systems/sdk-go", "github.com/go-sql-driver/mysql", "github.com/lib/pq", "filippo.io/edwards25519"}
	var wait sync.WaitGroup
	for _, target := range []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"} {
		wait.Add(1)
		go func() {
			defer wait.Done()
			system, arch, _ := strings.Cut(target, "/")
			cmd := exec.Command("go", "list", "-deps", "./...")
			cmd.Env = append(os.Environ(), "GOOS="+system, "GOARCH="+arch, "CGO_ENABLED=0")
			cmd.Stderr = os.Stderr
			out, err := cmd.Output()
			if err != nil {
				t.Errorf("%s: %v", target, err)
				return
			}
			packages := strings.Fields(string(out))
			for _, wanted := range []string{"cmd/kai", "internal/cli", "internal/config", "internal/filelock", "internal/introspect", "internal/kyaml", "internal/output", "internal/scan", "internal/strictjson", "internal/transport"} {
				if !slices.Contains(packages, module+"/"+wanted) {
					t.Errorf("%s: %s is not listed", target, wanted)
				}
			}
			for _, path := range packages {
				for _, private := range []string{"kaizen-platform", "/akuma", "sqlrefs"} {
					if strings.Contains(path, private) {
						t.Errorf("%s: %s is of the private repository", target, path)
					}
				}
				first, _, _ := strings.Cut(path, "/")
				if strings.Contains(first, ".") && !slices.ContainsFunc(allowed, func(m string) bool { return path == m || strings.HasPrefix(path, m+"/") }) {
					t.Errorf("%s: %s is of a module that kai does not have", target, path)
				}
			}
		}()
	}
	wait.Wait()

	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	ours := regexp.MustCompile(`github\.com/kaizen-ai-systems/[^\s]+`).FindAllString(string(data), -1)
	if !slices.Equal(ours, []string{module, "github.com/kaizen-ai-systems/sdk-go"}) || strings.Contains(string(data), "replace") {
		t.Errorf("go.mod names %q", ours)
	}
}

// Two closed lists. A new module, or a new file that can call an HTTP server beside
// the transport, has to be a decision and an edit here.
func TestCLIModuleIsClosed(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "./...")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range strings.Fields(string(out)) {
		if strings.Contains(path, "akuma") {
			t.Errorf("kai depends on %s", path)
		}
	}

	data, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	requirements := regexp.MustCompile(`(?m)^(?:require )?\s*([^\s/]+\.[^\s/]+/\S+ v\S+(?: // indirect)?)$`).FindAllStringSubmatch(string(data), -1)
	var modules []string
	for _, m := range requirements {
		modules = append(modules, m[1])
	}
	if want := []string{"github.com/go-sql-driver/mysql v1.9.3", "github.com/kaizen-ai-systems/sdk-go v0.27.0", "github.com/lib/pq v1.10.9", "filippo.io/edwards25519 v1.1.1 // indirect"}; !slices.Equal(modules, want) {
		t.Errorf("go.mod requires %q, want %q", modules, want)
	}

	var callers []string
	err = filepath.WalkDir("internal", func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			if spec.Path.Value == `"net/http"` {
				callers = append(callers, filepath.ToSlash(path))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"internal/cli/login_check.go", "internal/cli/scan_api.go", "internal/transport/transport.go"}; !slices.Equal(callers, want) {
		t.Errorf("net/http is imported by %q, want %q", callers, want)
	}
}
