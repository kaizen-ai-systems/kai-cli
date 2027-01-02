package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"github.com/kaizen-ai-systems/kai-cli/internal/kyaml"
)

// The two files that a project commits beside its migrations.
const (
	policyFilename   = "kai.policy.yaml"
	meaningsFilename = "kai.meanings.yaml"
)

// fileError is a refusal of a file, with its place and a code, and exit 2.
func fileError(path string, err error) error {
	var refusal *kyaml.Error
	if errors.As(err, &refusal) {
		return usageError(path + ":" + refusal.Error())
	}
	return err
}

// readYAML reads no more of a file than kyaml accepts.
func readYAML(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, usageError("cannot read " + path + ": " + cause(err))
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, kyaml.MaxBytes+1))
	if err != nil {
		return nil, usageError("cannot read " + path + ": " + cause(err))
	}
	return data, nil
}

// cause is an error of the file system without the path, which the caller names.
func cause(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return err.Error()
}

// object refuses a node that is not a mapping of these members. A name that ends
// with ? is one that can be absent, and the ? is no part of it: a file can quote a
// key that ends with one. unknown is the code for another member.
func object(n *kyaml.Node, unknown string, members ...string) error {
	if n.Kind != kyaml.Mapping {
		return n.Refuse("invalid_type", "a mapping belongs here")
	}
	names := make([]string, len(members))
	for i, name := range members {
		names[i] = strings.TrimSuffix(name, "?")
	}
	for _, m := range n.Members {
		if !slices.Contains(names, m.Key.Text) {
			return m.Key.Refuse(unknown, "this file has no such member. It can have "+strings.Join(names, ", "))
		}
	}
	for _, name := range members {
		if !strings.HasSuffix(name, "?") && n.Get(name) == nil {
			return n.Refuse("missing_member", fmt.Sprintf("the member %s is missing", name))
		}
	}
	return nil
}

// textMember reads a string into dest. An absent member leaves dest alone.
func textMember(n *kyaml.Node, name string, dest *string) error {
	value := n.Get(name)
	if value == nil {
		return nil
	}
	text, err := value.AsString()
	if err != nil {
		return err
	}
	if text == "" {
		return value.Refuse("invalid_value", "the value is empty")
	}
	*dest = text
	return nil
}

// fileVersion reads the version of a file, which is 1.
func fileVersion(root *kyaml.Node) error {
	value := root.Get("version")
	text, err := value.AsInteger()
	if err != nil {
		return err
	}
	if text != "1" {
		return value.Refuse("unsupported_version", "this kai reads version 1")
	}
	return nil
}
