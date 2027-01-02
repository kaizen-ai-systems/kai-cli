package kyaml

import (
	"fmt"
	"regexp"
	"strings"
)

// implicit are the plain scalars that a reader takes for something other than a
// string. The patterns are those of yaml.org/type for YAML 1.1 and of the core
// schema of YAML 1.2 (10.3.2). Where common parsers are more generous than both,
// the pattern is the wider one: a boolean or a null in any case, and in a number
// a comma or a leading zero (Psych) and a separator after the sign (ruamel).
var implicit = regexp.MustCompile(`^(?:` + strings.Join([]string{
	`|~|(?i:null)`,
	`(?i:y|n|yes|no|on|off|true|false)`,
	`=|<<`,
	// Integers and floats: base 2, 8 and 16, then base 10 and base 60.
	`[-+][_,]+`,
	`(?:[-+][_,]*)?0[_,]*b[01_,]+`,
	`(?:[-+][_,]*)?0[_,]*o[0-7_,]+`,
	`(?:[-+][_,]*)?0[_,]*x[0-9a-fA-F_,]+`,
	`(?:[-+][_,]*)?[0-9][0-9_,]*(?:\.[0-9_,.]*)?(?:[eE][-+]?[0-9_]+)?`,
	`[-+]?\.[0-9_,.]*(?:[eE][-+]?[0-9_]+)?`,
	`[-+]?[0-9][0-9_,]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?`,
	`[-+]?\.(?i:inf)|\.(?i:nan)`,
	// Timestamps.
	`-?[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::?[0-9]{2})?))?)?`,
}, "|") + `)$`)

// indicators are the characters that start something other than a plain scalar.
const indicators = "-?:,[]{}#&*!|>'\"%@`"

// integer is the form of an integer code in a reporting contract.
var integer = regexp.MustCompile(`^(?:0|-?[1-9][0-9]{0,17})$`)

// Ambiguous reports whether text, written without quotes, is refused.
func Ambiguous(text string) bool {
	return implicit.MatchString(text) || strings.IndexByte(indicators, text[0]) >= 0
}

// AsString returns the text of a scalar that is a string to every reader.
func (n *Node) AsString() (string, error) {
	if n.Kind != Scalar {
		return "", n.Refuse("invalid_type", "a string belongs here")
	}
	if n.Style == Plain && Ambiguous(n.Text) {
		return "", n.ambiguous()
	}
	return n.Text, nil
}

// AsInteger returns the decimal text of an integer. It converts nothing.
func (n *Node) AsInteger() (string, error) {
	if n.Kind != Scalar || n.Style != Plain || !integer.MatchString(n.Text) {
		return "", n.Refuse("scalar_not_integer", "an integer of at most 18 digits belongs here, without quotes, a plus sign or a leading zero")
	}
	return n.Text, nil
}

// Quote writes text as a scalar that Parse reads back as the same string.
func Quote(text string) (string, error) {
	quoted := `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(text) + `"`
	for _, form := range []string{text, quoted} {
		// Inside a flow collection more characters end a plain scalar.
		if form == text && strings.ContainsAny(text, ",[]{}:?#") {
			continue
		}
		n, err := Parse([]byte("k: [" + form + "]"))
		if err == nil && len(n.Members[0].Value.Items) == 1 {
			if got, err := n.Members[0].Value.Items[0].AsString(); err == nil && got == text {
				return form, nil
			}
		}
	}
	return "", fmt.Errorf("the text has a character that the file format does not hold")
}
