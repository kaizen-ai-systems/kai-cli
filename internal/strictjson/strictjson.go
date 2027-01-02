// Package strictjson refuses JSON that encoding/json would change in silence.
package strictjson

import (
	"bytes"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Check reports whether data is one JSON value without invalid UTF-8, a broken
// escape, a duplicate member or a null. Only the nullable top-level members may
// be null, and no top-level member may be forbidden.
func Check(data []byte, nullable, forbidden []string) bool {
	return Valid(data) && members(json.NewDecoder(bytes.NewReader(data)), nil, nullable, forbidden)
}

// Valid reports whether data is one JSON value that decodes to what it says.
// encoding/json silently replaces malformed input with U+FFFD. Check the
// original escapes after json.Valid has verified their syntax and length.
func Valid(data []byte) bool {
	if !utf8.Valid(data) || !json.Valid(data) {
		return false
	}
	var high rune
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' || data[i+1] != 'u' {
			if high != 0 {
				return false
			}
			if data[i] == '\\' {
				i++ // skip escaped backslashes and other short escapes
			}
			continue
		}
		n, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		if err != nil {
			return false
		}
		i += 5
		if high != 0 {
			if utf16.DecodeRune(high, rune(n)) == utf8.RuneError {
				return false
			}
			high = 0
		} else if utf16.IsSurrogate(rune(n)) {
			high = rune(n)
		}
	}
	return high == 0
}

// Unique reports whether data is Valid and no object in it, at any depth, has two
// members of one name after decoding.
func Unique(data []byte) bool {
	if !Valid(data) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber() // a number out of the range of a float is no error
	var value func() bool
	value = func() bool {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		switch tok {
		case json.Delim('{'):
			seen := make(map[string]bool)
			for dec.More() {
				key, err := dec.Token()
				name, ok := key.(string)
				if err != nil || !ok || seen[name] || !value() {
					return false
				}
				seen[name] = true
			}
		case json.Delim('['):
			for dec.More() {
				if !value() {
					return false
				}
			}
		default:
			return true
		}
		_, err = dec.Token() // closing delimiter
		return err == nil
	}
	return value()
}

// Check before struct decoding can merge duplicate fields or turn null into
// a zero value. Only the explicitly nullable top-level fields may be null.
func members(dec *json.Decoder, path, nullable, forbidden []string) bool {
	tok, err := dec.Token()
	if err != nil {
		return false
	}
	switch tok {
	case nil:
		return len(path) == 1 && slices.Contains(nullable, path[0])
	case json.Delim('{'):
		seen := make(map[string]bool)
		for dec.More() {
			key, err := dec.Token()
			name, ok := key.(string)
			if err != nil || !ok {
				return false
			}
			// Struct keys are case-insensitive in encoding/json. Dictionary
			// codes are ordinary map keys and must remain case-sensitive.
			id := name
			if len(path) != 1 || !strings.EqualFold(path[0], "codeToMeaning") {
				// SDK field names are ASCII. Reject Unicode aliases such as
				// a long s that encoding/json folds to the same field.
				if utf8.RuneCountInString(name) != len(name) {
					return false
				}
				id = strings.ToLower(name)
			}
			if seen[id] || slices.Contains(forbidden, id) || !members(dec, append(path, name), nullable, nil) {
				return false
			}
			seen[id] = true
		}
	case json.Delim('['):
		for dec.More() {
			if !members(dec, append(path, ""), nullable, nil) {
				return false
			}
		}
	default:
		return true
	}
	_, err = dec.Token() // closing delimiter
	return err == nil
}
