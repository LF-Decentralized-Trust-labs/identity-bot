// Package oneform writes the one form every signed text of the protocol takes:
// one JSON object whose every value is a string, keys sorted, no whitespace,
// "<", ">" and "&" written as themselves, U+2028 and U+2029 escaped. Text that
// is not valid UTF-8 is refused, never replaced.
package oneform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"unicode/utf8"
)

// Text writes fields in the one form, refusing a key or value that is not
// valid UTF-8.
func Text(fields map[string]string) ([]byte, error) {
	for k, v := range fields {
		if !utf8.ValidString(k) || !utf8.ValidString(v) {
			return nil, fmt.Errorf("%q is not valid UTF-8, and a signed text is never written with a replacement", k)
		}
	}
	return Unchecked(fields), nil
}

// Unchecked writes fields in the one form without the UTF-8 check. encoding/json
// writes bytes that are not valid UTF-8 as U+FFFD, so a caller that must refuse
// those checks first, as Text does.
func Unchecked(fields map[string]string) []byte {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(fields)
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}
