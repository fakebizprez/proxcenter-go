package configbackup

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// A stored credential is sealed with the key of this installation, as a whole
// column or somewhere inside a text. Another installation could not open it. So
// a backup holds it in the clear between these braces, and a restore seals it
// again. What only looks sealed does not open, and stays as it is.
var (
	// SealedValue finds a sealed credential in a text.
	SealedValue = regexp.MustCompile(`(?:v2:[0-9a-f]{8}:)?[A-Za-z0-9+/]{16}\.[A-Za-z0-9+/]{22}==\.[A-Za-z0-9+/]+={0,2}`)
	clearValue  = regexp.MustCompile(`\{\{pcx-secret:([A-Za-z0-9+/]*={0,2})\}\}`)
)

func openSecrets(v any, decrypt func(string) (string, error)) (any, int) {
	count := 0
	return walk(v, func(text string) string {
		return SealedValue.ReplaceAllStringFunc(text, func(found string) string {
			plain, err := decrypt(found)
			if err != nil {
				return found
			}
			count++
			return "{{pcx-secret:" + base64.StdEncoding.EncodeToString([]byte(plain)) + "}}"
		})
	}), count
}

func sealSecrets(v any, encrypt func(string) (string, error)) (out any, count int, err error) {
	out = walk(v, func(text string) string {
		return clearValue.ReplaceAllStringFunc(text, func(found string) string {
			count++
			sealed, failed := encrypt(unpad(clearValue.FindStringSubmatch(found)[1]))
			if failed != nil {
				err = failed
			}
			return sealed
		})
	})
	return out, count, err
}

// unpad decodes as Node does, which needs no padding and drops a letter too
// many.
func unpad(text string) string {
	text = strings.TrimRight(text, "=")
	if len(text)%4 == 1 {
		text = text[:len(text)-1]
	}
	plain, _ := base64.RawStdEncoding.DecodeString(text)
	return strings.ToValidUTF8(string(plain), "\uFFFD")
}

// walk changes all texts inside a JSON value, but no names of fields.
func walk(v any, change func(string) string) any {
	switch v := v.(type) {
	case string:
		return change(v)
	case []any:
		for i := range v {
			v[i] = walk(v[i], change)
		}
	case map[string]any:
		for k := range v {
			v[k] = walk(v[k], change)
		}
	}
	return v
}
