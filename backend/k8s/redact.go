package k8s

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// maskKey is new in each process, so a mask cannot be used to test a guess.
var maskKey = func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }()

// Mask returns what is shown instead of a secret. The same secret gives the
// same mask while the process runs, so a change can be seen.
func Mask(secret string) string {
	h := hmac.New(sha256.New, maskKey)
	h.Write([]byte(secret))
	return "[redacted:" + hex.EncodeToString(h.Sum(nil))[:8] + "]"
}

func bareKey(key string) string {
	return strings.NewReplacer("-", "", "_", "", ".", "").Replace(strings.ToLower(key))
}

// SecretKey reports whether the key of a chart's value sounds like it holds a
// secret. One that only names a secret, such as existingSecret, does not.
func SecretKey(key string) bool {
	k := bareKey(key)
	if strings.HasPrefix(k, "existing") {
		return false
	}
	for _, end := range []string{"name", "names", "ref", "refs", "namespace", "selector", "enabled"} {
		if strings.HasSuffix(k, end) {
			return false
		}
	}
	for _, part := range []string{"pass", "pwd", "secret", "token", "apikey", "accesskey", "privatekey", "credential", "auth", "salt", "dsn", "connectionstring", "license", "kubeconfig", "cookie"} {
		if strings.Contains(k, part) {
			return true
		}
	}
	for _, end := range []string{"key", "cert", "certificate", "crt", "pem", "jwt", "pw"} {
		if strings.HasSuffix(k, end) {
			return true
		}
	}
	return false
}

var (
	envKey         = regexp.MustCompile(`^(extra|additional|global|common|custom|default)?env(s|vars?|ironment)?$`)
	embeddedValues = regexp.MustCompile(`^values(content|yaml|object)?$`)
	urlWithSecret  = regexp.MustCompile(`(?i)^[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@`)
	assignment     = regexp.MustCompile(`(?s)^-{0,2}([A-Za-z][\w.-]*)=(.+)$`)
)

// HoldsSecret reports whether a text gives away a secret under any key: an
// address with a password, or a flag that names one.
func HoldsSecret(s string) bool {
	if urlWithSecret.MatchString(s) {
		return true
	}
	m := assignment.FindStringSubmatch(s)
	return m != nil && (SecretKey(m[1]) || urlWithSecret.MatchString(m[2]))
}

// RedactValues masks what could be a secret in the values of a chart. found,
// when not nil, gets each secret, to hide it elsewhere too.
func RedactValues(v any, found map[string]bool) any { return redactValues(v, found, false, false) }

func redactValues(v any, found map[string]bool, secret, env bool) any {
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = redactValues(item, found, secret, env)
		}
		return out
	case Object:
		out := make(Object, len(v))
		for k, inner := range v {
			switch {
			case env && k == "name" && !secret:
				out[k] = inner
			case env && k == "valueFrom":
				out[k] = redactValues(inner, found, secret, false)
			default:
				out[k] = redactValues(inner, found, secret || env || SecretKey(k), env || envKey.MatchString(bareKey(k)))
			}
		}
		return out
	case string, json.Number:
		s := String(v)
		if _, text := v.(string); s != "" && (secret || text && HoldsSecret(s)) {
			if found != nil {
				found[s] = true
			}
			return Mask(s)
		}
	}
	return v
}

// RedactCustom masks what could be a secret in an object of a kind ProxCenter
// does not know. Sanitize looks after its metadata.
func RedactCustom(o Object) Object {
	out := make(Object, len(o))
	for k, v := range o {
		if k == "spec" || k == "status" || k == "data" {
			v = RedactValues(maskEmbedded(v), nil)
		}
		out[k] = v
	}
	return out
}

// maskEmbedded masks the documents of values that an object holds as a text.
func maskEmbedded(v any) any {
	switch v := v.(type) {
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = maskEmbedded(item)
		}
		return out
	case Object:
		out := make(Object, len(v))
		for k, inner := range v {
			if text, ok := inner.(string); ok && embeddedValues.MatchString(bareKey(k)) {
				out[k] = maskText(text)
			} else {
				out[k] = maskEmbedded(inner)
			}
		}
		return out
	}
	return v
}

func maskText(text string) string {
	docs, err := ParseYAML(text)
	if err != nil || len(docs) > 1 {
		return Mask(text)
	}
	if len(docs) == 0 {
		return text
	}
	switch docs[0].(type) {
	case Object, []any:
		return YAML(RedactValues(docs[0], nil), 0)
	}
	return text
}

// MaskAll hides secrets wherever they are in a text, the longest first.
func MaskAll(text string, secrets map[string]bool) string {
	list := make([]string, 0, len(secrets))
	for s := range secrets {
		if len(jsUnits(s)) >= 4 {
			list = append(list, s)
		}
	}
	slices.SortFunc(list, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, s := range list {
		text = strings.ReplaceAll(text, s, Mask(s))
	}
	return text
}
