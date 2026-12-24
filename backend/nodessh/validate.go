package nodessh

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

var (
	namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	vmidPattern = regexp.MustCompile(`^[1-9][0-9]*$`)
	pathPattern = regexp.MustCompile(`^/[a-zA-Z0-9._/-]*$`)
)

// InvalidArgError is a value that may not be put in a command.
type InvalidArgError struct{ message string }

func (e *InvalidArgError) Error() string { return e.message }

func invalid(what, value string) error {
	return &InvalidArgError{"Invalid " + what + ": " + quoteJSON(value)}
}

// quoteJSON writes a string the way JSON.stringify does.
func quoteJSON(s string) string {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	_ = e.Encode(s) // a string always encodes
	return strings.NewReplacer(`\\`, `\\`, `\u2028`, "\u2028", `\u2029`, "\u2029").Replace(strings.TrimSuffix(b.String(), "\n"))
}

// VMID returns a guest id that is safe in a command.
func VMID(raw string) (string, error) {
	if !vmidPattern.MatchString(raw) {
		return "", invalid("vmid", raw)
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n > 999_999_999 {
		return "", &InvalidArgError{"vmid out of range: " + raw}
	}
	return strconv.Itoa(n), nil
}

func name(what, raw string) (string, error) {
	if !namePattern.MatchString(raw) {
		return "", invalid(what, raw)
	}
	return raw, nil
}

// NodeName returns a node name that is safe in a command.
func NodeName(raw string) (string, error) { return name("node name", raw) }

// StorageName returns a storage name that is safe in a command.
func StorageName(raw string) (string, error) { return name("storage name", raw) }

// BridgeName returns a network bridge name that is safe in a command.
func BridgeName(raw string) (string, error) { return name("bridge name", raw) }

// AbsPath returns an absolute path that is safe in a command. As in Node, it
// may hold "..": the caller decides which folders are allowed.
func AbsPath(raw string) (string, error) {
	if len(raw) > 4096 || !pathPattern.MatchString(raw) {
		return "", invalid("absolute path", raw)
	}
	return raw, nil
}

// Quote makes any text one word of a shell command.
func Quote(word string) string { return "'" + strings.ReplaceAll(word, "'", `'\''`) + "'" }
