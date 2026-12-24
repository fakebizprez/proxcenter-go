package loose

import (
	"strings"
	"sync"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

var (
	collator   = collate.New(language.Und)
	natural    = collate.New(language.Und, collate.Numeric)
	collatorMu sync.Mutex // a collator keeps a buffer
)

// Compare orders texts as JavaScript's localeCompare does: "a", "B", "c".
func Compare(a, b string) int {
	collatorMu.Lock()
	defer collatorMu.Unlock()
	return collator.CompareString(last(a), last(b))
}

// CompareNatural is Compare with the numbers inside a text in order: "pve2",
// "pve10". JavaScript has it as an option of localeCompare.
func CompareNatural(a, b string) int {
	collatorMu.Lock()
	defer collatorMu.Unlock()
	return natural.CompareString(last(a), last(b))
}

// last puts the sign for bytes that are no text after everything else, as
// JavaScript does. Here it would count as nothing.
func last(s string) string { return strings.ReplaceAll(s, "\ufffd", "\U0010fffd") }
