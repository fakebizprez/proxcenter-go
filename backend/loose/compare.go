package loose

import (
	"sync"

	"golang.org/x/text/collate"
	"golang.org/x/text/language"
)

var (
	collator   = collate.New(language.Und)
	collatorMu sync.Mutex // a collator keeps a buffer
)

// Compare orders texts as JavaScript's localeCompare does: "a", "B", "c".
func Compare(a, b string) int {
	collatorMu.Lock()
	defer collatorMu.Unlock()
	return collator.CompareString(a, b)
}
