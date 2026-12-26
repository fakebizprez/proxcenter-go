package portal

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/a-h/templ"
)

var notePages = []page{onMachine(page{at: "notes", show: askNotes, send: keepNotes, asks: []string{"GET " + keyRoute + "/notes", "PUT " + keyRoute + "/notes"}})}

// notes are what people wrote about a machine. The encrypted part is only for the
// app, because its key would be in a page that the server makes.
type notes struct {
	Content   string
	HasSecret bool
}

// mark is what a form carries to notice that somebody changed them.
func (n notes) mark() string {
	sum := sha256.Sum256([]byte(n.Content))
	return hex.EncodeToString(sum[:8])
}

func (v *visit) notes(m machine) (notes, *problem) {
	answer, no := ask[data[notes]](v, get(m.keyed("/notes")...))
	n := answer.Data
	n.Content = strings.TrimRight(n.Content, "\n") // Proxmox adds one
	return n, no
}

func askNotes(v *visit) templ.Component {
	return v.reaches("Notes", func(m machine) templ.Component {
		n, no := v.notes(m)
		if no != nil {
			return v.failed(no)
		}
		return notesPage(v, m, n)
	})
}

// keepNotes looks first whether they are still those that were shown. The route
// holds what it writes to what it read itself, which is a moment later.
func keepNotes(v *visit) templ.Component {
	m, no := v.machine()
	if no != nil {
		return v.failed(no)
	}
	n, no := v.notes(m)
	if no != nil {
		return v.failed(no)
	}
	if v.typed("was") != "" && v.typed("was") != n.mark() {
		return v.again(changed())
	}
	if _, no := ask[none](v, put(m.keyed("/notes")...).with(map[string]string{"content": v.lines("content")})); no != nil {
		return v.again(no)
	}
	return v.done(m.page(), "The notes are kept.", "")
}
