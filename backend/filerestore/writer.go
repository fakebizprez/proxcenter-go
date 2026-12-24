package filerestore

import (
	"context"
	"io"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// writer changes the files of a guest. Its paths are those of the guest.
type writer interface {
	system() string // "linux" or "windows"
	describe() string
	exists(ctx context.Context, path string) (bool, error)
	// folder makes a folder and those above it. It refuses to go through a link
	// that another user of the guest could have planted.
	folder(ctx context.Context, path string) error
	// write puts a file next to its place and then moves it there, so that it is
	// there whole or not at all. A link in its place is only replaced with
	// overwrite, and never followed. done gets the bytes that are written, from
	// more than one goroutine.
	write(ctx context.Context, path string, body io.Reader, m meta, overwrite bool, done func(int)) error
	// set sets the mode and owner of a folder the restore made, as far as the
	// guest lets it.
	set(ctx context.Context, path string, m meta)
	link(ctx context.Context, path, target string, owner *nodessh.Owner) error
	// owner returns nil when it is not known.
	owner(ctx context.Context, path string) *nodessh.Owner
	// home returns the home folder of the account that writes, or "".
	home(ctx context.Context) string
	// atOnce is how many files may be written at the same time.
	atOnce() int
	close(warn func(string))
}
