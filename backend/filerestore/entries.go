package filerestore

import (
	"archive/tar"
	"bufio"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// meta is what a file had in the backup, as far as it is known.
type meta = nodessh.Attributes

// entry is a file, folder or link to write in the guest.
type entry struct {
	path string // from the folder of the item on, starting with the item's name
	kind string // "file", "directory" or "symlink"
	size int64  // of a file, -1 when not known
	meta meta
	link string
	body io.Reader
}

// cleanName returns the name of a packed file without what does not count, or
// "" for one that cannot be used.
func cleanName(name string) string {
	all := segments(name)
	if strings.ContainsAny(name, "\\\x00") {
		return ""
	}
	for _, s := range all {
		if s == ".." {
			return ""
		}
	}
	return strings.Join(all, "/")
}

// stop is an error that ends the job, and not only the file at hand.
type stop struct{ error }

func (s stop) Unwrap() error { return s.error }

const biggestWindow = 128 << 20 // of what the packer may ask us to keep in memory

// entries hands over what a download holds, one after another. skip gets what
// cannot be restored. When take fails, reading ends with its error in a stop.
func entries(from *download, of item, skip func(why, name string), take func(entry) error) error {
	root := baseName(of.Path)
	if !from.packed {
		size := int64(-1)
		if of.Size != nil {
			size = *of.Size
		}
		if err := take(entry{path: root, kind: "file", size: size, body: from}); err != nil {
			return stop{err}
		}
		return nil
	}
	plain, err := zstd.NewReader(bufio.NewReaderSize(from, 64<<10), zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxWindow(biggestWindow))
	if err != nil {
		return archiveError(err)
	}
	defer plain.Close()
	archive := tar.NewReader(plain)
	for {
		h, err := archive.Next()
		if err == io.EOF {
			// What follows the end is only filling. Reading it lets the server finish.
			_, _ = io.CopyN(io.Discard, plain, 1<<20)
			return nil
		}
		if err != nil && !errors.Is(err, tar.ErrInsecurePath) { // names are checked below
			return archiveError(err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		name := cleanName(h.Name)
		if name == "" {
			skip("unsafe name", h.Name)
			continue
		}
		if name != root && !strings.HasPrefix(name, root+"/") {
			name = root + "/" + name
		}
		mode, at := uint32(h.Mode)&0o7777, h.ModTime
		e := entry{path: name, size: h.Size, link: h.Linkname, body: archive, meta: meta{Mode: &mode, Owner: &nodessh.Owner{User: uint32(h.Uid), Group: uint32(h.Gid)}}}
		if at.Unix() > 0 {
			at = at.Truncate(time.Second)
			e.meta.Time = &at
		}
		switch h.Typeflag {
		case tar.TypeReg, tar.TypeCont:
			e.kind = "file"
		case tar.TypeDir:
			e.kind = "directory"
		case tar.TypeSymlink:
			e.kind = "symlink"
		case tar.TypeLink:
			skip("hardlink", name)
			continue
		case tar.TypeChar, tar.TypeBlock:
			skip("device", name)
			continue
		case tar.TypeFifo:
			skip("fifo", name)
			continue
		default:
			skip("unknown type "+string(rune(h.Typeflag)), name)
			continue
		}
		if err := take(e); err != nil {
			return stop{err}
		}
	}
}

func archiveError(err error) error {
	switch {
	case errors.Is(err, zstd.ErrMagicMismatch):
		return errors.New("Unknown frame descriptor") // the words of the library Node uses
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return errors.New("Archive truncated")
	case errors.Is(err, tar.ErrHeader):
		return errors.New("Invalid tar header")
	}
	return err
}

// readChunk fills p. It returns io.EOF with the last bytes, and any other error
// for a body that broke off, which io.ReadFull does not tell apart.
func readChunk(from io.Reader, p []byte) (n int, err error) {
	for n < len(p) && err == nil {
		var more int
		more, err = from.Read(p[n:])
		n += more
	}
	if err != nil && err != io.EOF {
		err = archiveError(err)
	}
	return n, err
}
