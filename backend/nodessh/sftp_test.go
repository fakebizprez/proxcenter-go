package nodessh

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
)

// watchedOpen notes the mode a file is created with, which the server of the
// library does not use itself.
type watchedOpen struct {
	sftp.FileWriter
	modes *sync.Map
}

func (w watchedOpen) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	if len(r.Attrs) == 4 { // the library keeps other flags than those of the attributes
		w.modes.Store(r.Filepath, binary.BigEndian.Uint32(r.Attrs))
	}
	return w.FileWriter.Filewrite(r)
}

func talk(t *testing.T, serve func(io.ReadWriteCloser)) *Files {
	t.Helper()
	mine, theirs := net.Pipe()
	t.Cleanup(func() { _ = mine.Close() })
	go serve(theirs)
	f, err := greet(mine, mine, mine)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestCreateWithMode(t *testing.T) {
	h, modes := sftp.InMemHandler(), &sync.Map{}
	h.FilePut = watchedOpen{h.FilePut, modes}
	f := talk(t, func(c io.ReadWriteCloser) { _ = sftp.NewRequestServer(c, h).Serve() })
	if _, err := f.Create("/secret", 0o600); err != nil {
		t.Fatal(err)
	}
	if mode, _ := modes.Load("/secret"); mode != uint32(0o600) {
		t.Errorf("the file was created with mode %v, so others could open it before it got its own", mode)
	}
	if _, err := f.Create("/secret", 0o600); err == nil {
		t.Error("a file that is there was opened again")
	}
}

func TestFiles(t *testing.T) {
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := talk(t, func(c io.ReadWriteCloser) {
		s, err := sftp.NewServer(c)
		if err != nil {
			panic(err)
		}
		_ = s.Serve()
	})
	at := func(name string) string { return filepath.Join(folder, name) }
	must := func(what string, err error) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	}

	content := make([]byte, 300_000)
	_, _ = rand.Read(content)
	o, err := f.Create(at("a"), 0o600)
	must("create", err)
	var parts sync.WaitGroup
	for start := 0; start < len(content); start += 32000 {
		wait := o.WriteAt(content[start:min(start+32000, len(content))], int64(start))
		parts.Go(func() {
			if err := wait(); err != nil {
				t.Error(err)
			}
		})
	}
	parts.Wait()
	mode, then := uint32(0o640), time.Unix(1_700_000_000, 0)
	must("set", o.Set(Attributes{Mode: &mode, Time: &then}))
	must("close", o.Close())
	got, err := os.ReadFile(at("a"))
	must("read", err)
	info, err := os.Stat(at("a"))
	must("stat", err)
	if !bytes.Equal(got, content) || info.Mode().Perm() != 0o640 || !info.ModTime().Equal(then) {
		t.Errorf("wrote %d bytes, mode %v, time %v", len(got), info.Mode(), info.ModTime())
	}

	must("mkdir", f.Mkdir(at("d")))
	must("rename", f.Rename(at("a"), at("d/b")))
	must("symlink", f.Symlink("d", at("l")))
	if target, err := os.Readlink(at("l")); target != "d" {
		t.Errorf("the link leads to %q, %v", target, err)
	}
	link, err := f.Lstat(at("l"))
	must("lstat", err)
	through, err := f.Stat(at("l"))
	must("stat", err)
	if !link.Link || link.Folder || !through.Folder || through.Link || link.Owner == nil || link.Owner.User != uint32(os.Getuid()) {
		t.Errorf("the link is %+v and leads to %+v", link, through)
	}
	must("remove", f.Remove(at("l")))
	if _, err := f.Lstat(at("l")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a removed link: %v", err)
	}
	if home, err := f.Home(); err != nil || !filepath.IsAbs(home) {
		t.Errorf("the home folder is %q, %v", home, err)
	}
}

// A server that breaks off or talks nonsense ends every call, now and later.
func TestFilesBrokenOff(t *testing.T) {
	version := []byte{0, 0, 0, 5, sftpVersion, 0, 0, 0, 3}
	for name, last := range map[string][]byte{"ends": nil, "sends too much": {0xff, 0xff, 0xff, 0xff, 1}, "sends an empty packet": {0, 0, 0, 0, 1}, "sends half a number": {0, 0, 0, 2, sftpStatus, 1}} {
		f := talk(t, func(c io.ReadWriteCloser) {
			_, _, _ = readPacket(c)
			_, _ = c.Write(version)
			_, _, _ = readPacket(c)
			_, _ = c.Write(last)
			_ = c.Close()
		})
		for range 2 {
			if err := f.Remove("/x"); !errors.Is(err, ErrSFTPClosed) {
				t.Errorf("a server that %s: %v", name, err)
			}
		}
	}
	f := talk(t, func(c io.ReadWriteCloser) {
		_, _, _ = readPacket(c)
		_, _ = c.Write(version)
		for range 2 { // an answer of another kind, and one with half of its fields
			_, body, _ := readPacket(c)
			_, _ = c.Write(append([]byte{0, 0, 0, 9, sftpAttrs}, append(body[:4:4], 0, 0, 0, attrMode)...))
		}
	})
	if _, err := f.Create("/x", 0); err == nil {
		t.Error("attributes passed for a handle")
	}
	if _, err := f.Lstat("/x"); err == nil {
		t.Error("half of the attributes passed")
	}
}
