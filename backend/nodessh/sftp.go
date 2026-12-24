package nodessh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Files changes the files of a guest over SFTP, version 3. It has only what a
// restore needs. The usual library cannot create a file with its mode, nor set
// the times of an open one, and either would give another user of the guest a
// moment to read or redirect what is restored.
//
// All methods can be used at the same time.
type Files struct {
	out io.Writer
	end io.Closer

	send    sync.Mutex // one packet at a time
	mu      sync.Mutex
	last    uint32
	waiting map[uint32]chan answer
	broken  error
}

type answer struct {
	kind byte
	body []byte // after the number of the request
}

const (
	sftpInit, sftpVersion                   = 1, 2
	sftpOpen, sftpClose                     = 3, 4
	sftpWrite                               = 6
	sftpLstat                               = 7
	sftpSetstat, sftpFsetstat               = 9, 10
	sftpRemove, sftpMkdir                   = 13, 14
	sftpRealpath, sftpStat                  = 16, 17
	sftpRename, sftpSymlink                 = 18, 20
	sftpStatus, sftpHandle                  = 101, 102
	sftpName, sftpAttrs                     = 104, 105
	sftpExtended                            = 200
	attrSize, attrOwner, attrMode, attrTime = 1, 2, 4, 8

	mostPacket = 256 << 10
)

var (
	// ErrSFTPClosed means that the connection is gone.
	ErrSFTPClosed = errors.New("SSH connection closed")
	errPacket     = errors.New("the guest sent a damaged SFTP packet")
)

// SFTPError is a refusal of the guest, in its own words.
type SFTPError struct {
	Code    uint32
	Message string
}

func (e *SFTPError) Error() string { return e.Message }

// Is lets errors.Is find a file that is not there.
func (e *SFTPError) Is(target error) bool { return e.Code == 2 && target == fs.ErrNotExist }

// Files opens the SFTP server of the guest. Closing the guest closes it.
func (g *Guest) Files() (*Files, error) {
	fail := func(why string) (*Files, error) { return nil, errors.New("SFTP not available: " + why) }
	session, err := g.client.NewSession()
	if err != nil {
		return fail(message(err))
	}
	out, err := session.StdinPipe()
	if err != nil {
		return fail(message(err))
	}
	in, err := session.StdoutPipe()
	if err != nil {
		return fail(message(err))
	}
	if err := session.RequestSubsystem("sftp"); err != nil {
		_ = session.Close()
		return fail("Unable to start subsystem: sftp")
	}
	// The connection as a whole has a limit on silence, so this cannot hang.
	f, err := greet(in, out, session)
	if err != nil {
		_ = session.Close()
		return fail("no SFTP server answered")
	}
	return f, nil
}

// greet agrees on the version and starts to read answers.
func greet(in io.Reader, out io.Writer, end io.Closer) (*Files, error) {
	f := &Files{out: out, end: end, waiting: map[uint32]chan answer{}}
	if err := f.packet(sftpInit, ssh.Marshal(numberField{3})); err != nil {
		return nil, err
	}
	if kind, _, err := readPacket(in); err != nil || kind != sftpVersion {
		return nil, errPacket
	}
	go f.read(in)
	return f, nil
}

func (f *Files) packet(kind byte, body []byte) error {
	p := make([]byte, 5, 5+len(body))
	binary.BigEndian.PutUint32(p, uint32(1+len(body)))
	p[4] = kind
	f.send.Lock()
	defer f.send.Unlock()
	_, err := f.out.Write(append(p, body...))
	return err
}

func readPacket(r io.Reader) (kind byte, body []byte, err error) {
	var head [5]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size < 1 || size > mostPacket {
		return 0, nil, errPacket
	}
	body = make([]byte, size-1)
	_, err = io.ReadFull(r, body)
	return head[4], body, err
}

// read hands the answers to those who wait for them, until the end.
func (f *Files) read(in io.Reader) {
	for {
		kind, body, err := readPacket(in)
		if err == nil && len(body) < 4 {
			err = errPacket
		}
		f.mu.Lock()
		if err != nil {
			f.broken = ErrSFTPClosed
			for _, w := range f.waiting {
				close(w)
			}
			clear(f.waiting)
			f.mu.Unlock()
			_ = f.end.Close()
			return
		}
		id := binary.BigEndian.Uint32(body)
		if w := f.waiting[id]; w != nil {
			w <- answer{kind, body[4:]}
			delete(f.waiting, id)
		}
		f.mu.Unlock()
	}
}

// ask sends a request, whose fields are ssh.Marshal's, and returns how to wait
// for the answer.
func (f *Files) ask(kind byte, fields ...any) (wait func() (answer, error)) {
	w := make(chan answer, 1)
	f.mu.Lock()
	if f.broken != nil {
		f.mu.Unlock()
		return func() (answer, error) { return answer{}, ErrSFTPClosed }
	}
	f.last++
	id := f.last
	f.waiting[id] = w
	f.mu.Unlock()

	body := binary.BigEndian.AppendUint32(nil, id)
	for _, field := range fields {
		body = append(body, ssh.Marshal(field)...)
	}
	if err := f.packet(kind, body); err != nil {
		f.mu.Lock()
		delete(f.waiting, id)
		f.mu.Unlock()
		return func() (answer, error) { return answer{}, ErrSFTPClosed }
	}
	return func() (answer, error) {
		a, ok := <-w
		if !ok {
			return a, ErrSFTPClosed
		}
		if a.kind != sftpStatus {
			return a, nil
		}
		var s struct {
			Code uint32
			Rest []byte `ssh:"rest"`
		}
		if err := ssh.Unmarshal(a.body, &s); err != nil {
			return a, errPacket
		}
		if s.Code == 0 {
			return a, nil
		}
		var said struct {
			Message string
			Rest    []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(s.Rest, &said) != nil || said.Message == "" { // some servers send no text
			said.Message = fmt.Sprintf("SFTP error %d", s.Code)
		}
		return a, &SFTPError{s.Code, said.Message}
	}
}

// do sends a request that is answered by a status alone.
func (f *Files) do(kind byte, fields ...any) error {
	a, err := f.ask(kind, fields...)()
	if err == nil && a.kind != sftpStatus {
		return errPacket
	}
	return err
}

type (
	textField   struct{ Text string }
	numberField struct{ N uint32 }
)

// Attributes are what to set on a file. Nil fields stay as they are.
type Attributes struct {
	Mode  *uint32 // with the setuid, setgid and sticky bits
	Owner *Owner
	Time  *time.Time
}

// Owner is who a file belongs to.
type Owner struct{ User, Group uint32 }

func (a Attributes) empty() bool { return a == Attributes{} }

func (a Attributes) fields() []any {
	flags, fields := uint32(0), []any{nil}
	if a.Owner != nil {
		flags |= attrOwner
		fields = append(fields, *a.Owner)
	}
	if a.Mode != nil {
		flags |= attrMode
		fields = append(fields, numberField{*a.Mode & 0o7777})
	}
	if a.Time != nil {
		flags |= attrTime
		at := uint32(a.Time.Unix())
		fields = append(fields, struct{ Accessed, Changed uint32 }{at, at})
	}
	fields[0] = numberField{flags}
	return fields
}

// FileInfo is what is at a path.
type FileInfo struct {
	Folder, Link bool
	Owner        *Owner // nil when the guest does not say
}

func (f *Files) stat(kind byte, name string) (FileInfo, error) {
	a, err := f.ask(kind, textField{name})()
	if err != nil {
		return FileInfo{}, err
	}
	var info FileInfo
	b := a.body
	next := func() (n uint32) {
		if len(b) < 4 {
			err = errPacket
			return 0
		}
		n, b = binary.BigEndian.Uint32(b), b[4:]
		return n
	}
	if a.kind != sftpAttrs {
		return info, errPacket
	}
	flags := next()
	if flags&attrSize != 0 {
		next()
		next()
	}
	if flags&attrOwner != 0 {
		info.Owner = &Owner{next(), next()}
	}
	if flags&attrMode != 0 {
		kind := next() & 0o170000
		info.Folder, info.Link = kind == 0o040000, kind == 0o120000
	}
	return info, err
}

// Stat looks at a path, through a link.
func (f *Files) Stat(name string) (FileInfo, error) { return f.stat(sftpStat, name) }

// Lstat looks at a path, and at a link itself.
func (f *Files) Lstat(name string) (FileInfo, error) { return f.stat(sftpLstat, name) }

// Mkdir makes a folder.
func (f *Files) Mkdir(name string) error { return f.do(sftpMkdir, textField{name}, numberField{0}) }

// Remove deletes a file or a link.
func (f *Files) Remove(name string) error { return f.do(sftpRemove, textField{name}) }

// Rename moves a file. Most servers refuse when the target is there.
func (f *Files) Rename(from, to string) error {
	return f.do(sftpRename, textField{from}, textField{to})
}

// Replace moves a file over whatever is at the target, on servers that can.
func (f *Files) Replace(from, to string) error {
	return f.do(sftpExtended, textField{"posix-rename@openssh.com"}, textField{from}, textField{to})
}

// Symlink makes a link. OpenSSH takes the two paths in this order, against the
// draft of the protocol, and others follow it.
func (f *Files) Symlink(target, name string) error {
	return f.do(sftpSymlink, textField{target}, textField{name})
}

// Set sets the attributes of a path, through a link.
func (f *Files) Set(name string, a Attributes) error {
	return f.do(sftpSetstat, append([]any{textField{name}}, a.fields()...)...)
}

// Home returns where SFTP starts, the home folder of the account.
func (f *Files) Home() (string, error) {
	a, err := f.ask(sftpRealpath, textField{"."})()
	var names struct {
		Count uint32
		Name  string
		Rest  []byte `ssh:"rest"`
	}
	if err != nil {
		return "", err
	}
	if a.kind != sftpName || ssh.Unmarshal(a.body, &names) != nil {
		return "", errPacket
	}
	return names.Name, nil
}

// File is a file that is being written.
type File struct {
	f      *Files
	handle textField
}

// Create makes a file with a mode. It fails when there is anything at the path,
// even a link.
func (f *Files) Create(name string, mode uint32) (*File, error) {
	const write, create, exclusive = 2, 8, 32
	a, err := f.ask(sftpOpen, append([]any{textField{name}, numberField{write | create | exclusive}}, Attributes{Mode: &mode}.fields()...)...)()
	if err != nil {
		return nil, err
	}
	file := &File{f: f}
	if a.kind != sftpHandle || ssh.Unmarshal(a.body, &file.handle) != nil {
		return nil, errPacket
	}
	return file, nil
}

// WriteAt sends a part of the file and returns how to wait until it is written.
// p can be used again at once.
func (o *File) WriteAt(p []byte, at int64) (wait func() error) {
	answered := o.f.ask(sftpWrite, o.handle, struct {
		At   uint64
		Data []byte
	}{uint64(at), p})
	return func() error { _, err := answered(); return err }
}

// Set sets the attributes of the open file.
func (o *File) Set(a Attributes) error {
	if a.empty() {
		return nil
	}
	return o.f.do(sftpFsetstat, append([]any{o.handle}, a.fields()...)...)
}

// Close closes the file.
func (o *File) Close() error { return o.f.do(sftpClose, o.handle) }
