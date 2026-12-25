package filerestore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// overSSH writes with the credentials an operator gave for one job.
type overSSH struct {
	guest *nodessh.Guest
	files *nodessh.Files
	os    string
	label string
	user  string
	uid   *uint32 // of the user, on a POSIX system

	made map[string]bool // folders that are known to be there
}

func newOverSSH(ctx context.Context, l login, within time.Duration) (*overSSH, error) {
	g, err := nodessh.DialGuest(ctx, l.access(), within)
	if err != nil {
		return nil, err
	}
	w := &overSSH{guest: g, user: l.User, made: map[string]bool{}}
	if w.os, w.label, err = g.System(ctx); err == nil {
		w.files, err = g.Files()
	}
	if err != nil {
		g.Close()
		return nil, err
	}
	if w.os != windows {
		if id, ok := g.UserID(ctx); ok {
			w.uid = &id
		}
	}
	return w, nil
}

func (w *overSSH) system() string { return w.os }

func (w *overSSH) describe() string {
	return fmt.Sprintf("SSH/SFTP as %s, %s, host key %s", w.user, w.label, w.guest.HostKey)
}

func (w *overSSH) atOnce() int { return 32 }

func (w *overSSH) close(func(string)) { w.guest.Close() }

// at writes a path as SFTP has it: "C:\a" is "/C:/a".
func (w *overSSH) at(path string) string {
	if w.os == windows {
		return "/" + strings.ReplaceAll(path, `\`, "/")
	}
	return path
}

func failed(what string, err error) error {
	err = fmt.Errorf("%s: %w", what, err)
	if errors.Is(err, nodessh.ErrSFTPClosed) {
		return stop{err}
	}
	return err
}

// look returns what is at a path, without following a link.
func (w *overSSH) look(path string) (info nodessh.FileInfo, there bool, err error) {
	info, err = w.files.Lstat(w.at(path))
	if errors.Is(err, fs.ErrNotExist) {
		return info, false, nil
	}
	if err != nil {
		return info, false, failed("Cannot stat "+path, err)
	}
	return info, true, nil
}

func (w *overSSH) exists(_ context.Context, path string) (bool, error) {
	_, there, err := w.look(path)
	return there, err
}

// trusted reports whether a link in a path may be followed: that of root or of
// the user itself. Another user could lead the restore away with one.
func (w *overSSH) trusted(owner *nodessh.Owner) bool {
	return w.os != windows && owner != nil && (owner.User == 0 || w.uid != nil && owner.User == *w.uid)
}

func (w *overSSH) folder(ctx context.Context, path string) error {
	if w.made[path] {
		return nil
	}
	at := ""
	for _, name := range strings.FieldsFunc(path, func(r rune) bool { return r == '/' || r == '\\' && w.os == windows }) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if w.os != windows {
			at += "/" + name
		} else if at == "" {
			at = name
		} else {
			at += `\` + name
		}
		if w.made[at] || w.os == windows && driveAlone.MatchString(at) {
			continue
		}
		info, there, err := w.look(at)
		if err != nil {
			return err
		}
		if !there {
			if refused := w.files.Mkdir(w.at(at)); refused == nil {
				w.made[at] = true
				continue
			} else if info, there, err = w.look(at); err != nil { // the guest may have made it meanwhile
				return err
			} else if !there {
				return failed("Cannot create directory "+at, refused)
			}
		}
		if info.Link {
			if !w.trusted(info.Owner) {
				owner := "?"
				if info.Owner != nil {
					owner = fmt.Sprint(info.Owner.User)
				}
				return fmt.Errorf("Cannot use %s: it is a symlink owned by uid %s", at, owner)
			}
			if info, err = w.files.Stat(w.at(at)); err != nil {
				return failed("Cannot stat "+at, err)
			}
		}
		if !info.Folder {
			return fmt.Errorf("%s exists and is not a directory", at)
		}
		w.made[at] = true
	}
	w.made[path] = true
	return nil
}

const (
	packetSize = 32<<10 - 256 // what every server takes in one packet
	onTheWay   = 64           // packets without an answer, so that a round trip does not set the pace
)

func (w *overSSH) write(ctx context.Context, path string, body io.Reader, m meta, overwrite bool, done func(int)) error {
	info, there, err := w.look(path)
	switch {
	case err != nil:
		return err
	case there && info.Link && !overwrite:
		return fmt.Errorf("Cannot write %s: refused, it is a symlink", path)
	case there && info.Folder:
		return fmt.Errorf("Cannot write %s: refused, it is a directory", path)
	}
	var random [8]byte
	_, _ = rand.Read(random[:]) // it never fails
	partial := join(w.os, folderOf(w.os, path), ".pxc-"+hex.EncodeToString(random[:]))
	mode := uint32(0o644)
	if w.os != windows && m.Mode != nil {
		mode = *m.Mode
	}
	file, err := w.files.Create(w.at(partial), mode)
	if err != nil {
		return failed("Cannot create "+partial, err)
	}
	if err := w.fill(ctx, file, body, done); err != nil {
		_ = file.Close()
		_ = w.files.Remove(w.at(partial))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return failed("Cannot write "+partial, err)
	}
	// While the file is open and still has its secret name. The owner goes last
	// and alone: only root may set it.
	if w.os == windows {
		m.Mode = nil
	}
	_ = file.Set(meta{Mode: m.Mode, Time: m.Time})
	if w.ownsFiles() {
		_ = file.Set(meta{Owner: m.Owner})
	}
	if err := file.Close(); err != nil {
		_ = w.files.Remove(w.at(partial))
		return failed("Cannot write "+partial, err)
	}
	return w.move(partial, path)
}

// ownsFiles reports whether the user may give files away.
func (w *overSSH) ownsFiles() bool { return w.os != windows && w.user == "root" }

// fill sends the content. Packets overlap, and the first failure ends it.
func (w *overSSH) fill(ctx context.Context, file *nodessh.File, body io.Reader, done func(int)) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	var sent sync.WaitGroup
	defer sent.Wait()
	free := make(chan struct{}, onTheWay)
	buffer := make([]byte, packetSize)
	for at := int64(0); ; {
		n, err := readChunk(body, buffer)
		if err != nil && err != io.EOF {
			return err
		}
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
		if n > 0 {
			free <- struct{}{}
			wait := file.WriteAt(buffer[:n], at)
			at += int64(n)
			sent.Go(func() {
				defer func() { <-free }()
				if err := wait(); err != nil {
					cancel(err)
					return
				}
				done(n)
			})
		}
		if err == io.EOF {
			sent.Wait()
			return context.Cause(ctx)
		}
	}
}

// move puts a finished file in its place.
func (w *overSSH) move(partial, path string) error {
	from, to := w.at(partial), w.at(path)
	if w.files.Rename(from, to) == nil || w.files.Replace(from, to) == nil {
		return nil
	}
	// There is a file already, and the server cannot replace it in one step.
	err := w.files.Remove(to)
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		if err = w.files.Rename(from, to); err == nil {
			return nil
		}
	}
	_ = w.files.Remove(from)
	return failed("Cannot move "+partial+" into place", err)
}

func (w *overSSH) set(_ context.Context, path string, m meta) {
	if info, there, err := w.look(path); err != nil || !there || info.Link || w.os == windows {
		return
	}
	if m.Mode != nil {
		_ = w.files.Set(w.at(path), meta{Mode: m.Mode})
	}
	if m.Owner != nil && w.ownsFiles() {
		_ = w.files.Set(w.at(path), meta{Owner: m.Owner})
	}
}

// link makes a link. SFTP cannot give one away: it belongs to the user.
func (w *overSSH) link(_ context.Context, path, target string, _ *nodessh.Owner) error {
	info, there, err := w.look(path)
	if err != nil {
		return err
	}
	if there && info.Folder {
		return fmt.Errorf("Cannot create symlink %s: refused, it is a directory", path)
	}
	if there {
		if err := w.files.Remove(w.at(path)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return failed("Cannot create symlink "+path, err)
		}
	}
	if err := w.files.Symlink(target, w.at(path)); err != nil {
		return failed("Cannot create symlink "+path, err)
	}
	return nil
}

func (w *overSSH) owner(context.Context, string) *nodessh.Owner { return nil }

func (w *overSSH) home(context.Context) string {
	home, err := w.files.Home()
	if w.os == windows || err != nil || !strings.HasPrefix(home, "/") {
		return ""
	}
	return home
}

// Why a connection failed, without the text of the socket.
var (
	refusedLogin  = regexp.MustCompile(`(?i)authentication methods failed|authentication failed|permission denied|cannot parse privateKey|encrypted private key|bad passphrase|passphrase`)
	noAnswer      = regexp.MustCompile(`(?i)timed out|timeout|ETIMEDOUT`)
	notReached    = regexp.MustCompile(`(?i)ECONNREFUSED|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|ECONNRESET|connection closed|Connection lost`)
	unknownSystem = regexp.MustCompile(`(?i)unsupported guest os`)
)

// sshFailure returns the kind of a failure and what to say about it.
func sshFailure(err error) (class, message string) {
	switch said := err.Error(); {
	case strings.Contains(said, nodessh.HostKeyMismatch):
		return "host_key", nodessh.HostKeyMismatch
	case refusedLogin.MatchString(said):
		return "auth_failed", "SSH authentication failed: check the user name, password or private key"
	case noAnswer.MatchString(said):
		return "timeout", "SSH connection timed out"
	case notReached.MatchString(said):
		return "unreachable", "SSH host unreachable: check the address, the port and the firewall"
	case unknownSystem.MatchString(said):
		return "unsupported_os", "Unsupported guest OS over SSH: only Linux and Windows guests are supported"
	}
	return "error", "SSH connection failed"
}

// notConnected is all that a caller learns who is held to the guest, or the test
// of a connection could be used to look for open ports. What only an SSH server
// can answer stays exact.
const notConnected = "Could not connect to the SSH host"

func tellsOfPorts(class string) bool {
	return class == "unreachable" || class == "timeout" || class == "error"
}

// testSSH signs in and tells what the guest is, or only shows its host key.
func testSSH(ctx context.Context, l login, within time.Duration) (row, error) {
	if l.OnlyKey {
		key, err := nodessh.GuestKey(ctx, l.Host, l.Port, within)
		return row{"ok": true, "hostKeyFingerprint": key}, err
	}
	g, err := nodessh.DialGuest(ctx, l.access(), within)
	if err != nil {
		return nil, err
	}
	defer g.Close()
	system, label, err := g.System(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := g.Files(); err != nil {
		return nil, err
	}
	out := row{"ok": true, "os": system, "hostKeyFingerprint": g.HostKey, "details": row{"fingerprint": g.HostKey, "os": label}}
	if name := g.Hostname(ctx); name != "" {
		out["hostname"] = name
	}
	return out, nil
}
