package filerestore

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Two ways to work. Over SSH, each item is one download that flows into the
// guest. An agent takes a few KB in each call, so there every file is a short
// download of its own, kept on disk while the guest takes it, and the tree is
// listed first to know how much it is.

// jobs are the jobs of this server.
type jobs struct {
	mu      sync.Mutex
	stops   map[string]context.CancelFunc
	running int
	waiting []*turn
}

type turn struct {
	most  int
	ready chan struct{}
}

func (l *jobs) add(id string, stop context.CancelFunc) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.stops[id] = stop
}

func (l *jobs) remove(id string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.stops, id)
}

func (l *jobs) has(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.stops[id] != nil
}

// cancel stops a job, and reports whether it is one of this server.
func (l *jobs) cancel(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	stop := l.stops[id]
	if stop != nil {
		stop()
	}
	return stop != nil
}

// enter waits until fewer than most jobs run. Call leave after it, unless it
// fails.
func (l *jobs) enter(ctx context.Context, most int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	if l.running < most {
		l.running++
		l.mu.Unlock()
		return nil
	}
	t := &turn{most, make(chan struct{})}
	l.waiting = append(l.waiting, t)
	l.mu.Unlock()
	select {
	case <-t.ready:
		return nil
	case <-ctx.Done():
	}
	l.mu.Lock()
	for i, w := range l.waiting {
		if w == t {
			l.waiting = append(l.waiting[:i], l.waiting[i+1:]...)
			l.mu.Unlock()
			return ctx.Err()
		}
	}
	l.mu.Unlock()
	l.leave() // its turn came just now
	return ctx.Err()
}

func (l *jobs) leave() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.running--
	for i, t := range l.waiting {
		if l.running < t.most {
			l.waiting = append(l.waiting[:i], l.waiting[i+1:]...)
			l.running++
			close(t.ready)
			return
		}
	}
}

// progress is what changes while a job works.
type progress struct {
	status                 string
	system                 *string
	done, read             int64
	total                  *int64
	files, skipped, failed int
	current                *string
	err                    *string
}

// job is a restore that is under way. Its credentials are only here.
type job struct {
	*api.Kit
	jobs     *jobs
	id       string
	request  request
	backup   backup
	conn     proxmox.Connection // of the guest
	settings settings.GuestRestore
	// opaque hides why SSH failed from a caller who is held to the guest.
	opaque bool
	who    audit.Entry // the row for the end, but for the outcome

	to    destination
	w     writer
	sent  sync.WaitGroup // files on their way
	slots chan struct{}

	saving sync.Mutex
	mu     sync.Mutex
	progress
	log     []line
	changed bool
	broken  error // from a file on its way, for the whole job
}

// storable takes out what PostgreSQL refuses in a text. A name in an archive or
// the output of a guest can hold any bytes, and one of them must not keep the
// state of the job from being stored.
func storable(text string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(text, "\x00", ""), "\uFFFD")
}

func (j *job) note(level, text string) {
	text = storable(proxmox.HideHosts(text, j.conn.HideHosts))
	if level == "error" {
		j.Log.Error("file restore", "job", j.id, "problem", text)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	j.log = append(j.log, line{web.Time{Time: now()}, level, text})
	j.log = j.log[max(0, len(j.log)-mostLines):]
}

func (j *job) notef(level, format string, args ...any) { j.note(level, fmt.Sprintf(format, args...)) }

func (j *job) update(change func(*progress)) {
	j.mu.Lock()
	defer j.mu.Unlock()
	change(&j.progress)
	j.changed = true
}

func (j *job) at(path string) {
	path = storable(path)
	j.update(func(p *progress) { p.current = &path })
}

func (j *job) fail(what string, err error) {
	j.note("error", what+": "+err.Error())
	j.update(func(p *progress) { p.failed++ })
}

func (j *job) skip(text string) {
	j.note("warn", text)
	j.update(func(p *progress) { p.skipped++ })
}

// save stores the state. It goes on after the job was cancelled.
func (j *job) save(more string, args ...any) {
	j.saving.Lock() // or an older state could come after a newer one
	defer j.saving.Unlock()
	j.mu.Lock()
	p := j.progress
	log, err := json.Marshal(j.log)
	j.changed = false
	j.mu.Unlock()
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, err = j.DB.Exec(ctx, `UPDATE guest_file_restore_jobs SET status = $2, guest_os = $3, bytes_done = $4, bytes_read = $5, bytes_total = $6, files_done = $7,
			files_skipped = $8, files_failed = $9, current_path = $10, error = $11, log = $12::text::jsonb, updated_at = $13`+more+` WHERE id = $1`,
			append([]any{j.id, p.status, p.system, p.done, p.read, p.total, p.files, p.skipped, p.failed, p.current, p.err, string(log), now()}, args...)...)
	}
	if err != nil {
		j.Log.Error("cannot store the state of a file restore", "job", j.id, "error", err)
	}
}

// keepSaving stores the state each second while it changes, until stop.
func (j *job) keepSaving() (stop func()) {
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
			}
			j.mu.Lock()
			changed := j.changed
			j.mu.Unlock()
			if changed {
				j.save("")
			}
		}
	}()
	return func() { close(done); <-ended }
}

// run does the whole job and stores how it ended.
func (j *job) run(ctx context.Context) {
	defer j.jobs.remove(j.id)
	stopSaving := func() {}
	entered := false
	err := func() (err error) {
		defer func() {
			if p := recover(); p != nil { // one bad archive must not end the server
				j.Log.Error("a file restore panicked", "job", j.id, "panic", p)
				err = errors.New("Internal error")
			}
		}()
		if err := j.jobs.enter(ctx, j.settings.Jobs); err != nil {
			return err
		}
		entered = true
		j.update(func(p *progress) { p.status = "running" })
		j.notef("info", "Restoring %d item(s) from %s into %s/%d via %s", len(j.request.Items), j.request.Source.label(), j.request.Guest.Type, j.request.Guest.VMID, j.request.Method)
		j.save(`, started_at = $14`, now())
		stopSaving = j.keepSaving()
		if err := j.connect(ctx); err != nil {
			return err
		}
		if j.request.Method == "agent" {
			return j.staged(ctx)
		}
		return j.streamed(ctx)
	}()

	switch {
	case err != nil && ctx.Err() != nil:
		j.note("warn", "Cancelled by the operator")
		j.update(func(p *progress) { p.status = "cancelled" })
	case err != nil:
		j.note("error", err.Error())
		text := storable(proxmox.HideHosts(err.Error(), j.conn.HideHosts))
		j.update(func(p *progress) { p.status, p.err = "failed", &text })
	default:
		j.update(func(p *progress) {
			if p.status = "completed"; p.failed > 0 {
				p.status = "completed_with_errors"
			}
		})
	}
	j.sent.Wait()
	if j.w != nil {
		j.w.close(func(text string) { j.note("warn", text) })
	}
	if entered {
		j.jobs.leave()
	}
	stopSaving()
	j.update(func(p *progress) { p.current = nil })
	level, p := "info", j.progress
	if p.status == "failed" {
		level = "error"
	}
	j.notef(level, "%s: %d restored, %d skipped, %d failed, %d bytes", p.status, p.files, p.skipped, p.failed, p.done)
	j.save(`, completed_at = $14`, now())

	row := j.who
	row.Status = map[string]string{"completed": audit.Success, "failed": audit.Failure}[p.status]
	if row.Status == "" {
		row.Status = audit.Warning
	}
	if p.err != nil {
		row.Error = *p.err
	}
	row.Details = map[string]any{"operation": "restore_files_to_guest", "phase": "end", "status": p.status, "method": j.request.Method, "guestOs": p.system,
		"filesDone": p.files, "filesSkipped": p.skipped, "filesFailed": p.failed, "bytesDone": p.done, "bytesRead": p.read}
	if _, err := j.Audit.Record(context.Background(), row); err != nil {
		j.Log.Error("cannot audit the end of a file restore", "job", j.id, "error", err)
	}
}

// connect opens the way into the guest and settles where the files go.
func (j *job) connect(ctx context.Context) error {
	if j.request.Method == "agent" {
		w, err := newOverAgent(ctx, machine{j.Proxmox, j.conn, j.request.Guest, j.backup.private}, j.settings.AgentMost, j.settings.AgentParallel, func(text string) { j.note("info", text) })
		if err != nil {
			return err
		}
		j.w = w
	} else {
		w, err := newOverSSH(ctx, *j.request.SSH, time.Duration(j.settings.ConnectSeconds)*time.Second)
		if err != nil {
			if class, _ := sshFailure(err); j.opaque && tellsOfPorts(class) {
				err = errors.New(notConnected)
			}
			return err
		}
		j.w = w
	}
	j.slots = make(chan struct{}, j.w.atOnce())
	system := j.w.system()
	j.update(func(p *progress) { p.system = &system })
	j.note("info", "Connected: "+j.w.describe())
	j.to = j.request.To
	if j.to.Mode == "custom" {
		usual := j.settings.FolderWindows
		var err error
		if system != windows {
			if usual, err = j.atHome(ctx, j.settings.FolderLinux); err != nil {
				return err
			}
		}
		if j.to.Path, err = j.atHome(ctx, cmp.Or(j.to.Path, usual)); err != nil {
			return err
		}
		j.note("info", "Destination folder: "+j.to.Path)
	}
	j.save("")
	return nil
}

// atHome replaces the "~" of a folder with the home of the account that writes.
func (j *job) atHome(ctx context.Context, folder string) (string, error) {
	if !isHome(folder) {
		return folder, nil
	}
	if j.w.system() == windows {
		return "", fmt.Errorf("%q: ~ is only understood on Linux guests, use a drive path", folder)
	}
	home := j.w.home(ctx)
	if home == "" {
		return "", fmt.Errorf("Cannot tell the home folder of the guest account to resolve %q", folder)
	}
	return strings.TrimRight(home, "/") + folder[1:], nil
}

func (j *job) target(of item, rel string) string {
	return j.to.target(j.w.system(), j.request.Source.Kind, of.Path, rel)
}

func (j *job) open(ctx context.Context, path string, folder bool) (*download, error) {
	return j.backup.open(ctx, path, folder, time.Duration(j.settings.StallSeconds)*time.Second,
		func(n int) { j.update(func(p *progress) { p.read += int64(n) }) },
		func(text string) { j.note("warn", text) })
}

// ends reports whether an error ends the job.
func ends(ctx context.Context, err error) bool {
	var s stop
	return ctx.Err() != nil || errors.As(err, &s)
}

// streamed restores each item as one download.
func (j *job) streamed(ctx context.Context) error {
	for _, it := range j.request.Items {
		kind := "File"
		if it.Folder {
			kind = "Directory"
		}
		j.note("info", kind+" "+it.Path)
		if err := j.transfer(ctx, it, it, "", false); err != nil {
			return err
		}
		j.sent.Wait()
		if err := j.trouble(); err != nil {
			return err
		}
	}
	return nil
}

// trouble returns what a file on its way met that ends the job.
func (j *job) trouble() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.broken
}

// transfer opens a download and writes what is in it. part is the item, or one
// file below it, which goes to rel. Without rel, the names in the archive say
// where. Only what ends the job is an error.
func (j *job) transfer(ctx context.Context, of, part item, rel string, stage bool) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	from, err := j.open(ctx, part.Path, part.Folder)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		j.fail("Cannot open "+part.Path, err)
		return nil
	}
	defer from.Close()
	err = entries(from, part, func(why, name string) { j.skip("Skipped " + name + " (" + why + ")") }, func(e entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := j.trouble(); err != nil {
			return err
		}
		if rel != "" {
			e.path = rel
		}
		if err := j.restore(ctx, of, e, stage); err != nil {
			if ends(ctx, err) {
				return err
			}
			j.fail(e.path, err)
		}
		return nil
	})
	if err != nil && !ends(ctx, err) {
		j.fail(part.Path, err)
		return nil
	}
	return err
}

const smallFile = 1 << 20 // is kept in memory while it is written

// restore writes one entry.
func (j *job) restore(ctx context.Context, of item, e entry, stage bool) error {
	path := j.target(of, e.path)
	j.at(path)
	if e.kind == "directory" {
		// One that is there already keeps its mode and owner. The time is left out,
		// because the files in it would change it again.
		there, err := j.w.exists(ctx, path)
		if err != nil {
			return err
		}
		if err := j.w.folder(ctx, path); err != nil {
			return err
		}
		if !there {
			j.w.set(ctx, path, meta{Mode: e.meta.Mode, Owner: e.meta.Owner})
		}
		return nil
	}
	if e.kind == "symlink" && j.w.system() == windows {
		j.skip("Symlink skipped on Windows: " + path)
		return nil
	}
	if err := j.w.folder(ctx, folderOf(j.w.system(), path)); err != nil {
		return err
	}
	if j.request.Conflict != "overwrite" {
		there, err := j.w.exists(ctx, path)
		if err != nil {
			return err
		}
		if there && (e.kind == "symlink" || j.request.Conflict == "skip") { // a second link would help nobody
			j.note("info", "Exists, skipped: "+path)
			j.update(func(p *progress) { p.skipped++ })
			return nil
		}
		if there {
			if path, err = j.freeName(ctx, path); err != nil {
				return err
			}
			j.note("info", "Exists, restored as "+path)
		}
	}
	if e.kind == "symlink" {
		if err := j.w.link(ctx, path, e.link, e.meta.Owner); err != nil {
			return err
		}
		j.update(func(p *progress) { p.files++ })
		return nil
	}
	if stage {
		f, size, err := spool(j.settings.Spool, e.body, e.size, j.settings.SpoolFree)
		if err != nil {
			return err
		}
		defer f.Close()
		return j.write(ctx, path, f, e.meta, size)
	}
	if j.w.atOnce() == 1 || e.size < 0 || e.size > smallFile {
		return j.write(ctx, path, e.body, e.meta, e.size)
	}
	// The next entry can only be read after this one, so a small file is taken
	// into memory and written while the archive goes on.
	content, err := io.ReadAll(e.body)
	if err != nil {
		return archiveError(err)
	}
	j.slots <- struct{}{}
	j.sent.Go(func() {
		defer func() { <-j.slots }()
		err := j.write(ctx, path, bytes.NewReader(content), e.meta, e.size)
		if err == nil {
			return
		}
		if ends(ctx, err) {
			j.mu.Lock()
			defer j.mu.Unlock()
			if j.broken == nil {
				j.broken = err
			}
			return
		}
		j.fail(e.path, err)
	})
	return nil
}

func (j *job) freeName(ctx context.Context, path string) (string, error) {
	for n := range mostCopies + 1 {
		name := copyName(j.w.system(), path, j.settings.Prefix, n)
		there, err := j.w.exists(ctx, name)
		if err != nil || !there {
			return name, err
		}
	}
	return "", errors.New("No free name next to " + path)
}

// write writes a file and counts it. What did not reach its place does not count.
func (j *job) write(ctx context.Context, path string, body io.Reader, m meta, size int64) error {
	var written int64 // guarded by j.mu
	count := func(n int) { j.update(func(p *progress) { written += int64(n); p.done += int64(n) }) }
	if err := j.w.write(ctx, path, body, m, j.request.Conflict == "overwrite", count); err != nil {
		j.update(func(p *progress) { p.done -= written })
		return err
	}
	if size >= 0 && written != size { // never take half a file for a restored one
		return fmt.Errorf("Truncated: %d of %d bytes written to %s", written, size, path)
	}
	j.update(func(p *progress) { p.files++ })
	return nil
}

// staged lists every folder first, which tells the size, and then restores file
// after file.
func (j *job) staged(ctx context.Context) error {
	type plan struct {
		item
		leaves []leaf
	}
	var plans []plan
	total, listed, known := int64(0), 0, true
	for _, it := range j.request.Items {
		p := plan{item: it}
		if it.Folder {
			err := j.backup.walk(ctx, it.Path, func(l leaf) {
				p.leaves = append(p.leaves, l)
				total += l.size
				listed++
				if listed%500 == 0 {
					j.at(l.path)
				}
			})
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				j.fail("Cannot list "+it.Path, err)
				continue
			}
		} else if it.Size != nil {
			total += *it.Size
		} else {
			known = false
		}
		plans = append(plans, p)
	}
	j.update(func(p *progress) {
		if p.total = nil; known {
			p.total = &total
		}
	})
	if listed > 0 {
		j.notef("info", "%d entries listed, %d bytes to restore", listed, total)
	}
	if total > j.settings.AgentMost {
		return fmt.Errorf("The selection weighs %d bytes, above the guest agent limit of %d MiB per job: use the SSH method for this restore", total, mebibytes(j.settings.AgentMost))
	}
	j.save("")

	for _, p := range plans {
		if !p.Folder {
			j.note("info", "File "+p.Path)
			if err := j.transfer(ctx, p.item, p.item, "", true); err != nil {
				return err
			}
			continue
		}
		j.notef("info", "Directory %s (%d entries)", p.Path, len(p.leaves))
		root := baseName(p.Path)
		if err := j.folder(ctx, p.item, p.Path, root); err != nil {
			if ends(ctx, err) {
				return err
			}
			j.fail(root, err)
			continue
		}
		above := strings.TrimSuffix(strings.TrimRight(p.Path, "/"), root)
		for _, l := range p.leaves {
			rel := strings.TrimPrefix(l.path, above)
			switch l.kind {
			case "directory":
				if err := j.folder(ctx, p.item, l.path, rel); err != nil {
					if ends(ctx, err) {
						return err
					}
					j.fail(rel, err)
				}
			case "other":
				j.skip("Skipped " + rel + " (not a regular file, directory or symlink)")
			default:
				if err := j.transfer(ctx, p.item, item{Path: l.path, Size: &l.size}, rel, true); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// folder makes one folder of a listed tree, with the mode and owner it had. One
// that is there already stays as it is.
func (j *job) folder(ctx context.Context, of item, from, rel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	path := j.target(of, rel)
	j.at(path)
	there, err := j.w.exists(ctx, path)
	if err != nil {
		return err
	}
	if err := j.w.folder(ctx, path); err != nil || there {
		return err
	}
	m, known, err := j.attributes(ctx, from)
	if err != nil {
		return err
	}
	if known {
		j.w.set(ctx, path, m)
		return nil
	}
	// That of the folder above, so that a home folder does not go to root.
	if owner := j.w.owner(ctx, folderOf(j.w.system(), path)); owner != nil {
		j.w.set(ctx, path, meta{Owner: owner})
		j.note("warn", rel+": attributes not available from the backup, owner inherited from the parent directory")
	}
	return nil
}

var enough = errors.New("enough")

// attributes returns the mode and owner of a folder in the backup. They are at
// the start of its download, which then ends. A Backup Server may leave them out.
func (j *job) attributes(ctx context.Context, folder string) (m meta, known bool, err error) {
	from, err := j.open(ctx, folder, true)
	if err == nil {
		defer from.Close()
		err = entries(from, item{Path: folder, Folder: true}, func(string, string) {}, func(e entry) error {
			if known = e.kind == "directory" && e.path == baseName(folder); known {
				m = meta{Mode: e.meta.Mode, Owner: e.meta.Owner}
			}
			return enough
		})
	}
	if ctx.Err() != nil {
		return m, false, ctx.Err()
	}
	if err != nil && !errors.Is(err, enough) {
		j.note("warn", "Cannot read the attributes of "+folder+": "+err.Error())
	}
	return m, known, nil
}
