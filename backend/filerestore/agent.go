package filerestore

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// machine is a virtual machine whose guest agent does the work.
type machine struct {
	client *proxmox.Client
	conn   proxmox.Connection
	guest  guest
	// private hides the address of the cluster from a tenant that only has
	// virtual datacenters there.
	private bool
}

func (m machine) ask(ctx context.Context, command string, r proxmox.Request) (any, error) {
	r.Path = m.guest.path() + "/agent/" + command
	v, err := ask(ctx, m.client, m.conn, r)
	err = agentError(ctx, err)
	var lost *proxmox.ConnError
	if errors.As(err, &lost) {
		err = stop{hide(m.private, lost)}
	}
	return v, err
}

var agentGone = regexp.MustCompile(`(?i)guest agent is not running|not running|no qemu guest agent|timed out|timeout|econn|ehostunreach|enotfound|aborted|cancel`)

// agentError marks a failure that every later call would meet as well.
func agentError(ctx context.Context, err error) error {
	var lost *proxmox.ConnError
	if err != nil && (ctx.Err() != nil || errors.As(err, &lost) || agentGone.MatchString(err.Error())) {
		return stop{err}
	}
	return err
}

// result is how a program in the guest ended.
type result struct {
	code     int
	out, err string
}

// why explains a failure.
func (r result) why() string {
	if said := strings.TrimSpace(r.err); said != "" {
		return said
	}
	return "exit code " + strconv.Itoa(r.code)
}

// refusal words a failure, and says when the script itself refused.
func (r result) refusal(what string) error {
	if r.code == exitLink || r.code == exitFolder {
		what += ": refused, "
	} else {
		what += ": "
	}
	return errors.New(what + r.why())
}

const (
	usualWait = 2 * time.Minute
	shortWait = 30 * time.Second
)

// run starts a program in the guest and waits until it ends. A string goes in as it is,
// and everything else as JSON.
func (m machine) run(ctx context.Context, command []string, input any, within time.Duration) (result, error) {
	send := row{"command": command}
	if text, plain := input.(string); plain {
		send["input-data"] = text
	} else if input != nil {
		var text bytes.Buffer
		e := json.NewEncoder(&text)
		e.SetEscapeHTML(false)
		if err := e.Encode(input); err != nil {
			return result{}, err
		}
		send["input-data"] = strings.TrimSuffix(text.String(), "\n")
	}
	started, err := m.ask(ctx, "exec", proxmox.Request{Method: "POST", Body: send})
	if err != nil {
		return result{}, err
	}
	fields, _ := started.(row)
	pid, ok := fields["pid"].(float64)
	if !ok {
		return result{}, stop{errors.New("Guest agent exec returned no pid")}
	}
	end := time.Now().Add(within)
	for wait := 100 * time.Millisecond; ; wait = min(time.Second, 2*wait) {
		answer, err := m.ask(ctx, "exec-status?pid="+loose.Text(pid), proxmox.Request{})
		if err != nil {
			return result{}, err
		}
		if state, _ := answer.(row); loose.Truthy(state["exited"]) {
			r := result{code: -1, out: loose.Text(state["out-data"]), err: loose.Text(state["err-data"])}
			if code, ok := loose.Whole(state["exitcode"]); ok {
				r.code = code
			}
			return r, nil
		}
		if time.Now().After(end) {
			return result{}, fmt.Errorf("Guest command timed out after %d s", int(within.Seconds()))
		}
		select {
		case <-ctx.Done():
			return result{}, stop{ctx.Err()}
		case <-time.After(wait):
		}
	}
}

var linuxNames = []string{
	"debian", "ubuntu", "centos", "rhel", "fedora", "alpine", "arch", "opensuse", "suse",
	"mint", "manjaro", "rocky", "alma", "oracle", "gentoo", "slackware", "nixos",
}

// systemOf returns the kind of system the agent reports, "" for another one.
func systemOf(info row) string {
	id, name := strings.ToLower(loose.Text(info["id"])), strings.ToLower(loose.Text(info["name"]))
	if id == "mswindows" || strings.Contains(name, "windows") {
		return windows
	}
	for _, known := range linuxNames {
		if strings.Contains(id, known) || strings.Contains(name, known) {
			return "linux"
		}
	}
	if strings.Contains(name, "linux") {
		return "linux"
	}
	return ""
}

// needed are the commands an agent can be told to refuse, and which it must not.
var needed = []string{"guest-exec", "guest-exec-status", "guest-file-open", "guest-file-write", "guest-file-close"}

type systemInfo struct{ system, label, kernel string }

// detect finds out whether the agent answers, may do the work, and on what.
func (m machine) detect(ctx context.Context) (s systemInfo, err error) {
	if _, err := m.ask(ctx, "ping", proxmox.Request{Method: "POST"}); err != nil {
		return s, fmt.Errorf("Guest agent not reachable: %w", err)
	}
	tells := true
	// An old agent does not know "info". What it refuses then shows later.
	if answer, err := m.ask(ctx, "info", proxmox.Request{}); err == nil {
		info, _ := answer.(row)
		if inner, ok := info["result"].(row); ok && inner["supported_commands"] != nil {
			info = inner
		}
		if commands := objects(info["supported_commands"]); len(commands) > 0 {
			may := map[string]bool{}
			for _, c := range commands {
				may[loose.Text(c["name"])] = c["enabled"] != false
			}
			var blocked []string
			for _, name := range needed {
				if !may[name] {
					blocked = append(blocked, name)
				}
			}
			if len(blocked) > 0 {
				return s, fmt.Errorf("The guest agent of this VM blocks %s (qemu-ga allow/block list). Allow them in the agent configuration or restore over SSH.", strings.Join(blocked, ", "))
			}
			tells = may["guest-get-osinfo"]
		}
	}
	unknown := errors.New("The guest agent blocks guest-get-osinfo and the VM OS type is not set: cannot tell Linux from Windows")
	if tells {
		answer, err := m.ask(ctx, "get-osinfo", proxmox.Request{})
		if err == nil {
			info, _ := answer.(row)
			if inner, ok := info["result"].(row); ok {
				info = inner
			}
			s = systemInfo{system: systemOf(info), label: "unknown", kernel: loose.Text(info["kernel-release"])}
			for _, field := range []string{"id", "name", "pretty-name"} { // the last one is the best
				if text := loose.Text(info[field]); text != "" {
					s.label = text
				}
			}
			if s.system == "" {
				return s, fmt.Errorf("Unsupported guest OS %q: only Linux and Windows guests are supported", s.label)
			}
			return s, nil
		}
		unknown = fmt.Errorf("Guest agent get-osinfo failed: %w", err)
	}
	config, _ := ask(ctx, m.client, m.conn, proxmox.Request{Path: m.guest.path() + "/config"})
	fields, _ := config.(row)
	switch kind := loose.Text(fields["ostype"]); {
	case strings.HasPrefix(kind, "win"):
		return systemInfo{system: windows, label: "Windows (" + kind + ")"}, nil
	case kind == "l24" || kind == "l26":
		return systemInfo{system: "linux", label: "Linux"}, nil
	}
	return s, unknown
}

// testAgent tells what the guest is.
func testAgent(ctx context.Context, m machine) (row, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second) // a proxy in front may give up after 60
	defer cancel()
	s, err := m.detect(ctx)
	if err != nil {
		return nil, err
	}
	details := row{"os": s.label}
	if s.kernel != "" {
		details["kernel"] = s.kernel
	}
	out := row{"ok": true, "os": s.system, "details": details}
	command := shell(hostnameScript)
	if s.system == windows {
		command = powerShell(hostnameScript)
	}
	if r, err := m.run(ctx, command, nil, shortWait); err == nil && strings.TrimSpace(r.out) != "" {
		out["hostname"] = strings.TrimSpace(r.out)
	}
	return out, nil
}

// overAgent writes through the guest agent, which is root in the guest and
// follows links when it writes a file. So everything is first written to a folder
// only root can enter, and then moved.
type overAgent struct {
	machine
	info     systemInfo
	most     int64 // bytes of the job
	parallel int
	note     func(string)

	written int64
	files   int
	staging string
	made    map[string]bool
}

func newOverAgent(ctx context.Context, m machine, most int64, parallel int, note func(string)) (*overAgent, error) {
	info, err := m.detect(ctx)
	if err != nil {
		return nil, err
	}
	return &overAgent{machine: m, info: info, most: most, parallel: max(1, parallel), note: note, made: map[string]bool{}}, nil
}

func (w *overAgent) system() string   { return w.info.system }
func (w *overAgent) describe() string { return "QEMU guest agent, " + w.info.label }
func (w *overAgent) atOnce() int      { return 1 }

// do runs a script. sh gets args and PowerShell gets input.
func (w *overAgent) do(ctx context.Context, s script, args []string, input any, within time.Duration) (result, error) {
	if w.info.system == windows {
		return w.run(ctx, powerShell(s), input, within)
	}
	return w.run(ctx, shell(s, args...), nil, within)
}

type pathInput struct {
	Path string `json:"path"`
}

func (w *overAgent) exists(ctx context.Context, path string) (bool, error) {
	r, err := w.do(ctx, existsScript, []string{path}, pathInput{path}, usualWait)
	if err != nil || r.code == 0 || r.code == 1 {
		return err == nil && r.code == 0, err
	}
	return false, fmt.Errorf("Cannot stat %s: %s", path, r.why())
}

func (w *overAgent) folder(ctx context.Context, path string) error {
	if w.made[path] {
		return nil
	}
	r, err := w.do(ctx, folderScript, []string{path}, pathInput{path}, usualWait)
	if err != nil {
		return err
	}
	if r.code != 0 {
		return r.refusal("Cannot create directory " + path)
	}
	w.made[path] = true
	return nil
}

const stagingRoot = "/var/lib/.pxc-restore"

var (
	stagingLinux   = regexp.MustCompile(`^` + regexp.QuoteMeta(stagingRoot) + `/job-[A-Za-z0-9]{8}$`)
	stagingWindows = regexp.MustCompile(`(?i)^[A-Za-z]:\\.+pxc-restore-[0-9a-f]{32}$`)
)

// stage returns the folder of this job, whose name the guest makes up.
func (w *overAgent) stage(ctx context.Context) (string, error) {
	if w.staging != "" {
		return w.staging, nil
	}
	r, err := w.do(ctx, stagingScript, []string{stagingRoot, "job-XXXXXXXX"}, struct{}{}, shortWait)
	if err != nil {
		return "", err
	}
	lines := strings.FieldsFunc(strings.TrimSpace(r.out), func(c rune) bool { return c == '\r' || c == '\n' })
	form := stagingLinux
	if w.info.system == windows {
		form = stagingWindows
	}
	if r.code != 0 || len(lines) == 0 || !form.MatchString(lines[len(lines)-1]) {
		why := strings.TrimSpace(r.out)
		if why == "" || strings.TrimSpace(r.err) != "" {
			why = r.why()
		}
		return "", stop{errors.New("Cannot create the staging directory in the guest: " + why)}
	}
	w.staging = lines[len(lines)-1]
	w.note("Staging directory " + w.staging)
	return w.staging, nil
}

const (
	agentChunk = 46080 // base64 makes it 61440 characters, the most Proxmox takes
	joinAtOnce = 128
)

func (w *overAgent) send(ctx context.Context, path string, content []byte) error {
	_, err := w.ask(ctx, "file-write", proxmox.Request{Method: "POST", Timeout: time.Minute,
		Body: row{"file": path, "content": base64.StdEncoding.EncodeToString(content), "encode": 0}})
	return err
}

func (w *overAgent) write(ctx context.Context, path string, body io.Reader, m meta, overwrite bool, done func(int)) error {
	staging, err := w.stage(ctx)
	if err != nil {
		return err
	}
	w.files++
	number := strconv.Itoa(w.files)
	staged := join(w.info.system, staging, number+".file")
	p := &parts{w: w, target: staged, name: func(i int) string { return join(w.info.system, staging, fmt.Sprintf("%s.%08d", number, i)) }, done: done, free: make(chan struct{}, w.parallel)}
	if err := p.write(ctx, body); err != nil {
		return err
	}
	return w.place(ctx, staged, path, m, overwrite)
}

// parts writes one file. A short one goes in one call. A longer one goes in
// parts, some at the same time because each call takes about a second, which are
// then joined in their order.
type parts struct {
	w      *overAgent
	target string
	name   func(int) string
	done   func(int)

	free    chan struct{}
	sent    sync.WaitGroup
	mu      sync.Mutex
	failure error
	waiting []string // parts to join
}

func (p *parts) write(ctx context.Context, body io.Reader) error {
	defer p.sent.Wait()
	first, second := make([]byte, agentChunk), make([]byte, agentChunk)
	n, end := readChunk(body, first)
	if end != nil && end != io.EOF {
		return end
	}
	first = first[:n]
	if end == nil {
		n, end = readChunk(body, second)
		if end != nil && end != io.EOF {
			return end
		}
		second = second[:n]
	} else {
		second = nil
	}
	if len(second) == 0 {
		if err := p.account(len(first)); err != nil {
			return err
		}
		if err := p.w.send(ctx, p.target, first); err != nil {
			return err
		}
		p.done(len(first))
		return nil
	}
	count := 0
	for _, chunk := range [][]byte{first, second} {
		if err := p.add(ctx, count, chunk); err != nil {
			return err
		}
		count++
	}
	for end == nil {
		chunk := make([]byte, agentChunk)
		if n, end = readChunk(body, chunk); end != nil && end != io.EOF {
			return end
		}
		if n > 0 {
			if err := p.add(ctx, count, chunk[:n]); err != nil {
				return err
			}
			count++
		}
	}
	return p.join(ctx)
}

// account counts the bytes against the limit of the job.
func (p *parts) account(n int) error {
	p.w.written += int64(n)
	if p.w.written > p.w.most {
		return stop{fmt.Errorf("Agent transfer limit reached (%d MiB per job): use the SSH method for larger restores", mebibytes(p.w.most))}
	}
	return nil
}

func (p *parts) failed() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.failure
}

func (p *parts) add(ctx context.Context, number int, chunk []byte) error {
	if err := ctx.Err(); err != nil {
		return stop{err}
	}
	if err := p.account(len(chunk)); err != nil {
		return err
	}
	p.free <- struct{}{}
	if err := p.failed(); err != nil {
		return err
	}
	name := p.name(number)
	p.waiting = append(p.waiting, name)
	p.sent.Go(func() {
		defer func() { <-p.free }()
		if err := p.w.send(ctx, name, chunk); err != nil {
			p.mu.Lock()
			if p.failure == nil {
				p.failure = err
			}
			p.mu.Unlock()
			return
		}
		p.done(len(chunk))
	})
	if len(p.waiting) >= joinAtOnce {
		return p.join(ctx)
	}
	return nil
}

func (p *parts) join(ctx context.Context) error {
	p.sent.Wait()
	if err := p.failed(); err != nil || len(p.waiting) == 0 {
		return err
	}
	names := p.waiting
	p.waiting = nil
	r, err := p.w.do(ctx, joinScript, append([]string{p.target}, names...), struct {
		Target string   `json:"target"`
		Parts  []string `json:"parts"`
	}{p.target, names}, max(usualWait, time.Duration(len(names))*5*time.Second))
	if err == nil && r.code != 0 {
		err = fmt.Errorf("Cannot assemble %s: %s", p.target, r.why())
	}
	return err
}

// arguments writes attributes as the scripts take them.
func arguments(m meta) (mode, owner, at string) {
	if m.Mode != nil {
		mode = strconv.FormatUint(uint64(*m.Mode&0o7777), 8)
	}
	if m.Owner != nil {
		owner = fmt.Sprintf("%d:%d", m.Owner.User, m.Owner.Group)
	}
	if m.Time != nil {
		at = strconv.FormatInt(m.Time.Unix(), 10)
	}
	return mode, owner, at
}

// place sets the attributes of a finished file and moves it to its place.
func (w *overAgent) place(ctx context.Context, staged, path string, m meta, overwrite bool) error {
	mode, owner, at := arguments(m)
	replace := "0"
	if overwrite {
		replace = "1"
	}
	r, err := w.do(ctx, placeScript, []string{staged, path, mode, owner, at, replace}, struct {
		Staged    string `json:"staged"`
		Target    string `json:"target"`
		Time      string `json:"mtime"`
		Overwrite bool   `json:"overwrite"`
	}{staged, path, at, overwrite}, time.Minute)
	if err == nil && r.code != 0 {
		err = r.refusal("Cannot move the restored file onto " + path)
	}
	return err
}

func (w *overAgent) set(ctx context.Context, path string, m meta) {
	mode, owner, at := arguments(m)
	if w.info.system == windows || mode+owner+at == "" {
		return
	}
	_, _ = w.run(ctx, shell(setScript, path, mode, owner, at), nil, shortWait)
}

func (w *overAgent) link(ctx context.Context, path, target string, owner *nodessh.Owner) error {
	_, who, _ := arguments(meta{Owner: owner})
	r, err := w.run(ctx, shell(linkScript, path, target, who), nil, shortWait)
	if err == nil && r.code != 0 {
		err = r.refusal("Cannot create symlink " + path)
	}
	return err
}

func (w *overAgent) owner(ctx context.Context, path string) *nodessh.Owner {
	if w.info.system == windows {
		return nil
	}
	r, err := w.run(ctx, shell(ownerScript, path), nil, shortWait)
	var o nodessh.Owner
	if err != nil || r.code != 0 {
		return nil
	}
	if n, _ := fmt.Sscanf(r.out, "%d:%d", &o.User, &o.Group); n != 2 {
		return nil
	}
	return &o
}

func (w *overAgent) home(ctx context.Context) string {
	if w.info.system == windows {
		return ""
	}
	r, err := w.run(ctx, shell(homeScript), nil, shortWait)
	if home := strings.TrimSpace(r.out); err == nil && r.code == 0 && strings.HasPrefix(home, "/") {
		return home
	}
	return ""
}

// close removes what was staged, also after the job was cancelled.
func (w *overAgent) close(warn func(string)) {
	if w.staging == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := w.do(ctx, removeScript, []string{w.staging}, pathInput{w.staging}, time.Minute); err != nil {
		warn("Staging directory " + w.staging + " could not be removed: " + err.Error())
	}
}

func mebibytes(n int64) int64 { return (n + 1<<19) >> 20 }
