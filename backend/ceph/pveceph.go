package ceph

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// pveceph waits for its task, and an OSD on a large disk takes longer than a
// request may last. So it runs detached, with its output in a file of the SSH
// account, and the request looks for the task it started. When it fails before
// there is a task, the file says why.

const logFolder = "$HOME/.cache/proxcenter"

// taskEvery and taskWait are how often and how long a request looks for the
// task.
var taskEvery, taskWait = time.Second, 20 * time.Second

func installArgs(release, repository string) []string {
	return []string{"/usr/bin/pveceph", "install", "--version", release, "--repository", repository}
}

func words(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = nodessh.Quote(a)
	}
	return strings.Join(quoted, " ")
}

// rightsCommand asks whether the account may run a command. It runs nothing.
func rightsCommand(args []string) string {
	return `if [ "$(id -u)" = 0 ]; then echo PXC_OK; elif command -v sudo >/dev/null 2>&1 && sudo -n -l ` + words(args) + ` >/dev/null 2>&1; then echo PXC_OK; else echo PXC_NO; fi`
}

func detachedCommand(args []string, tag string, yes bool) string {
	inner := nodessh.AsRoot(words(args)) + ` > "$1" 2>&1; echo "PXC_EXIT:$?" >> "$1"`
	if yes { // apt asks, and there is nobody to answer
		inner = "yes | " + inner
	}
	return strings.Join([]string{
		`D="` + logFolder + `"`,
		`mkdir -p "$D" && chmod 700 "$D" || { echo PXC_NO_LOGDIR; exit 1; }`,
		`L="$D/` + tag + `.log"`,
		`rm -f "$L" && : > "$L" || { echo PXC_NO_LOGDIR; exit 1; }`,
		"nohup sh -c " + nodessh.Quote(inner) + ` pxc "$L" > /dev/null 2>&1 &`,
		"echo PXC_STARTED",
	}, "\n")
}

func logCommand(tag string) string {
	path := `"` + logFolder + "/" + tag + `.log"`
	return "if [ -f " + path + " ]; then tail -n 200 " + path + "; else echo PXC_NO_LOG; fi"
}

const installingCommand = `if pgrep -f "pveceph [i]nstall" >/dev/null 2>&1; then echo PXC_RUNNING; else echo PXC_IDLE; fi`

var notWord = regexp.MustCompile(`[^a-z0-9]+`)

// tagOf names the file of a command about something, such as a disk.
func tagOf(prefix, subject string) string {
	tag := prefix + "-" + strings.TrimSuffix(strings.TrimPrefix(notWord.ReplaceAllString(strings.ToLower(subject), "-"), "-"), "-")
	return tag[:min(len(tag), 64)]
}

var exitCode = regexp.MustCompile(`PXC_EXIT:(\d+)`)

// exitIn finds how the command ended, with ok false while it runs.
func exitIn(log string) (code string, ok bool) {
	m := exitCode.FindStringSubmatch(log)
	if m == nil {
		return "", false
	}
	return cmp.Or(strings.TrimLeft(m[1], "0"), "0"), true
}

// lastLines returns the end of what the command printed.
func lastLines(log string, n int) string {
	lines := slices.DeleteFunc(strings.Split(log, "\n"), func(l string) bool { return strings.TrimSpace(l) == "" || exitCode.MatchString(l) })
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// shell runs commands on one node.
type shell struct {
	r    *request
	ctx  context.Context
	conn nodessh.Connection
	node string
	at   nodessh.Target
}

func (r *request) shell(node string) (*shell, error) {
	s := &shell{r: r, ctx: r.Context(), node: node, conn: nodessh.Connection{ID: r.conn.ID, BaseURL: r.conn.BaseURL, BehindProxy: r.conn.BehindProxy}}
	if r.R.Method != http.MethodGet {
		s.ctx = r.lasting()
	}
	at, err := r.SSHNodes.Endpoint(s.ctx, s.conn, node)
	s.at = at.Target
	return s, err
}

func (s *shell) run(op nodessh.Op, line string) (nodessh.Result, error) {
	return s.r.SSH.Run(s.ctx, s.r.id, s.at, nodessh.Command{Op: op, Line: line, AsAccount: op == nodessh.OpCephProvision})
}

func (s *shell) provision(line string) (nodessh.Result, error) {
	return s.run(nodessh.OpCephProvision, line)
}

// allows tells whether the account may run a command: "ok", "missing-rule",
// "ssh-disabled" or "unreachable", with why for the last one.
func (s *shell) allows(args []string) (verdict, why string, err error) {
	result, err := s.provision(rightsCommand(args))
	switch {
	case err != nil:
		return "", "", err
	case !result.Success && strings.Contains(strings.ToLower(result.Error), "ssh not enabled"):
		return "ssh-disabled", "", nil
	case !result.Success:
		return "unreachable", result.Error, nil
	case strings.Contains(result.Output, "PXC_OK"):
		return "ok", "", nil
	}
	return "missing-rule", "", nil
}

// ready checks that the right machine answers and that the account may run the
// command there.
func (s *shell) ready(args []string) error {
	err := s.r.SSH.VerifyTarget(s.ctx, s.conn, s.node, s.at)
	var other *nodessh.WrongTargetError
	if errors.As(err, &other) {
		return coded(other.Status, "SSH_UNREACHABLE", other.Message, nil)
	}
	if err != nil {
		return err
	}
	verdict, why, err := s.allows(args)
	if err != nil {
		return err
	}
	switch verdict {
	case "ok":
		return nil
	case "ssh-disabled":
		return coded(http.StatusPreconditionFailed, "SSH_DISABLED", "SSH is not enabled for this connection", nil)
	case "missing-rule":
		return coded(http.StatusPreconditionFailed, "SUDO_RULE_MISSING", "The SSH account may not run this pveceph command: grant it the ceph-provisioning sudo profile (Settings > SSH commands)", nil)
	}
	return coded(http.StatusBadGateway, "SSH_UNREACHABLE", nodessh.TargetError(s.node, s.at, why), nil)
}

// launch starts a command that goes on without the request.
func (s *shell) launch(args []string, tag string, yes bool) error {
	result, err := s.provision(detachedCommand(args, tag, yes))
	if err != nil {
		return err
	}
	why := ""
	switch {
	case !result.Success:
		why = cmp.Or(result.Error, "Failed to start pveceph")
	case strings.Contains(result.Output, "PXC_NO_LOGDIR"):
		why = "The SSH account cannot write its log directory " + logFolder + " on the node"
	case !strings.Contains(result.Output, "PXC_STARTED"):
		why = "pveceph did not start on the node"
	default:
		return nil
	}
	return coded(http.StatusBadGateway, "SSH_FAILED", why, nil)
}

// log reads the output of a command, with ok false when there is none.
func (s *shell) log(tag string) (log string, ok bool) {
	result, err := s.provision(logCommand(tag))
	if err != nil || !result.Success || strings.TrimSpace(result.Output) == "PXC_NO_LOG" {
		return "", false
	}
	return result.Output, true
}

// job is a command that makes a task in Proxmox.
type job struct {
	args             []string
	tag, kind, about string // the last two name the task
}

// perform runs a job once and answers with its task. The command goes on when
// the task takes too long to appear.
func (s *shell) perform(j job) error {
	// The clocks of the node and this server may differ a little.
	path := at(s.node, "/tasks?typefilter="+j.kind+"&since="+strconv.FormatInt(time.Now().Unix()-30, 10)+"&source=all&limit=20")
	tasks := func() []string {
		var out []string
		for _, t := range list(s.r.try(path)) {
			t := rec(t)
			if upid, ok := t["upid"].(string); ok && t["type"] == j.kind && t["id"] == j.about {
				out = append(out, upid)
			}
		}
		return out
	}
	old := tasks()
	if err := s.launch(j.args, j.tag, false); err != nil {
		return err
	}
	for until := time.Now().Add(taskWait); ; time.Sleep(taskEvery) {
		for _, upid := range tasks() {
			if !slices.Contains(old, upid) {
				return s.r.data(Row{"upid": upid, "node": s.node})
			}
		}
		log, _ := s.log(j.tag)
		code, ended := exitIn(log)
		if ended && code != "0" {
			return coded(http.StatusUnprocessableEntity, "PVECEPH_FAILED", "pveceph failed", Row{"output": cmp.Or(lastLines(log, 20), "pveceph exited with code "+code)})
		}
		if ended || !time.Now().Before(until) {
			return s.r.JSON(http.StatusAccepted, Row{"data": Row{"pending": true, "node": s.node}})
		}
	}
}

// install starts the installation of the packages. It takes minutes, so the
// page reads its log with installation.
func install(r *request) error {
	o, err := r.body()
	if err != nil {
		return err
	}
	release, repository := o.String("version"), o.String("repository")
	if !slices.Contains(releases, release) {
		return bad("Ceph version must be tentacle or squid")
	}
	if !slices.Contains([]string{"enterprise", "no-subscription", "manual"}, repository) {
		return bad("Repository must be enterprise, no-subscription or manual")
	}
	s, err := r.reach()
	if err != nil {
		return err
	}
	args := installArgs(release, repository)
	if err := s.ready(args); err != nil {
		return err
	}
	running, err := s.provision(installingCommand)
	if err != nil {
		return err
	}
	if running.Success && strings.Contains(running.Output, "PXC_RUNNING") {
		return coded(http.StatusConflict, "INSTALL_RUNNING", "A Ceph installation is already running on this node", nil)
	}
	if err := s.launch(args, "ceph-install", true); err != nil {
		return err
	}
	return r.data(Row{"started": true, "node": r.node})
}

// reach loads the connection, checks that the cluster has the node, and finds
// its SSH address.
func (r *request) reach() (*shell, error) {
	if err := r.load(); err != nil {
		return nil, err
	}
	if err := r.known(r.node); err != nil {
		return nil, err
	}
	return r.shell(r.node)
}

func installation(r *request) error {
	s, err := r.reach()
	if err != nil {
		return err
	}
	log, ok := s.log("ceph-install")
	state := "UNKNOWN"
	if ok {
		state = "RUNNING"
		if code, ended := exitIn(log); ended {
			state = map[bool]string{true: "COMPLETED", false: "FAILED"}[code == "0"]
		}
	}
	return r.data(Row{"status": state, "logs": lastLines(log, 40)})
}
