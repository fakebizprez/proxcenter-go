package engine

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/migrations"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
)

// node is the node of the target cluster that does the work.
type node struct {
	*job
	name string
	at   nodessh.Target
	op   nodessh.Op
	// prefix starts each line that the node writes to the log.
	prefix string
	// quiet leaves the names of new volumes to the caller.
	quiet bool
}

func (n *node) log(l level, format string, args ...any) {
	n.job.log(l, "%s", n.prefix+fmt.Sprintf(format, args...))
}

var q = nodessh.Quote

// openNode finds the node of the target.
func (j *job) openNode(op nodessh.Op) error {
	at, err := migrations.NodeAddress(j.ctx, j.DB, j.conn, j.want.Node)
	if err != nil {
		return err
	}
	j.node = &node{job: j, name: j.want.Node, at: at, op: op}
	return nil
}

// as is the node for commands of another operation of the SSH catalog.
func (n *node) as(op nodessh.Op) *node { return &node{n.job, n.name, n.at, op, n.prefix, n.quiet} }

// send runs a command. Zero means the usual 30 seconds. An error means that it
// was not tried or that the server stops.
func (n *node) send(c nodessh.Command) (nodessh.Result, error) {
	c.Op = n.op
	return n.SSH.Run(n.ctx, n.conn.ID, n.at, c)
}

// sh runs a command and returns how it went. One that could not be sent has
// failed.
func (n *node) sh(line string, within time.Duration) nodessh.Result {
	r, err := n.send(nodessh.Command{Line: line, Timeout: within})
	if err != nil && r.Error == "" {
		r = nodessh.Result{Error: err.Error()}
	}
	return r
}

// feed runs a command that reads its input.
func (n *node) feed(line, input string) nodessh.Result {
	r, err := n.send(nodessh.Command{Line: line, Stdin: input})
	if err != nil && r.Error == "" {
		r = nodessh.Result{Error: err.Error()}
	}
	return r
}

// read returns what a command that only looks prints, or "".
func (n *node) read(line string) string { return strings.TrimSpace(n.sh(line, 0).Output) }

// said is what a failed command says, its error first.
func said(r nodessh.Result) string { return cmp.Or(r.Error, r.Output) }

// printed is what a failed command says, its output first.
func printed(r nodessh.Result, otherwise string) string {
	return strings.TrimSpace(cmp.Or(r.Output, r.Error, otherwise))
}

// has reports whether a program is on the node.
func (n *node) has(program string) bool {
	r := n.sh("which "+program, 0)
	return r.Success && strings.TrimSpace(r.Output) != ""
}

// writeScript is the command that writes a script on the node. mark ends it.
func writeScript(path, body, mark string) (string, error) {
	for line := range strings.Lines(body) {
		if strings.TrimSuffix(line, "\n") == mark {
			return "", errors.New("script body contains the heredoc delimiter")
		}
	}
	return "cat > " + q(path) + " << '" + mark + "'\n" + body + "\n" + mark, nil
}

// detached runs a program in a process group of its own, which goes on after
// the command has returned, and prints the id of the group.
func detached(line string) string {
	return "nohup bash -c " + q("exec setsid bash -c "+q(line)) + " > /dev/null 2>&1 & echo $!"
}

var pidForm = regexp.MustCompile(`^[1-9]\d{0,9}$`)

// startedGroup reads the id of a process group that detached started.
func startedGroup(r nodessh.Result) (pid string, ok bool) {
	pid = strings.TrimSpace(r.Output)
	return pid, r.Success && pidForm.MatchString(pid) && pid != "1"
}

// stopGroup ends a process group, by force after some seconds.
func stopGroup(pid string, grace int) string {
	g := "-" + pid
	return fmt.Sprintf(`kill -TERM %[1]s 2>/dev/null; i=0; while kill -0 %[1]s 2>/dev/null && [ $i -lt %[2]d ]; do sleep 0.5; i=$((i+1)); done; if kill -0 %[1]s 2>/dev/null; then kill -KILL %[1]s 2>/dev/null; echo KILLED; else echo STOPPED; fi`, g, grace*2)
}

const copyGrace = 5 // seconds

// The status of a pipeline of two, that of the first when it failed.
const keepStatus = `__PS=("${PIPESTATUS[@]}")`

func writeStatus(file string) string {
	return `if [ "${__PS[0]}" -ne 0 ]; then echo "${__PS[0]}" > "` + file + `"; else echo "${__PS[1]:-1}" > "` + file + `"; fi`
}

// How a program that runs on the node by itself stands.
const (
	running = iota
	exited
	unknown
)

var digits = regexp.MustCompile(`^\d+$`)

// standing reads the file in which a program leaves its exit code.
func standing(r nodessh.Result) (state, code int, why string) {
	out := strings.TrimSpace(r.Output)
	switch {
	case r.Success && out == "RUNNING":
		return running, 0, ""
	case r.Success && digits.MatchString(out):
		code, err := strconv.Atoi(out)
		if err != nil {
			code = 1
		}
		return exited, code, ""
	case r.Error != "":
		return unknown, 0, r.Error
	case out != "":
		return unknown, 0, `unexpected output "` + out[:min(len(out), 80)] + `"`
	}
	return unknown, 0, "empty output"
}

// mostLost is how many looks in a row may fail before a copy is given up.
const mostLost = 5

// program is a script that runs on the node by itself.
type program struct {
	pid   string
	exit  string        // file with its exit code
	files string        // what to remove when it is given up, as words of rm -f
	every time.Duration // between two looks
	limit time.Duration // 0 for none
	late  string        // the error at the limit
	// look shows the progress. It comes before the look at the exit code when
	// first is set. Errors end the run.
	look  func() error
	first bool
	// deaf programs go on after a cancellation, because they clean up.
	deaf bool
}

// follow waits for a program and returns its exit code. When it is given up,
// also after a cancellation, the program is stopped first.
func (n *node) follow(p program) (int, error) {
	start, lost := time.Now(), 0
	stop := func(err error) (int, error) {
		n.sh(stopGroup(p.pid, copyGrace)+"; rm -f "+p.files, 0)
		return 0, err
	}
	for {
		if err := n.check(); err != nil && (!p.deaf || n.ctx.Err() != nil) {
			return stop(err)
		}
		if p.limit > 0 && time.Since(start) > p.limit {
			return stop(errors.New(p.late))
		}
		sleep := n.sleep
		if p.deaf {
			sleep = n.wait
		}
		if sleep(p.every) != nil {
			continue
		}
		if p.first && p.look != nil {
			if err := p.look(); err != nil {
				return stop(err)
			}
		}
		state, code, why := standing(n.sh(`cat "`+p.exit+`" 2>/dev/null || echo RUNNING`, 0))
		if state == unknown {
			if lost++; lost >= mostLost {
				return stop(fmt.Errorf("Lost contact with the Proxmox node while monitoring the transfer (%d consecutive SSH failures, last: %s)", lost, why))
			}
			n.log(warn, "Progress poll failed (%s); retrying (%d/%d)", why, lost, mostLost)
			continue
		}
		lost = 0
		if !p.first && p.look != nil {
			if err := p.look(); err != nil {
				return stop(err)
			}
		}
		if state == exited {
			return code, nil
		}
	}
}

// begin writes a script and starts it. what is what fails when it cannot.
func (n *node) begin(path, body, mark, what string) (pid string, err error) {
	line, err := writeScript(path, body, mark)
	if err != nil {
		return "", err
	}
	if r := n.sh(line, 0); !r.Success {
		return "", fmt.Errorf("Failed to %s: %s", what, said(r))
	}
	return n.launch(path, what)
}

func (n *node) launch(path, what string) (pid string, err error) {
	r := n.sh(detached("bash "+q(path)), 0)
	pid, ok := startedGroup(r)
	if !ok {
		return "", fmt.Errorf("Failed to %s: %s", what, said(r))
	}
	return pid, nil
}

// bytesIn reads a number that a command prints, or 0.
func (n *node) bytesIn(line string) int64 {
	size, _ := strconv.ParseInt(leadingNumber.FindString(n.read(line)), 10, 64)
	return size
}

var leadingNumber = regexp.MustCompile(`^\d+`)

// sizeOf reads the size of a file on the node, 0 when it is not there.
func (n *node) sizeOf(path string) int64 {
	return n.bytesIn(`stat -c %s "` + path + `" 2>/dev/null || echo 0`)
}

func (n *node) exists(path string) bool {
	return n.read("test -f "+q(path)+" && echo EXISTS || echo MISSING") == "EXISTS"
}

// ddBytes reads how much dd has copied, from its messages in a file.
func (n *node) ddBytes(file string) int64 {
	return n.bytesIn(`tail -c 200 "` + file + `" 2>/dev/null | tr '\r' '\n' | grep -oP '^\d+' | tail -1 || echo 0`)
}

// imgPercent reads how far qemu-img is, from its messages in a file.
func (n *node) imgPercent(file string) float64 {
	done, _ := strconv.ParseFloat(n.read(`tail -c 100 "`+file+`" 2>/dev/null | tr '\r' '\n' | grep -oP '[\d.]+(?=/100%)' | tail -1 || echo 0`), 64)
	return done
}
