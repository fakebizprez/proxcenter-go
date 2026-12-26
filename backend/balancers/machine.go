package balancers

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/filerestore"
)

// hands are what the server has inside a machine: a filerestore.Agent.
type hands interface {
	Run(ctx context.Context, command []string, input string, within time.Duration) (filerestore.Ran, error)
	Put(ctx context.Context, file string, content []byte, mode uint32) error
}

// box is one machine, as it is inside.
type box struct{ hands }

var (
	// errRefused says that a program does not take a file. Nothing has changed.
	errRefused = errors.New("the machine refused the new configuration")
	// errKept says that a file was not loaded, and that the one before runs again.
	errKept = errors.New("the machine did not load the new configuration, and has the one before again")
	errBusy = errors.New("another change of this machine is going on")
)

const (
	usualWait = 2 * time.Minute
	shortWait = 30 * time.Second
	mostSaid  = 600 // characters of what a program said
)

// do runs a script, and returns what it printed.
func (b box) do(ctx context.Context, s script, within time.Duration, args ...string) (string, error) {
	ran, err := b.Run(ctx, s.command(args...), "", within)
	if err != nil {
		return "", err
	}
	said := strings.TrimSpace(ran.Err)
	if len(said) > mostSaid {
		said = strings.ToValidUTF8(said[:mostSaid], "") + "…"
	}
	switch ran.Code {
	case 0:
		return ran.Out, nil
	case exitRefused:
		return "", fmt.Errorf("%w: %s", errRefused, said)
	case exitKept:
		return "", fmt.Errorf("%w: %s", errKept, said)
	case exitBusy:
		return "", errBusy
	}
	return "", fmt.Errorf("%s ended with %d: %s", s.name, ran.Code, said)
}

// prepare brings a machine to where the files can come. It can be done again.
func (b box) prepare(ctx context.Context) error {
	_, err := b.do(ctx, prepareScript, usualWait)
	return err
}

// cards returns the names of the network cards by their hardware addresses, in capitals
// as Proxmox writes them.
func (b box) cards(ctx context.Context) (map[string]string, error) {
	out, err := b.do(ctx, cardsScript, shortWait)
	if err != nil {
		return nil, err
	}
	all := map[string]string{}
	for line := range strings.Lines(out) {
		if name, mac, ok := strings.Cut(strings.TrimSpace(line), " "); ok && card(name).word() != "" {
			all[strings.ToUpper(mac)] = name
		}
	}
	return all, nil
}

// certificate is a file with a certificate and its key.
type certificate struct {
	Sum     string // the SHA-256 of it, which is its name
	Content []byte
}

// apply gives HAProxy a file and its certificates, and returns once HAProxy says that it
// runs it. Otherwise the one before runs on.
func (b box) apply(ctx context.Context, text, sum string, certificates ...certificate) error {
	for _, c := range certificates {
		if digest(c.Sum).word() == "" || sumOf(string(c.Content)) != c.Sum {
			return errors.New("a certificate does not have the content that its name says")
		}
		if err := b.Put(ctx, secretFolder+"/"+c.Sum+".pem", c.Content, 0o600); err != nil {
			return err
		}
	}
	if err := b.Put(ctx, secretFolder+"/new.cfg", []byte(text), 0o600); err != nil {
		return err
	}
	_, err := b.do(ctx, applyScript, usualWait, sum)
	return err
}

// alive gives keepalived its file.
func (b box) alive(ctx context.Context, text string) error {
	if err := b.Put(ctx, secretFolder+"/new.conf", []byte(text), 0o644); err != nil {
		return err
	}
	_, err := b.do(ctx, aliveScript, usualWait)
	return err
}

// tidy deletes the certificates that are not among these.
func (b box) tidy(ctx context.Context, sums ...string) error {
	_, err := b.do(ctx, tidyScript, shortWait, sums...)
	return err
}

// condition is how a target is, and why.
type condition struct {
	State string `json:"state"` // up, down or unknown
	Why   string `json:"why"`
}

// sight is what a machine shows without being changed.
type sight struct {
	File, Alive  string          // the SHA-256 of the two files on its disk, or ""
	Runs         string          // the one that HAProxy says it runs, or "" when it does not run
	AliveRuns    bool            // keepalived runs
	Holds        bool            // it has the public address
	Certificates map[string]bool // those on its disk, and whether each has the content of its name
	Targets      map[string]map[int]condition
}

// look asks a machine how it is.
func (b box) look(ctx context.Context, public netip.Addr) (sight, error) {
	out, err := b.do(ctx, lookScript, shortWait, address(public).word())
	if err != nil {
		return sight{}, err
	}
	return readLook(out)
}

func readLook(out string) (sight, error) {
	s := sight{Certificates: map[string]bool{}, Targets: map[string]map[int]condition{}}
	seen := map[string]bool{}
	strange := func(line string) error { return fmt.Errorf("the machine said something strange: %.80q", line) }
	sum := func(text string) (string, bool) {
		if text == "-" {
			return "", true
		}
		return text, digest(text).word() != ""
	}
	for line := range strings.Lines(out) {
		line = strings.TrimRight(line, "\n")
		kind, rest, _ := strings.Cut(line, " ")
		seen[kind] = true
		ok := true
		switch kind {
		case "file":
			s.File, ok = sum(rest)
		case "alive":
			text, state, _ := strings.Cut(rest, " ")
			s.Alive, ok = sum(text)
			s.AliveRuns = state == "active"
		case "pem":
			name, content, _ := strings.Cut(rest, " ")
			s.Certificates[name] = name == content
		case "runs":
			if m := descriptionForm.FindStringSubmatch(rest); m != nil {
				s.Runs = m[1]
			}
		case "holds":
			s.Holds, ok = rest == "yes", rest == "yes" || rest == "no"
		case "stat":
			f := strings.Split(rest, ",")
			if ok = len(f) == 5; !ok {
				break
			}
			id, target := strings.TrimPrefix(f[0], "to-"), strings.TrimPrefix(f[1], "t")
			n, err := strconv.Atoi(target)
			if ok = err == nil; !ok {
				break
			}
			if s.Targets[id] == nil {
				s.Targets[id] = map[int]condition{}
			}
			s.Targets[id][n] = conditionOf(f[2], f[3], f[4])
		}
		if !ok {
			return sight{}, strange(line)
		}
	}
	for _, kind := range []string{"file", "alive", "runs", "holds"} {
		if !seen[kind] {
			return sight{}, strange(out)
		}
	}
	return s, nil
}

// conditionOf reads what HAProxy says about a target: its state, such as “DOWN 1/2”
// while it comes back, the last check and the code of its answer.
func conditionOf(status, check, code string) condition {
	check = strings.TrimPrefix(check, "* ")
	up, down := strings.HasPrefix(status, "UP"), strings.HasPrefix(status, "DOWN")
	switch {
	case check == "INI" || check == "" || !up && !down:
		return condition{"unknown", "was not checked yet"}
	case up:
		return condition{"up", ""}
	}
	why := "does not pass the check"
	for _, w := range []struct {
		checks []string
		text   string
	}{
		{[]string{"L4CON"}, "refuses the connection"},
		{[]string{"L4TOUT"}, "does not answer"},
		{[]string{"L6RSP", "L6TOUT"}, "makes no TLS connection"},
		{[]string{"L7TOUT"}, "accepts a connection, but does not answer in time"},
		{[]string{"L7RSP"}, "does not answer with HTTP"},
	} {
		if slices.Contains(w.checks, check) {
			why = w.text
		}
	}
	if n, err := strconv.Atoi(code); check == "L7STS" && err == nil {
		why = "answers " + strconv.Itoa(n)
	}
	return condition{"down", why}
}
