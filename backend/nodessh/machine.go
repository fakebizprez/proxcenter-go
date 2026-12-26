package nodessh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Script is a fixed program for a machine that ProxCenter made. Its arguments are
// $1 and on.
type Script struct{ Name, Text string }

const mostMachineOutput = 4 << 20

// Do runs a script as root on the guest and returns what it printed. The
// arguments show in the process list of the guest, so a secret goes in as input.
//
// The error has the end of what the script printed on its error output.
func (g *Guest) Do(ctx context.Context, s Script, input string, args ...string) (string, error) {
	line := "sudo -n sh -c " + Quote(s.Text) + " " + Quote(s.Name)
	for _, a := range args {
		if strings.ContainsAny(a, "\x00\n\r") {
			return "", fmt.Errorf("%s: a line break in an argument", s.Name)
		}
		line += " " + Quote(a)
	}
	session, err := g.client.NewSession()
	if err != nil {
		return "", errors.New(message(err))
	}
	defer session.Close()
	defer context.AfterFunc(ctx, func() { _ = session.Close() })()
	out, problems := &tail{most: mostMachineOutput}, &tail{most: 4 << 10}
	session.Stdin, session.Stdout, session.Stderr = strings.NewReader(input), out, problems
	err = session.Run(line)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if out.cut {
		return "", fmt.Errorf("%s printed too much", s.Name)
	}
	text := strings.ToValidUTF8(out.String(), "\uFFFD")
	if err == nil {
		return text, nil
	}
	var exit *ssh.ExitError
	if !errors.As(err, &exit) {
		return "", fmt.Errorf("%s: the connection was lost: %s", s.Name, message(err))
	}
	said := strings.TrimSpace(strings.ToValidUTF8(problems.String(), "\uFFFD"))
	if said == "" {
		said = fmt.Sprintf("exit status %d", exit.ExitStatus())
	}
	return text, &ScriptError{s.Name, exit.ExitStatus(), said}
}

// ScriptError is a script that ended badly.
type ScriptError struct {
	Name string
	Exit int
	Said string
}

func (e *ScriptError) Error() string { return e.Name + ": " + e.Said }

// tail keeps the end of an output.
type tail struct {
	bytes.Buffer
	most int
	cut  bool
}

func (t *tail) Write(p []byte) (int, error) {
	t.Buffer.Write(p)
	if over := t.Len() - t.most; over > 0 {
		t.Next(over)
		t.cut = true
	}
	return len(p), nil
}

// OpSnippet writes and deletes the file with which a new machine starts. Node has
// no such operation, so it is not in the catalog that Go and Node share.
const OpSnippet Op = "k8s.snippet"

const writeSnippet = `sh -c 'umask 077; cat > "$1"' pxc-snippet `

var snippetShapes = []*regexp.Regexp{
	regexp.MustCompile(`^(?:sudo -n )?` + regexp.QuoteMeta(writeSnippet) + `'/[A-Za-z0-9._/-]+/` + snippetName + `'$`),
	regexp.MustCompile(`^(?:sudo -n )?rm -f '/[A-Za-z0-9._/-]+/` + snippetName + `'$`),
}

// The machine of a Kubernetes cluster, or the template of load balancers.
const snippetName = `pxc-(?:k8s|balancer)-[0-9a-f]{32}\.yaml`

var snippetFile = regexp.MustCompile(`^` + snippetName + `$`)

// SnippetCommands return the commands that write a snippet from the input, and
// that delete it.
func SnippetCommands(folder, file string) (write, remove string, err error) {
	at, err := AbsPath(folder)
	if err != nil {
		return "", "", err
	}
	if at = path.Clean(at); !regexp.MustCompile(`^/[A-Za-z0-9._/-]+$`).MatchString(at) {
		return "", "", invalid("snippet folder", folder)
	}
	if !snippetFile.MatchString(file) {
		return "", "", invalid("snippet", file)
	}
	full := Quote(at + "/" + file)
	return AsRoot(writeSnippet + full), AsRoot("rm -f " + full), nil
}
