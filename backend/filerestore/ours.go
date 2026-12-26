package filerestore

import (
	"bytes"
	"context"
	"path"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Agent works as root in a Linux machine that the server made for itself, through its
// guest agent. ProxCenter needs no way into the network of the machine for that.
//
// The caller has checked that it is this machine. Nothing here asks for a right.
type Agent struct{ w *overAgent }

// Ran is how a program in the machine ended.
type Ran struct {
	Code     int
	Out, Err string
}

const mostPut = 64 << 20 // bytes that one Agent writes

// NewAgent asks nothing yet.
func NewAgent(p *proxmox.Client, conn proxmox.Connection, node string, vmid int) *Agent {
	m := machine{client: p, conn: conn, guest: guest{conn.ID, node, "qemu", vmid}}
	return &Agent{&overAgent{machine: m, info: systemInfo{system: "linux"}, most: mostPut, parallel: 1, note: func(string) {}, made: map[string]bool{}}}
}

// Ping returns nil when the agent answers.
func (a *Agent) Ping(ctx context.Context) error {
	_, err := a.w.ask(ctx, "ping", proxmox.Request{Method: "POST"})
	return err
}

// Run runs a program, with a text as its input unless that is empty. A program that
// fails is no error. Its command is in the log of the node, so it must hold no secret.
func (a *Agent) Run(ctx context.Context, command []string, input string, within time.Duration) (Ran, error) {
	var in any
	if input != "" {
		in = input
	}
	r, err := a.w.run(ctx, command, in, within)
	return Ran{r.code, r.out, r.err}, err
}

// Put writes a file that belongs to root, in a folder that is there. Until it has its
// rights, it lies in a folder that only root can enter, because everybody can read and
// change a file that the agent makes. Then it takes its place in one step.
func (a *Agent) Put(ctx context.Context, file string, content []byte, mode uint32) error {
	return a.w.write(ctx, path.Clean(file), bytes.NewReader(content), meta{Mode: &mode, Owner: &nodessh.Owner{}}, true, func(int) {})
}

// Close removes what was left behind on the way.
func (a *Agent) Close(ctx context.Context) error {
	if a.w.staging == "" {
		return nil
	}
	_, err := a.w.do(ctx, removeScript, []string{a.w.staging}, nil, time.Minute)
	if err == nil {
		a.w.staging = ""
	}
	return err
}
