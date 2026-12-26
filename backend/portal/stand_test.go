package portal_test

import (
	"fmt"
	"net/url"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/portal/portaltest"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// stand is the cluster "lab" for the pages about networks, backups and activity.
type stand struct {
	*lab.Cluster

	mu     sync.Mutex
	faults map[string]string // what a call is refused with
}

// furnish leaves only machines, and none of them on a network of its virtual
// datacenter, so that a test can delete those.
func furnish(s *portaltest.Stage) *stand {
	s.Helper()
	s.Lab.Drop(102)
	for i, c := range []*lab.Cluster{s.Lab, s.Lab, s.Lab, s.Far} {
		c.Change([]int{100, 101, 200, 110}[i], func(g *lab.Guest) { g.Config["net0"] = "virtio=BC:24:11:00:00:0A,bridge=vmbr0" })
	}
	near := &stand{Cluster: s.Lab, faults: map[string]string{}}
	s.Lab.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		near.mu.Lock()
		defer near.mu.Unlock()
		if text := near.faults[method+" "+path]; text != "" {
			return &lab.Trouble{Status: 500, Message: text}
		}
		return nil
	}
	return near
}

// refuse lets a call fail, and works again with an empty text.
func (a *stand) refuse(call, text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.faults[call] = text
}

// back puts a backup of a machine into a namespace of the Backup Server, made some time
// ago, and returns its id in the routes.
func back(s *portaltest.Stage, in string, vmid int, name string, ago time.Duration, more lab.Archive) string {
	s.Helper()
	more.Kind, more.VMID, more.Notes, more.Time = "qemu", vmid, name, time.Now().Add(-ago).Unix()
	s.Backups.Vault(in).Add(more)
	return fmt.Sprintf("main/%s/vm/%d/%d", in, vmid, more.Time)
}
