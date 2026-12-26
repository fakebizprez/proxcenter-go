// Package netguard looks at the network of a cluster before ProxCenter changes
// it. Proxmox puts changes of its software defined network aside until somebody
// applies them, and applying takes all of them, for the whole cluster. It also
// makes every node load its cards again. So a change of ours would finish what
// somebody else has only half done. The guard looks for that first, and is the
// only one that applies. docs/network-guard.md has the design.
package netguard

import (
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Guard is the one guard of a server.
type Guard struct {
	kit   *api.Kit
	sites sync.Map // by the address of the cluster

	applies queue

	mu       sync.Mutex
	paused   map[string]time.Time // since when, by connection
	resting  map[string]rest      // what is refused without another look
	recalled bool                 // paused has what the server before this one knew
}

// Of returns the guard of a server.
func Of(k *api.Kit) *Guard {
	return api.Shared(k, func() *Guard { return &Guard{kit: k, paused: map[string]time.Time{}, resting: map[string]rest{}} })
}
