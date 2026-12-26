// Package balancers puts public addresses in front of the guests of tenants. Behind
// each stand one or two machines of the provider that run HAProxy and keepalived. See
// docs/load-balancers.md.
//
// The idea: a tenant says what it wants in values, and never in text. What the
// machines run is built from these values alone, each time anew, and goes in through
// the guest agent, because ProxCenter has no way into the network of a tenant.
//
//   - listener.go has what a tenant may ask for
//   - words.go has the only way to write a line, and config.go the two files
//   - targets.go says what may be a target
//   - scripts.go has what the machines run, and machine.go how the server asks for it
//   - platforms.go has the settings of the provider, and prepare.go the run that makes the
//     template which all machines are cloned from
package balancers

import (
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

type object = map[string]any

// The permissions of the provider.
const (
	seesSettings    = "admin.settings.view"
	changesSettings = "admin.settings.vdcs"
)

type data struct {
	Data any `json:"data"`
}

// Register adds the routes.
func Register(k *api.Kit) {
	addRuns(k)
	const settings = "/api/v1/admin/balancer-platforms"
	row := func(kind, param string) *audit.Route {
		return &audit.Route{Category: "balancer", ResourceType: kind, ResourceParam: param}
	}
	k.Path(settings, map[string]api.Route{"GET": {Do: provider(seesSettings, listPlatforms)}})
	k.Path(settings+"/{connection}", map[string]api.Route{"PUT": {Do: provider(changesSettings, putPlatform), Audit: row("balancer_platform", "connection")}})
	k.Path(settings+"/{connection}/prepare", map[string]api.Route{
		"GET":  {Do: provider(seesSettings, showPrepare)},
		"POST": {Do: provider(changesSettings, prepare), Audit: row("balancer_platform", "connection")},
	})
	k.Path(settings+"/{connection}/prepare/{action}", map[string]api.Route{"POST": {Do: provider(changesSettings, prepareOn), Audit: row("balancer_platform", "connection")}})
	k.Path("/api/v1/admin/balancer-limits/{vdc}", map[string]api.Route{"PUT": {Do: provider(changesSettings, setLimit), Audit: row("balancer_limit", "vdc")}})
}

// provider lets in who works for the provider and holds a permission everywhere.
func provider(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		return do(c)
	}
}
