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
//   - routes.go has what a tenant sees and asks for, and store.go the rows
//   - make.go has the run that makes a balancer. work.go is what every piece of work needs,
//     configure.go gives the machines their files, and watch.go looks at them
//   - change.go brings changes to the machines, and job.go those that a machine could not
//     take at once
//   - certificates.go has the certificates of a tenant
//   - provider.go is what the provider sees of all balancers
package balancers

import (
	"errors"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
)

type object = map[string]any

// The permissions of the provider, and those of a tenant.
const (
	seesSettings    = "admin.settings.view"
	changesSettings = "admin.settings.vdcs"
	view            = "balancer.view"
	manage          = "balancer.manage"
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
	const mine = "/api/v1/vdcs/{id}/balancers"
	k.Path(mine, map[string]api.Route{
		"GET": {Do: in(view, listBalancers)},
		"POST": {Do: in(manage, createBalancer), Audit: row("balancer", ""),
			Once: &once.Route{Right: manage, Makes: func(_ *http.Request, body loose.Object) once.Thing {
				return once.Thing{Kind: "load balancer", Name: body.String("name")}
			}}},
	})
	k.Path(mine+"/{balancer}", map[string]api.Route{
		"GET": {Do: in(view, showBalancer)},
		"PUT": {Do: in(manage, changeBalancer), Audit: row("balancer", "balancer")},
	})
	k.Path(mine+"/{balancer}/health", map[string]api.Route{"GET": {Do: in(view, showHealth)}})
	k.Background(newJob(k).run)
	k.Path(mine+"/{balancer}/continue", map[string]api.Route{"POST": {Do: in(manage, goOn), Audit: row("balancer", "balancer")}})
	const every = "/api/v1/admin/balancers"
	k.Path(every, map[string]api.Route{"GET": {Do: provider(seesSettings, listAll)}})
	k.Path(every+"/{balancer}", map[string]api.Route{"GET": {Do: provider(seesSettings, showAny)}})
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

// in lets in who holds a permission on the virtual datacenter of the path.
func in(permission string, do func(*api.Call, vdc.Place) error) func(*api.Call) error {
	return func(c *api.Call) error {
		home, err := vdc.May(c, permission, c.Param("id"))
		if err != nil {
			return err
		}
		return quietly(c, do(c, home))
	}
}

var errAway = refuse(http.StatusServiceUnavailable, "CLUSTER_AWAY", "The cluster does not answer at the moment, so nothing was changed. Try again later.")

// quietly keeps the words of Proxmox from a tenant. They could name a node.
func quietly(c *api.Call, err error) error {
	var said *proxmox.StatusError
	var lost *proxmox.ConnError
	if !errors.As(err, &said) && !errors.As(err, &lost) {
		return err
	}
	c.Log.Error("a request about a balancer failed", "path", c.R.URL.Path, "error", err)
	return errAway
}
