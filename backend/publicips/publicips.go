// Package publicips lets tenants take public addresses. The provider says in pools
// which addresses there are, and how many each virtual datacenter may have. See
// docs/public-addresses.md.
//
// An address belongs to one virtual datacenter from the moment its row is there. No
// cluster is asked for that: the row is the truth, and an index lets an address be
// there once. The look asks the cluster, and finds the addresses that somebody uses
// without having taken them here.
//
//   - pools.go has the pools and their limits
//   - apart.go refuses a network that a tenant could reach by itself
//   - wiring.go reads how the nodes of a cluster are connected, and look.go what its
//     guests use
//   - take.go takes addresses and gives them back, and addresses.go shows them
//   - attach.go puts an address on a guest and takes it off, with the steps of engine.go:
//     the wall, the rules of rules.go, and then the card of wires.go. guest.go reads the
//     guest, and cards.go our row of its card
//   - proof.go says what is certain about a card on which nobody works, settle.go lets the
//     provider decide where nothing is, and alerts.go tells people what does not fit
//   - copies.go takes a public card out of a clone or an old backup, and notes.go remembers
//     what people should know about these guests
//   - history.go says who had an address, and job.go looks every five minutes
//
// The package held tells others what belongs to public addresses.
package publicips

import (
	"context"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

type object = map[string]any

// The permissions of the provider, and those of a tenant.
const (
	seesPools    = "admin.settings.view"
	changesPools = "admin.settings.vdcs"
	view         = "publicip.view"
	manage       = "publicip.manage"
)

// Register adds the routes and the hourly look.
func Register(k *api.Kit) {
	const (
		pools = "/api/v1/admin/public-ip-pools"
		one   = pools + "/{id}"
		mine  = "/api/v1/vdcs/{id}/public-ips"
	)
	row := func(kind, param string) *audit.Route {
		return &audit.Route{Category: "sdn", ResourceType: kind, ResourceParam: param}
	}
	makes := func(kind, field string) func(*http.Request, loose.Object) once.Thing {
		return func(_ *http.Request, body loose.Object) once.Thing {
			return once.Thing{Kind: kind, Name: body.String(field), Connection: body.String("connectionId")}
		}
	}
	e := engineOf(k)
	k.Path(pools, map[string]api.Route{
		"GET": {Do: api.ForProvider(seesPools, listPools)},
		"POST": {Do: api.ForProvider(changesPools, createPool), Audit: row("public_ip_pool", ""),
			Once: &once.Route{Right: changesPools, Makes: makes("pool of public addresses", "name")}},
	})
	k.Path(one, map[string]api.Route{
		"GET":    {Do: api.ForProvider(seesPools, showPool)},
		"PUT":    {Do: api.ForProvider(changesPools, changePool), Audit: row("public_ip_pool", "id")},
		"DELETE": {Do: api.ForProvider(changesPools, removePool), Audit: row("public_ip_pool", "id")},
	})
	k.Path(one+"/look", map[string]api.Route{"POST": {Do: api.ForProvider(changesPools, lookNow), NoAudit: "It only looks at a cluster"}})
	k.Path(one+"/grants/{vdcId}", map[string]api.Route{
		"PUT":    {Do: api.ForProvider(changesPools, putGrant), Audit: row("public_ip_pool", "id")},
		"DELETE": {Do: api.ForProvider(changesPools, removeGrant), Audit: row("public_ip_pool", "id")},
	})
	k.Path(one+"/addresses", map[string]api.Route{"GET": {Do: api.ForProvider(seesPools, whoHadIt)}})
	k.Path(one+"/addresses/{ipId}/settle", map[string]api.Route{"POST": {Do: api.ForProvider(changesPools, e.settleAddress), Audit: row("public_ip", "ipId")}})
	k.Path(mine, map[string]api.Route{
		"GET": {Do: vdc.In(view, e.list), Token: "vdc-public-ips"},
		"POST": {Do: vdc.In(manage, takeAddress), Token: "vdc-public-ip-take", Audit: row("public_ip", ""),
			Once: &once.Route{Right: manage, Makes: makes("public address", "address")}},
	})
	k.Path(mine+"/{ipId}", map[string]api.Route{
		"GET":    {Do: vdc.In(view, e.show), Token: "vdc-public-ip-get"},
		"PUT":    {Do: vdc.In(manage, e.change), Token: "vdc-public-ip-update", Audit: row("public_ip", "ipId")},
		"DELETE": {Do: vdc.In(manage, giveBack), Token: "vdc-public-ip-release", Audit: row("public_ip", "ipId")},
	})
	k.Path(mine+"/{ipId}/plan", map[string]api.Route{"GET": {Do: vdc.In(manage, e.foresee), Token: "vdc-public-ip-plan"}})
	k.Path(mine+"/{ipId}/attach", map[string]api.Route{"POST": {Do: vdc.In(manage, e.putOn), Token: "vdc-public-ip-attach", Audit: row("public_ip", "ipId")}})
	k.Path(mine+"/{ipId}/detach", map[string]api.Route{"POST": {Do: vdc.In(manage, e.takeOff), Token: "vdc-public-ip-detach", Audit: row("public_ip", "ipId")}})
	held.OnReturn(k, returned(k))
	tenantdns.Follow(k, tenantdns.Source{Kind: tenantdns.PublicIP, Find: held.Find})
	alerts.Also(k, "public-addresses", findings(k))
	measure(k)
	k.Background(e.watch)
	k.Background(newJob(k).run)
}

type data struct {
	Data any `json:"data"`
}

// refuse says no with a text for people and a code for programs.
func refuse(status int, code, text string) error {
	return &api.Refusal{Status: status, Body: object{"error": text, "code": code}}
}

func wrong(field, text string) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: object{"error": text, "code": "INVALID", "field": field}}
}

// now is the time as the columns hold it.
func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func shown(t *time.Time) *web.Time {
	if t == nil {
		return nil
	}
	return &web.Time{Time: *t}
}

// connection opens a cluster for the server itself. Whoever asked was checked before.
func connection(ctx context.Context, k *api.Kit, id string) (proxmox.Connection, error) {
	return k.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), id)
}
