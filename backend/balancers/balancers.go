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
//     take at once. alerts.go says what people should hear of
//   - renew.go puts new machines in the place of old ones, and remove.go takes one away.
//     delete.go lets a whole balancer go
//   - certificates.go has the certificates of a tenant, and meter.go what counts for its costs
//   - follow.go lets DNS records follow a balancer
//   - provider.go is what the provider sees of all balancers, and compare.go lets it look
//     before anything goes on after an import
package balancers

import (
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/backend/tenantdns"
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

// row is how the audit log names what a route changes.
func row(kind, param string) *audit.Route {
	return &audit.Route{Category: "balancer", ResourceType: kind, ResourceParam: param}
}

// Register adds the routes, the runs and the job.
func Register(k *api.Kit) {
	addRuns(k)
	forProvider(k)
	forTenants(k)
	addAlerts(k)
	measure(k)
	tenantdns.Follow(k, tenantdns.Source{Kind: dnsKind, Find: findForDNS})
	k.Background(newJob(k).run)
}

func forProvider(k *api.Kit) {
	const (
		settings = "/api/v1/admin/balancer-platforms"
		all      = "/api/v1/admin/balancers"
	)
	k.Path(settings, map[string]api.Route{"GET": {Do: api.ForProvider(seesSettings, listPlatforms)}})
	k.Path(settings+"/{connection}", map[string]api.Route{"PUT": {Do: api.ForProvider(changesSettings, putPlatform), Audit: row("balancer_platform", "connection")}})
	k.Path(settings+"/{connection}/prepare", map[string]api.Route{
		"GET":  {Do: api.ForProvider(seesSettings, showPrepare)},
		"POST": {Do: api.ForProvider(changesSettings, prepare), Audit: row("balancer_platform", "connection")},
	})
	k.Path(settings+"/{connection}/prepare/{action}", map[string]api.Route{"POST": {Do: api.ForProvider(changesSettings, prepareOn), Audit: row("balancer_platform", "connection")}})
	k.Path(settings+"/{connection}/compare", map[string]api.Route{"GET": {Do: api.ForProvider(seesSettings, compareAll)}})
	again := row("balancer_platform", "connection")
	again.Action = "resume"
	k.Path(settings+"/{connection}/resume", map[string]api.Route{"POST": {Do: api.ForProvider(changesSettings, resume), Audit: again}})
	k.Path(all, map[string]api.Route{"GET": {Do: api.ForProvider(seesSettings, listAll)}})
	k.Path(all+"/{balancer}", map[string]api.Route{"GET": {Do: api.ForProvider(seesSettings, showAny)}})
	start := row("balancer", "balancer")
	start.Action = "start"
	k.Path(all+"/{balancer}/start", map[string]api.Route{"POST": {Do: api.ForProvider(changesSettings, startMachines), Audit: start}})
	k.Path("/api/v1/admin/balancer-limits/{vdc}", map[string]api.Route{"PUT": {Do: api.ForProvider(changesSettings, setLimit), Audit: row("balancer_limit", "vdc")}})
}

func forTenants(k *api.Kit) {
	const (
		mine         = "/api/v1/vdcs/{id}/balancers"
		one          = mine + "/{balancer}"
		certificates = "/api/v1/vdcs/{id}/balancer-certificates"
	)
	k.Path(mine, map[string]api.Route{
		"GET": {Do: vdc.In(view, listBalancers), Token: "vdc-balancers"},
		"POST": {Do: vdc.In(manage, createBalancer), Token: "vdc-balancer-create", Audit: row("balancer", ""),
			Once: &once.Route{Right: manage, Makes: func(_ *http.Request, body loose.Object) once.Thing {
				return once.Thing{Kind: "load balancer", Name: body.String("name")}
			}}},
	})
	k.Path(one, map[string]api.Route{
		"GET":    {Do: vdc.In(view, showBalancer), Token: "vdc-balancer-get"},
		"PUT":    {Do: vdc.In(manage, changeBalancer), Token: "vdc-balancer-update", Audit: row("balancer", "balancer")},
		"DELETE": {Do: vdc.In(manage, deleteBalancer), Token: "vdc-balancer-delete", Audit: row("balancer", "balancer")},
	})
	k.Path(one+"/health", map[string]api.Route{"GET": {Do: vdc.In(view, showHealth), Token: "vdc-balancer-health"}})
	for action, do := range map[string]func(*api.Call, vdc.Place) error{"continue": goOn, "renew": renewBalancer} {
		on := row("balancer", "balancer")
		on.Action = action
		k.Path(one+"/"+action, map[string]api.Route{"POST": {Do: vdc.In(manage, do), Token: "vdc-balancer-" + action, Audit: on}})
	}

	// Somebody may put a key into the wrong field, so no row has what was sent.
	bring, change := row("balancer_certificate", ""), row("balancer_certificate", "certificate")
	bring.OmitRequestBody, change.OmitRequestBody = true, true
	k.Path(certificates, map[string]api.Route{
		"GET": {Do: vdc.In(view, listCertificates), Token: "vdc-balancer-certificates"},
		"POST": {Do: vdc.In(manage, createCertificate), Token: "vdc-balancer-certificate-create", Audit: bring,
			Once: &once.Route{Right: manage, Makes: func(*http.Request, loose.Object) once.Thing { return once.Thing{Kind: "certificate"} }}},
	})
	k.Path(certificates+"/{certificate}", map[string]api.Route{
		"PUT":    {Do: vdc.In(manage, changeCertificate), Token: "vdc-balancer-certificate-update", Audit: change},
		"DELETE": {Do: vdc.In(manage, removeCertificate), Token: "vdc-balancer-certificate-delete", Audit: row("balancer_certificate", "certificate")},
	})
}
