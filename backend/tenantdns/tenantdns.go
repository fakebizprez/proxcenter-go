// Package tenantdns lets tenants put domains on the name servers of the provider
// and edit their records. The provider runs PowerDNS, which has the records; here
// are only the zones, whose they are, and who may make which. A name server
// answers from the longest zone it has, without asking who made it. So most of
// this package is about who may have which name. docs/tenant-dns.md has the
// design.
package tenantdns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
)

// The permissions of the provider. Those of a tenant are view and manage.
const (
	seeSettings    = "admin.settings.view"
	changeSettings = "admin.settings"
	changeVDCs     = "admin.settings.vdcs"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const servers = "/api/v1/admin/dns-servers"
	logged := func(kind, param, name string) *audit.Route {
		return &audit.Route{Category: "dns", ResourceType: kind, ResourceParam: param, ResourceNameBodyField: name}
	}
	k.Path(servers, map[string]api.Route{
		"GET": {Do: provider(seeSettings, listServers)},
		"POST": {Do: provider(changeSettings, createServer), Audit: logged("dns_server", "", "name"),
			Once: &once.Route{Right: changeSettings, Makes: makes("DNS server")}},
	})
	k.Path(servers+"/{id}", map[string]api.Route{
		"GET":    {Do: provider(seeSettings, showServer)},
		"PUT":    {Do: provider(changeSettings, changeServer), Audit: logged("dns_server", "id", "name")},
		"DELETE": {Do: provider(changeSettings, removeServer), Audit: logged("dns_server", "id", "")},
	})
	k.Path(servers+"/{id}/grants/{vdcId}", map[string]api.Route{
		"PUT":    {Do: provider(changeVDCs, setGrant), Audit: logged("dns_grant", "vdcId", "")},
		"DELETE": {Do: provider(changeVDCs, removeGrant), Audit: logged("dns_grant", "vdcId", "")},
	})

	k.Path(servers+"/{id}/test", map[string]api.Route{"POST": {Do: provider(seeSettings, testServer), NoAudit: "It asks the server and changes nothing."}})
	k.Path(servers+"/{id}/zones", map[string]api.Route{
		"GET": {Do: provider(seeSettings, listOnServer)},
		"POST": {Do: provider(changeVDCs, vouchZone), Audit: &audit.Route{Category: "dns", ResourceType: "dns_zone", ResourceNameBodyField: "name", Action: "vouch"},
			Once: &once.Route{Right: changeVDCs, Makes: makes("DNS zone")}},
	})
	k.Path(servers+"/{id}/held/{name}", map[string]api.Route{"DELETE": {Do: provider(changeVDCs, endHold), Audit: &audit.Route{Category: "dns", ResourceType: "dns_zone", ResourceParam: "name", Action: "release"}}})

	const zones = "/api/v1/vdcs/{id}/dns/zones"
	k.Path(zones, map[string]api.Route{
		"GET": {Do: at(view, listZones), Token: "dns-zones"},
		"POST": {Do: at(manage, createZone), Token: "dns-zone-create", Audit: logged("dns_zone", "", "name"),
			Once: &once.Route{Right: manage, Makes: makes("DNS zone")}},
	})
	k.Path(zones+"/{zoneId}", map[string]api.Route{
		"GET":    {Do: on(view, showZone), Token: "dns-zone"},
		"DELETE": {Do: on(manage, removeZone), Token: "dns-zone-delete", Audit: logged("dns_zone", "zoneId", "")},
	})
	k.Path(zones+"/{zoneId}/prove", map[string]api.Route{"POST": {Do: on(manage, proveZone), Token: "dns-zone-prove", Audit: logged("dns_zone", "zoneId", "")}})
	k.Path(zones+"/{zoneId}/look", map[string]api.Route{"POST": {Do: on(view, lookZone), Token: "dns-zone-look", NoAudit: "It asks name servers and changes nothing."}})
	k.Path(zones+"/{zoneId}/file", map[string]api.Route{"GET": {Do: on(view, fileOf), Token: "dns-zone-file"}})
	k.Path(zones+"/{zoneId}/records", map[string]api.Route{"GET": {Do: on(view, listRecords), Token: "dns-records"}})
	k.Path(zones+"/{zoneId}/records/{type}/{name}", map[string]api.Route{
		"GET":    {Do: on(view, showSet), Token: "dns-record"},
		"PUT":    {Do: on(manage, setRecords), Token: "dns-record-set", Audit: logged("dns_record", "zoneId", "")},
		"DELETE": {Do: on(manage, removeRecords), Token: "dns-record-delete", Audit: logged("dns_record", "zoneId", "")},
	})

	k.Path("/api/v1/vdcs/{id}/dns/reverse/{address}", map[string]api.Route{
		"GET":    {Do: onName(view, showName), Token: "dns-reverse"},
		"PUT":    {Do: onName(manage, setName), Token: "dns-reverse-set", Audit: logged("dns_record", "address", "")},
		"DELETE": {Do: onName(manage, removeName), Token: "dns-reverse-delete", Audit: logged("dns_record", "address", "")},
	})

	k.Background(watch(k))
	alerts.Also(k, "dns", findingsOf(k))
}

// makes tells what a request with a key is about.
func makes(kind string) func(*http.Request, loose.Object) once.Thing {
	return func(_ *http.Request, body loose.Object) once.Thing {
		return once.Thing{Kind: kind, Name: body.String("name")}
	}
}

func provider(permission string, do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := c.ProviderAdmin(permission); err != nil {
			return err
		}
		return do(c)
	}
}

func bad(format string, args ...any) error {
	return api.Refuse(http.StatusBadRequest, fmt.Sprintf(format, args...))
}

func conflict(format string, args ...any) error {
	return api.Refuse(http.StatusConflict, fmt.Sprintf(format, args...))
}

func missing(what string) error { return api.Refuse(http.StatusNotFound, "There is no such "+what) }

// read decodes the body of a request.
func read(c *api.Call, out any) error {
	if err := json.NewDecoder(c.R.Body).Decode(out); err != nil {
		return bad("The request body is not valid")
	}
	return nil
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

// alone makes all changes to who has which name wait for each other.
func alone(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext('tenant-dns'))`)
	return err
}

func isTaken(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && e.Code == "23505"
}
