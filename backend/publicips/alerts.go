package publicips

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
)

// This file makes alerts of what the job and the look have found. Nothing is put right by
// itself. What a tenant can put right on the page of its address is an alert of the
// tenant, and the rest is one of the provider.

// misfit is a card where something does not fit.
type misfit struct {
	ID, Kind        string
	VMID            int
	Name, Card      string
	Alerts          []string
	Owned           bool
	Address, Tenant string
	VDC, Cluster    string
}

func (m misfit) finding(alert string) (tenant string, f alerts.Finding) {
	f = alerts.Finding{Key: m.ID + ":" + alert, Severity: "warn", Message: m.says(alert), Source: m.Cluster, Kind: m.Kind, ID: strconv.Itoa(m.VMID), Name: cmp.Or(m.Name, strconv.Itoa(m.VMID))}
	if alert == rulesGone || alert == wallGone {
		f.Severity = "crit"
	}
	if m.Owned || alert == guestLeft || alert == numberTaken {
		return authz.DefaultTenant, f
	}
	return m.Tenant, f
}

// says puts an alert into words, with what a person can do. Nobody can put the address of a
// balancer on its machines by hand.
func (m misfit) says(alert string) string {
	guest, again, orOff := called(m.VMID, m.Name), "Put the address on it again", ", or take it off"
	if m.Owned {
		again, orOff = "Renew the load balancer", ""
	}
	switch alert {
	case cardGone:
		return fmt.Sprintf("The guest %s does not have the card of the public address %s any more. %s%s.", guest, m.Address, again, orOff)
	case rulesGone:
		return fmt.Sprintf("The firewall of the guest %s does not have the rules of the public address %s any more. %s.", guest, m.Address, again)
	case wallGone:
		return fmt.Sprintf("Nothing holds the guest %s to its public address %s any more. %s.", guest, m.Address, again)
	case guestLeft:
		return fmt.Sprintf("The guest %s has the public address %s of the virtual datacenter %s, and is not in it any more. Take the address off.", guest, m.Address, m.VDC)
	case numberTaken:
		return fmt.Sprintf("The number of the guest %s with the public address %s of the virtual datacenter %s may belong to another guest by now, and nobody can prove it. Look at it, and settle the address when no guest uses it.", guest, m.Address, m.VDC)
	}
	return ""
}

// findings returns what does not fit, by the tenant that should know.
func findings(k *api.Kit) func(context.Context) (map[string][]alerts.Finding, error) {
	return func(ctx context.Context) (map[string][]alerts.Finding, error) {
		out := map[string][]alerts.Finding{}
		tell := func(tenant string, f alerts.Finding) { out[tenant] = append(out[tenant], f) }
		cards, err := rowsOf[misfit](ctx, k.DB, `SELECT c.id, c.kind, c.vmid, c.name, c.card, c.alerts, c.owned, i.address, i.tenant_id, i.vdc_name, n.name
			FROM public_ip_cards c JOIN public_ips i ON i.id = c.ip_id JOIN "Connection" n ON n.id = c.connection_id WHERE cardinality(c.alerts) > 0 ORDER BY i.address::inet, c.id`)
		if err != nil {
			return nil, err
		}
		for _, m := range cards {
			for _, alert := range m.Alerts {
				tell(m.finding(alert))
			}
		}

		type seen struct {
			ID, Name, Cluster string
			Found, Strays     []finding
			Taken             []string
		}
		all, err := rowsOf[seen](ctx, k.DB, `SELECT p.id, p.name, n.name, p.found, p.strays, ARRAY(SELECT address FROM public_ips WHERE pool_id = p.id AND given_back_at IS NULL)
			FROM public_ip_pools p JOIN "Connection" n ON n.id = p.connection_id WHERE p.found <> '[]' OR p.strays <> '[]' ORDER BY p.name`)
		if err != nil {
			return nil, err
		}
		for _, p := range all {
			for _, f := range p.Found {
				if slices.Contains(p.Taken, f.Address.String()) {
					who := "The node " + f.Node
					if f.VMID != 0 {
						who = "The guest " + called(f.VMID, f.Name)
					}
					tell(authz.DefaultTenant, f.alert(p.ID+":twice:"+f.Address.String(), p.Cluster, fmt.Sprintf("%s uses the public address %s, which somebody else has.", who, f.Address)))
				}
			}
			for _, f := range p.Strays {
				tell(authz.DefaultTenant, f.alert(p.ID+":stray:"+f.Card, p.Cluster, fmt.Sprintf("The guest %s has the card %s on the network of the public addresses “%s”, and has no address from here. Take the card out.", called(f.VMID, f.Name), f.Card, p.Name)))
			}
		}

		notes, err := rowsOf[struct {
			Tenant, About, Kind, Name, Message, Cluster string
			VMID                                        int
		}](ctx, k.DB, `SELECT o.tenant_id, o.about, o.kind, o.name, o.message, n.name, o.vmid FROM public_ip_notes o JOIN "Connection" n ON n.id = o.connection_id ORDER BY o.connection_id, o.vmid, o.about`)
		if err != nil {
			return nil, err
		}
		for _, o := range notes {
			number := strconv.Itoa(o.VMID)
			tell(o.Tenant, alerts.Finding{Key: "note:" + o.Cluster + ":" + number + ":" + o.About, Severity: "warn", Message: o.Message, Source: o.Cluster, Kind: o.Kind, ID: number, Name: cmp.Or(o.Name, number)})
		}
		return out, nil
	}
}

func (f finding) alert(key, cluster, message string) alerts.Finding {
	a := alerts.Finding{Key: key + ":" + f.Node, Severity: "crit", Message: message, Source: cluster, Kind: "node", ID: f.Node, Name: f.Node}
	if f.VMID != 0 {
		number := strconv.Itoa(f.VMID)
		a.Key, a.Kind, a.ID, a.Name = key+":"+number, f.Kind, number, cmp.Or(f.Name, number)
	}
	return a
}

func rowsOf[T any](ctx context.Context, db authz.Querier, sql string, args ...any) ([]T, error) {
	rows, err := db.Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("read what does not fit at public addresses: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[T])
	if err != nil {
		return nil, fmt.Errorf("read what does not fit at public addresses: %w", err)
	}
	return all, nil
}
