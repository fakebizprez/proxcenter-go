package sdn

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/netguard"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// waiting lists what an apply would take: what others put aside, and what
// ProxCenter did for its tenants.
func waiting(r *request) error {
	guard := netguard.Of(r.Kit)
	found, err := guard.Look(r.Context(), r.conn)
	if err != nil {
		return err
	}
	out := struct {
		netguard.Look
		PausedSince *web.Time `json:"pausedSince"`
	}{Look: found}
	if at := guard.PausedSince(r.conn); !at.IsZero() {
		out.PausedSince = &web.Time{Time: at.Truncate(time.Millisecond)}
	}
	return r.data(http.StatusOK, out)
}

// apply makes every node use the changes that wait, those of others too. When
// somebody else put some of them aside, the caller must send the digest of the
// list, which says that a person has seen it.
func apply(c *api.Call) error {
	var seen netguard.Look
	upid, err := func() (string, error) {
		r, err := open(c, "connection.manage")
		if err != nil {
			return "", err
		}
		if r.own != nil {
			return "", api.Refuse(http.StatusForbidden, "Applying the cluster SDN configuration is reserved to the provider")
		}
		body, _ := loose.ReadOr(c.R.Body) // what is no JSON has no digest
		upid := ""
		upid, seen, err = netguard.Of(c.Kit).Confirm(c.Context(), r.conn, body.String("digest"))
		if errors.Is(err, netguard.ErrConfirm) {
			err = &api.Refusal{Status: http.StatusConflict, Body: map[string]any{"error": unseen(seen), "code": "SDN_CONFIRM", "waiting": seen.Waiting, "unread": seen.Unread, "digest": seen.Digest}}
		}
		return upid, err
	}()
	row := audit.Entry{Action: "sdn.apply", Category: "sdn", ResourceType: "connection", ResourceID: c.Param("id"), Status: audit.Success, Details: map[string]any{"upid": upid}}
	if text, ok := words(err); ok {
		row.Status, row.Details, row.Error = audit.Failure, nil, text
		if seen.Paused() {
			row.Details = map[string]any{} // Proxmox may have done it all the same
		}
		err = api.Refuse(http.StatusBadGateway, text)
	} else if err != nil {
		return err
	}
	if seen.Paused() {
		row.Details["confirmed"], row.Details["digest"] = names(seen), seen.Digest
	}
	if _, lost := c.Audit.Record(c.Context(), row); lost != nil {
		return lost
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": map[string]string{"upid": upid}})
}

// names are what waits, such as "zone lab".
func names(l netguard.Look) []string {
	out := []string{}
	for _, c := range l.Waiting {
		text := map[string]string{"vnet": "network", "fabricNode": "fabric node", "prefixList": "prefix list", "routeMap": "route map"}[c.Kind]
		if text == "" {
			text = c.Kind
		}
		out = append(out, text+" "+c.ID)
	}
	for _, node := range l.Unread {
		out = append(out, "node "+node+" (does not answer)")
	}
	return out
}

// unseen is what somebody reads who applies without the list, such as an app
// that does not know it.
func unseen(l netguard.Look) string {
	const most = 8
	all, more := names(l), ""
	if len(all) > most {
		all, more = all[:most], fmt.Sprintf(" and %d more", len(all)-most)
	}
	return "Applying would also finish what waits on this cluster: " + strings.Join(all, ", ") + more + ". Look at the list and confirm it."
}
