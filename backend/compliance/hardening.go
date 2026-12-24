package compliance

import (
	"net/http"
	"slices"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// nodeCategories are the checks that can be about one node.
var nodeCategories = []string{"node", "vm", "os", "ssh", "network", "services", "filesystem", "logging"}

func (a *area) hardening(c *api.Call) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	if err := c.NotIaaS(); err != nil {
		return err
	}
	if err := ownConnection(c, c.Param("connectionId")); err != nil {
		return err
	}
	conn, err := c.PVE(c.Param("connectionId"))
	if err != nil {
		return err
	}
	query := c.R.URL.Query()
	node := query.Get("node")
	found, err := a.evidenceOf(c, conn, node, query.Get("refresh") == "1")
	if err != nil {
		return err
	}
	used, err := chooseProfile(c, query.Get("profileId"), conn.ID)
	if err != nil {
		return err
	}
	risks, err := acceptedRisks(c, onConnections, conn.ID)
	if err != nil {
		return err
	}

	keep := func(category string) bool { return node == "" || slices.Contains(nodeCategories, category) }
	answer := object{"connectionId": conn.ID, "connectionName": conn.Name, "node": nil, "profileId": nil, "scannedAt": web.Time{Time: found.at}}
	if node != "" {
		answer["node"] = node
	}
	var summary score
	if used == nil {
		checks := risks.apply(where(runAll(found.value), func(k check) bool { return keep(k.Category) }))
		answer["checks"], summary = checks, sum(checks)
	} else {
		wanted := where(*used.Checks, func(k profileCheck) bool { return k.Category == nil || keep(*k.Category) })
		checks := runProfile(found.value, wanted)
		checks = slices.DeleteFunc(checks, func(w weighted) bool { return !keep(w.Category) })
		for i := range checks {
			checks[i].check = risks.apply([]check{checks[i].check})[0]
			summary.add(checks[i].check, checks[i].Earned, checks[i].Max)
		}
		answer["checks"], answer["profileId"] = checks, used.ID
		summary.finish()
	}
	answer["score"], answer["summary"] = summary.Score, summary
	answered := len(where(found.value.shells, func(n shellNode) bool { return n.answered }))
	answer["sshStatus"] = object{"available": answered, "total": len(found.value.shells), "enabled": len(found.value.shells) > 0}
	return c.JSON(http.StatusOK, answer)
}

// chooseProfile returns the profile asked for, or the one in use on a
// connection, and nil when there is none.
func chooseProfile(c *api.Call, id, connection string) (*profile, error) {
	found, err := queryProfiles(c, c.DB, `AND CASE WHEN $2 <> '' THEN id = $2 ELSE is_active AND (connection_id IS NULL OR connection_id = $3) END LIMIT 1`, id, connection)
	if err != nil || len(found) == 0 {
		return nil, err
	}
	return &found[0], readChecks(c, c.DB, &found[0])
}

func (a *area) assess(c *api.Call) error {
	id := c.R.URL.Query().Get("connectionId")
	if id == "" {
		return errNoTarget
	}
	if err := allow(c, id); err != nil {
		return err
	}
	conn, err := c.PVE(id)
	if err != nil {
		return err
	}
	found, err := a.evidenceOf(c, conn, "", false)
	if err != nil {
		return err
	}
	risks, err := acceptedRisks(c, onConnections, id)
	if err != nil {
		return err
	}
	checks := risks.apply(runAll(found.value))
	all := make([]assessment, len(frameworks))
	for i, f := range frameworks {
		all[i] = assess(checks, f, f.Checks)
	}
	return c.JSON(http.StatusOK, object{"data": all, "nodes": perNodeViews(found.value), "collectedAt": web.Time{Time: found.at}})
}
