// Package compliance checks how well Proxmox connections and Kubernetes
// clusters are hardened, sets the result against security frameworks, and
// keeps the security policies, profiles and accepted risks. Nothing here
// changes a node: the checks over SSH only read.
//
// Intended differences from Node:
//
//   - Nothing needs a license.
//   - A tenant sees and lifts the login lockouts of its own users only. The
//     provider has them all.
//   - A profile belongs to a connection the tenant has, and to the author who
//     is signed in.
package compliance

import (
	"fmt"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	root       = "/api/v1/compliance"
	permission = "admin.compliance"
)

type object = map[string]any

// Register adds the routes.
func Register(k *api.Kit) {
	security := func(kind, param string) *audit.Route {
		return &audit.Route{Category: "security", ResourceType: kind, ResourceParam: param}
	}
	k.Path(root+"/policies", map[string]api.Route{"GET": {Do: getPolicies}, "PUT": {Do: putPolicies, Audit: security("policy", "")}})
	k.Path(root+"/login-lockouts", map[string]api.Route{"GET": {Do: listLocks}, "DELETE": {Do: liftLock, Audit: security("login_lockout", "")}})

	profile := security("profile", "profileId")
	apply := security("profile", "profileId")
	apply.Action = "apply"
	k.Path(root+"/profiles", map[string]api.Route{"GET": {Do: listProfiles}, "POST": {Do: addProfile, Audit: security("profile", "")}})
	k.Path(root+"/profiles/{profileId}", map[string]api.Route{"GET": {Do: getProfile}, "PUT": {Do: putProfile, Audit: profile}, "DELETE": {Do: deleteProfile, Audit: profile}})
	k.Path(root+"/profiles/{profileId}/activate", map[string]api.Route{"POST": {Do: activateProfile, Audit: apply}})

	a := &area{Kit: k, collected: newShelf[place, *evidence](k.Log), audited: newShelf[clusterPlace, inspection](k.Log), reports: &reports{log: k.Log}}
	ledgerRoutes := func(path, kind, param string, l ledger, on func(func(*api.Call, string) error) func(*api.Call) error) {
		add, drop := security(kind, param), security(kind, param)
		add.Action, drop.Action, add.ResourceNameBodyField = "create", "delete", "check_id"
		k.Path(path, map[string]api.Route{"GET": {Do: on(l.answer)}, "POST": {Do: on(l.accept), Audit: add}, "DELETE": {Do: on(l.withdraw), Audit: drop}})
	}
	k.Path(root+"/hardening/{connectionId}", map[string]api.Route{"GET": {Do: a.hardening}})
	ledgerRoutes(root+"/hardening/{connectionId}/acceptances", "compliance_risk_acceptance", "connectionId", onConnections, onConnection)
	k.Path(root+"/frameworks", map[string]api.Route{"GET": {Do: a.assess}})
	k.Path(root+"/frameworks/{frameworkId}/report", map[string]api.Route{"GET": {Do: a.report}})

	k.Path(root+"/kubernetes", map[string]api.Route{"GET": {Do: listClusters}})
	k.Path(root+"/kubernetes/{clusterId}", map[string]api.Route{"GET": {Do: a.auditCluster}})
	k.Path(root+"/kubernetes/{clusterId}/frameworks", map[string]api.Route{"GET": {Do: a.assessCluster}})
	ledgerRoutes(root+"/kubernetes/{clusterId}/acceptances", "k8s_compliance_risk_acceptance", "clusterId", onClusters, onCluster)

	start := security("compliance_report", "")
	start.Action = "create"
	k.Path(root+"/report-jobs", map[string]api.Route{"POST": {Do: a.startReport, Audit: start}})
	k.Path(root+"/report-jobs/{jobId}", map[string]api.Route{"GET": {Do: a.reportState}})
	k.Path(root+"/report-jobs/{jobId}/download", map[string]api.Route{"GET": {Do: a.fetchReport}})
}

var errBody = api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")

func body(c *api.Call) (loose.Object, error) {
	o, err := loose.Read(c.R.Body)
	if err != nil {
		return nil, errBody
	}
	return o, nil
}

// wrongType is the refusal of a value the database has no place for. Node
// checks no types here and fails with 500.
func wrongType(field string) error {
	return api.Refuse(http.StatusInternalServerError, field+" has the wrong type")
}

// ownConnection refuses a connection that is not there for the tenant.
func ownConnection(c *api.Call, id string) error {
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	var exists bool
	if err := c.DB.QueryRow(c.Context(), `SELECT EXISTS (SELECT 1 FROM "Connection" WHERE id = $1)`, id).Scan(&exists); err != nil {
		return fmt.Errorf("find a connection: %w", err)
	}
	if known, all := infra.Connections(); !exists || !all && !known.Has(id) {
		return api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return nil
}
