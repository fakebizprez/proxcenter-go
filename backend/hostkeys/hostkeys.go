// Package hostkeys has the routes about SSH: which keys of hosts are trusted,
// and what the sudoers file of a node must allow.
//
// The keys are kept once for the whole install, so a permission says nothing
// about which host. The list shows only hosts of connections the caller may see.
// Trusting a key and forgetting one decide who the server hands its passwords
// to, so they need the permission over the whole tenant as well.
package hostkeys

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const root = "/api/v1/ssh"
	k.Path(root+"/host-keys", map[string]api.Route{"GET": {Do: list}})
	k.Path(root+"/host-keys/{host}", map[string]api.Route{"DELETE": {Do: forget, Audit: &audit.Route{Category: "security", ResourceType: "host_key", ResourceParam: "host"}}})
	k.Path(root+"/host-keys/confirm", map[string]api.Route{"POST": {Do: confirm, Audit: &audit.Route{Category: "security", ResourceType: "host_key", ResourceBodyField: "host"}}})
	k.Path(root+"/sudo-rules", map[string]api.Route{"GET": {Do: sudoRules}})
}

type key struct {
	Host               string    `json:"host"`
	Type               string    `json:"keyType"`
	Fingerprint        *string   `json:"fingerprint"`
	PendingFingerprint *string   `json:"pendingFingerprint"`
	PendingSeen        *web.Time `json:"pendingSeenAt"`
	Origin             string    `json:"origin"`
	Confirmed          *web.Time `json:"confirmedAt"`
	ConfirmedBy        *string   `json:"confirmedBy"`
	FirstSeen          web.Time  `json:"firstSeenAt"`
	LastUsed           web.Time  `json:"lastUsedAt"`
	Legacy             bool      `json:"legacy,omitempty"`
}

// reach returns the hosts whose keys the caller may see or decide about. All of
// them for someone who holds the permission over the whole provider, and
// otherwise those of the clusters where the caller holds it, unless another
// connection has the same host.
func reach(c *api.Call, permission string) (nodessh.KeyScope, error) {
	if c.Caller.Tenant == authz.DefaultTenant {
		g, err := c.Grants()
		if err != nil {
			return nodessh.KeyScope{}, err
		}
		if g.CanGlobally(permission) {
			return nodessh.KeyScope{All: true}, nil
		}
	}
	// A tenant of virtual datacenters reaches clusters of the provider, whose
	// hosts are not its own.
	rows, err := c.DB.Query(c.Context(), `SELECT id FROM "Connection" WHERE type = 'pve' AND tenant_id = $1`, c.Caller.Tenant)
	if err != nil {
		return nodessh.KeyScope{}, fmt.Errorf("list the clusters: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nodessh.KeyScope{}, fmt.Errorf("list the clusters: %w", err)
	}
	var granted []string
	for _, id := range ids {
		if c.Can(permission, authz.Connection(id)) == nil {
			granted = append(granted, id)
		}
	}
	return c.SSH.Keys.Scope(c.Context(), granted)
}

var portEnd = regexp.MustCompile(`:[0-9]{1,5}$`)

// bare is the host of "host:port". A legacy key has no port, and an IPv6
// address has colons of its own.
func bare(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	return host[:len(host)-len(portEnd.FindString(host))]
}

// failed hides a fault from the caller, and passes a refusal on.
func failed(c *api.Call, err error, text string) error {
	var refusal *api.Refusal
	if errors.As(err, &refusal) {
		return err
	}
	c.Log.Error(text, "error", err)
	return api.Refuse(http.StatusInternalServerError, text)
}

func list(c *api.Call) error {
	const fault = "Failed to list SSH host keys"
	if _, err := c.Scope("connection.view"); err != nil {
		return failed(c, err, fault)
	}
	scope, err := reach(c, "connection.view")
	if err != nil {
		return failed(c, err, fault)
	}
	all, err := c.SSH.Keys.List(c.Context())
	if err != nil {
		return failed(c, err, fault)
	}
	keys := []key{}
	for _, k := range all {
		if !scope.Allows(bare(k.Host)) {
			continue
		}
		row := key{
			Host: k.Host, Type: k.KeyType, Fingerprint: k.Fingerprint, PendingFingerprint: k.PendingFingerprint, Origin: k.Origin,
			ConfirmedBy: k.ConfirmedBy, FirstSeen: web.Time{Time: k.FirstSeenAt}, LastUsed: web.Time{Time: k.LastUsedAt}, Legacy: k.Legacy,
		}
		if k.PendingSeenAt != nil {
			row.PendingSeen = &web.Time{Time: *k.PendingSeenAt}
		}
		if k.ConfirmedAt != nil {
			row.Confirmed = &web.Time{Time: *k.ConfirmedAt}
		}
		keys = append(keys, row)
	}
	return c.JSON(http.StatusOK, map[string]any{"keys": keys})
}

func isHost(host string) bool {
	return host != "" && !strings.Contains(host, "/") && !strings.ContainsFunc(host, unicode.IsSpace)
}

func unknown(host string) error { return api.Refuse(http.StatusNotFound, "no host key for "+host) }

// forget removes the keys of a host, or of one "host:port". The next connection
// is refused until someone confirms the key it is shown.
func forget(c *api.Call) error {
	const fault = "Failed to forget SSH host key"
	if err := c.CanGlobally("connection.manage"); err != nil {
		return failed(c, err, fault)
	}
	host := strings.ToLower(strings.TrimSpace(c.Param("host")))
	if !isHost(host) {
		return api.Refuse(http.StatusBadRequest, "Invalid host")
	}
	scope, err := reach(c, "connection.manage")
	if err != nil {
		return failed(c, err, fault)
	}
	if !scope.Allows(bare(host)) {
		return unknown(host)
	}
	removed, err := c.SSH.Keys.Forget(c.Context(), host)
	if err != nil {
		return failed(c, err, fault)
	}
	if removed == 0 {
		return unknown(host)
	}
	c.Log.Info("SSH host keys forgotten", "host", host, "keys", removed, "by", c.Caller.Email)
	return c.JSON(http.StatusOK, map[string]any{"status": "forgotten", "host": host, "removed": removed})
}

var fingerprintForm = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)

// confirm trusts the key of a host with exactly the fingerprint the caller was
// shown. A key that changed since then is not confirmed.
func confirm(c *api.Call) error {
	const fault = "Failed to confirm SSH host key"
	if err := c.CanGlobally("connection.manage"); err != nil {
		return failed(c, err, fault)
	}
	if c.Caller.Email == "" {
		return api.Refuse(http.StatusForbidden, "Host keys are confirmed from a signed-in session")
	}
	in, _ := loose.Read(c.R.Body)
	asked := strings.ToLower(strings.TrimSpace(in.String("host")))
	print := strings.TrimSpace(in.String("fingerprint"))
	i := strings.LastIndex(asked, ":")
	port, ok := loose.Whole(asked[i+1:])
	if !isHost(asked) || i <= 0 || !ok || port < 1 || port > 65535 || !fingerprintForm.MatchString(print) {
		return api.Refuse(http.StatusBadRequest, "Expected host as host:port and a SHA256 fingerprint")
	}
	host := bare(asked)
	scope, err := reach(c, "connection.manage")
	if err != nil {
		return failed(c, err, fault)
	}
	if !scope.Allows(host) {
		return unknown(asked)
	}
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1] // the table has no brackets
	}
	endpoint := host + ":" + strconv.Itoa(port)
	found, err := c.SSH.Keys.Confirm(c.Context(), endpoint, print, c.Caller.Email)
	if err != nil {
		return failed(c, err, fault)
	}
	if !found {
		return api.Refuse(http.StatusNotFound, fmt.Sprintf("%s has no key with fingerprint %s: test the connection again", endpoint, print))
	}
	c.Log.Info("SSH host key confirmed", "host", endpoint, "fingerprint", print, "by", c.Caller.Email)
	return c.JSON(http.StatusOK, map[string]any{"status": "confirmed", "host": endpoint, "fingerprint": print})
}

// sudoRules lists what the sudoers file of a restricted account must allow. The
// rules of the orchestrator are not known here.
func sudoRules(c *api.Call) error {
	if err := c.CanGlobally("connection.view"); err != nil {
		return err
	}
	target, err := collector(c)
	if err != nil {
		return err
	}
	rules, pinned := nodessh.SudoRules(target)
	out := map[string]any{"rules": rules, "orchestratorAvailable": false, "sflowCollector": nil}
	if pinned {
		out["sflowCollector"] = target
	}
	return c.JSON(http.StatusOK, out)
}

// collector is where the switches of the tenant send their flows, "" when that
// is not set.
func collector(c *api.Call) (string, error) {
	var saved json.RawMessage
	err := c.DB.QueryRow(c.Context(), `SELECT value FROM settings WHERE key = 'sflow.desiredConfig' AND tenant_id = $1`, c.Caller.Tenant).Scan(&saved)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the sFlow settings: %w", err)
	}
	var flows struct {
		Collector string `json:"collectorTarget"`
		Sampling  *int   `json:"samplingRate"`
		Polling   *int   `json:"pollingInterval"`
	}
	if json.Unmarshal(saved, &flows) != nil || flows.Sampling == nil || flows.Polling == nil {
		return "", nil
	}
	return flows.Collector, nil
}
