// Package k8sregistry keeps the registries a tenant takes its container images
// from. It lists what they hold, which workloads use them, and writes their
// credentials into clusters. Ported from the k8s/registries routes and the
// pull-secrets route of legacy/frontend/src/app/api/v1/k8s.
//
// A registry is a server the caller chose, so every connection to it is checked,
// see k8s.TenantGuard, and none of its text reaches an answer or the log.
//
// Intended differences from Node:
//
//   - A list that goes on at another server ends there. Node follows it, with the
//     credentials.
//   - Changes of one registry wait for each other, so that a stored secret goes
//     only to the registry it was given for.
//   - An entry without a name makes the answer of a registry a bad one. Node
//     fails, or shows an entry without a name.
package k8sregistry

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const all = "/api/v1/k8s/registries"
	const one = all + "/{id}"
	changes := func(action string) *audit.Route {
		return &audit.Route{Category: "k8s", Action: action, ResourceType: "containerRegistry", ResourceParam: "id"}
	}
	k.Path(all, map[string]api.Route{
		"GET":  {Do: list, Token: "k8s-registries-list"},
		"POST": {Do: create, Token: "k8s-registry-create", Audit: &audit.Route{Category: "k8s", ResourceType: "containerRegistry", ResourceNameBodyField: "name"}},
	})
	k.Path(one, map[string]api.Route{
		"PATCH":  {Do: update, Token: "k8s-registry-update", Audit: changes("")},
		"DELETE": {Do: remove, Token: "k8s-registry-delete", Audit: changes("")},
	})
	k.Path(one+"/check", map[string]api.Route{"POST": {Do: recheck, Token: "k8s-registry-check", Audit: changes("test")}})
	k.Path(one+"/repositories", map[string]api.Route{"GET": {Do: repositories, Token: "k8s-registry-repositories"}})
	k.Path(one+"/tags", map[string]api.Route{"GET": {Do: tags, Token: "k8s-registry-tags"}})
	k.Path(one+"/usage", map[string]api.Route{"GET": {Do: new(indexes).usage, Token: "k8s-registry-usage"}})
	k.Path(one+"/pull-secrets", map[string]api.Route{"GET": {Do: pullSecrets, Token: "k8s-registry-pull-secrets"}})
	k.Path("/api/v1/k8s/clusters/{id}/pull-secrets", map[string]api.Route{
		"POST":   {Do: writePullSecret, Token: "k8s-cluster-pull-secret", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesPullSecret", ResourceNameBodyField: "name"}},
		"DELETE": {Do: deletePullSecret, Token: "k8s-cluster-pull-secret-delete", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesPullSecret"}},
	})
}

// registry is a stored registry.
type registry struct {
	ID, Name string
	remote
	LastCheckAt    *time.Time
	LastCheckOK    *bool
	LastCheckError *string
	CreatedAt      time.Time

	sealed *string
}

// remote is what a registry is reached with. Never log it.
type remote struct {
	Kind      string
	URL       string // of the listing API
	Host      string // in the names of images
	Namespace *string
	Username  *string
	Secret    string
	CA        *string
	Insecure  bool
}

const columns = `id, name, kind::text, api_url, registry_host, namespace, username, secret_enc, ca_data_pem, insecure_skip_tls_verify, last_check_at, last_check_ok, last_check_error, created_at`

func scan(row pgx.CollectableRow) (r registry, err error) {
	err = row.Scan(&r.ID, &r.Name, &r.Kind, &r.URL, &r.Host, &r.Namespace, &r.Username, &r.sealed, &r.CA, &r.Insecure, &r.LastCheckAt, &r.LastCheckOK, &r.LastCheckError, &r.CreatedAt)
	return r, err
}

// shown is a registry as the API shows it: without its secret.
func (r registry) shown() map[string]any {
	var checked *web.Time
	if r.LastCheckAt != nil {
		checked = &web.Time{Time: *r.LastCheckAt}
	}
	return map[string]any{
		"id": r.ID, "name": r.Name, "kind": r.Kind, "apiUrl": r.URL, "registryHost": r.Host, "namespace": r.Namespace, "username": r.Username,
		"hasSecret": deref(r.sealed) != "", "hasCa": deref(r.CA) != "", "insecureSkipTlsVerify": r.Insecure,
		"lastCheckAt": checked, "lastCheckOk": r.LastCheckOK, "lastCheckError": r.LastCheckError, "createdAt": web.Time{Time: r.CreatedAt},
	}
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

var (
	errGone  = api.Refuse(http.StatusNotFound, "Registry not found")
	errTaken = api.Refuse(http.StatusConflict, "name_taken")
)

// find returns a registry of a tenant with its secret.
func find(ctx context.Context, c *api.Call, db k8s.Querier, id, lock string) (*registry, error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM container_registries WHERE id = $1 AND tenant_id = $2`+lock, id, c.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	r, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errGone
	}
	if err == nil && deref(r.sealed) != "" {
		r.Secret, err = c.Keys.Decrypt(*r.sealed)
	}
	return &r, err
}

// mayRead lets in who sees at least one whole cluster, and returns which. The
// member of a project sees its namespaces only.
func mayRead(c *api.Call) (k8s.Perimeter, error) {
	p, err := k8s.PerimeterOf(c, k8s.View, false)
	if err == nil && !p.Any() {
		err = api.Refuse(http.StatusForbidden, "Forbidden")
	}
	return p, err
}

// readable returns the registry in the path for a route that only reads.
func readable(c *api.Call) (*registry, k8s.Perimeter, error) {
	p, err := mayRead(c)
	if err != nil {
		return nil, p, err
	}
	r, err := find(c.Context(), c, c.DB, c.Param("id"), "")
	return r, p, err
}

func list(c *api.Call) error {
	if _, err := mayRead(c); err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT `+columns+` FROM container_registries WHERE tenant_id = $1 ORDER BY name`, c.Caller.Tenant)
	if err != nil {
		return err
	}
	all, err := pgx.CollectRows(rows, scan)
	if err != nil {
		return err
	}
	out := make([]map[string]any, len(all))
	for i, r := range all {
		out[i] = r.shown()
	}
	return c.JSON(http.StatusOK, map[string]any{"registries": out})
}

func create(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	in, err := parse(k8s.Body(c), nil)
	if err != nil {
		return err
	}
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return err
	}
	by := c.Caller.UserID
	if by == "" {
		by = c.Caller.CreatorID
	}
	var sealed *string
	if in.Secret != "" {
		text, err := c.Keys.Encrypt(in.Secret)
		if err != nil {
			return err
		}
		sealed = &text
	}
	id, now := ids.CUID(), time.Now().UTC()
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO container_registries (id, tenant_id, name, kind, api_url, registry_host, namespace, username, secret_enc, ca_data_pem, insecure_skip_tls_verify, created_by, created_at, updated_at)
		VALUES ($1, $2, $3, $4::text::"ContainerRegistryKind", $5, $6, $7, $8, $9, $10, $11, $12, $13, $13)`,
		id, c.Caller.Tenant, in.Name, in.Kind, in.URL, in.Host, in.Namespace, in.Username, sealed, in.CA, in.Insecure, nullable(by), now); err != nil {
		return taken(err)
	}
	return check(c, http.StatusCreated, id, in.remote, guard)
}

func taken(err error) error {
	var e *pgconn.PgError
	if errors.As(err, &e) && e.Code == "23505" {
		return errTaken
	}
	return err
}

// same reports whether an edit keeps the registry that a secret was given for:
// its kind, its address, and a trust in certificates that is no looser.
func (r remote) same(next remote) bool {
	return r.Kind == next.Kind && r.URL == next.URL && strings.TrimSpace(deref(r.CA)) == strings.TrimSpace(deref(next.CA)) && (!next.Insecure || r.Insecure)
}

func update(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	id, body := c.Param("id"), k8s.Body(c)
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return err
	}
	var in *input
	err = c.Tx(func(tx pgx.Tx) error {
		stored, err := find(c.Context(), c, tx, id, " FOR UPDATE")
		if err != nil {
			return err
		}
		if in, err = parse(body, stored); err != nil {
			return err
		}
		sealed := stored.sealed
		switch {
		case in.keepsSecret:
			if deref(sealed) != "" && !stored.same(in.remote) {
				return api.Refuse(http.StatusBadRequest, "secret_required")
			}
		case in.Secret == "":
			sealed = nil
		default:
			text, err := c.Keys.Encrypt(in.Secret)
			if err != nil {
				return err
			}
			sealed = &text
		}
		_, err = tx.Exec(c.Context(), `UPDATE container_registries SET name = $3, kind = $4::text::"ContainerRegistryKind", api_url = $5, registry_host = $6, namespace = $7, username = $8,
				secret_enc = $9, ca_data_pem = $10, insecure_skip_tls_verify = $11, last_check_at = NULL, last_check_ok = NULL, last_check_error = NULL, updated_at = $12
			WHERE id = $1 AND tenant_id = $2`,
			id, c.Caller.Tenant, in.Name, in.Kind, in.URL, in.Host, in.Namespace, in.Username, sealed, in.CA, in.Insecure, time.Now().UTC())
		return taken(err)
	})
	if err != nil {
		return err
	}
	return check(c, http.StatusOK, id, in.remote, guard)
}

func remove(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	tag, err := c.DB.Exec(c.Context(), `DELETE FROM container_registries WHERE id = $1 AND tenant_id = $2`, c.Param("id"), c.Caller.Tenant)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errGone
	}
	return c.JSON(http.StatusOK, map[string]any{"ok": true})
}

func recheck(c *api.Call) error {
	if err := c.CanGlobally(k8s.Manage); err != nil {
		return err
	}
	r, err := find(c.Context(), c, c.DB, c.Param("id"), "")
	if err != nil {
		return err
	}
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return err
	}
	return check(c, http.StatusOK, r.ID, r.remote, guard)
}

// check tries the credentials of a registry, keeps what came of it, and answers
// with the registry. One that cannot be reached is no failure of the route.
func check(c *api.Call, status int, id string, r remote, guard k8s.Guard) error {
	var code *string
	if err := open(r, guard).check(c.Context()); err != nil {
		var f *failure
		if !errors.As(err, &f) {
			return err
		}
		code = &f.code
	}
	now := time.Now().UTC()
	rows, err := c.DB.Query(c.Context(), `UPDATE container_registries SET last_check_at = $3, last_check_ok = $4, last_check_error = $5, updated_at = $3 WHERE id = $1 AND tenant_id = $2 RETURNING `+columns,
		id, c.Caller.Tenant, now, code == nil, code)
	if err != nil {
		return err
	}
	stored, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return errGone
	}
	if err != nil {
		return err
	}
	return c.JSON(status, map[string]any{"registry": stored.shown()})
}

// ask reads from the registry in the path and answers with it.
func ask(c *api.Call, read func(context.Context, adapter) (listing, error)) error {
	r, _, err := readable(c)
	if err != nil {
		return err
	}
	guard, err := k8s.TenantGuard(c)
	if err != nil {
		return err
	}
	found, err := read(c.Context(), open(r.remote, guard))
	var f *failure
	if errors.As(err, &f) {
		body := map[string]any{"error": f.code}
		if f.status != 0 {
			body["upstreamStatus"] = f.status
		}
		if f.code == badURL {
			return &api.Refusal{Status: http.StatusBadRequest, Body: body}
		}
		return &api.Refusal{Status: http.StatusBadGateway, Body: body}
	}
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"items": found.items, "truncated": found.cut})
}

func repositories(c *api.Call) error {
	return ask(c, func(ctx context.Context, a adapter) (listing, error) { return a.repositories(ctx) })
}

func tags(c *api.Call) error {
	return ask(c, func(ctx context.Context, a adapter) (listing, error) {
		ref := c.R.URL.Query().Get("ref")
		if ref == "" {
			return listing{}, api.Refuse(http.StatusBadRequest, "ref required")
		}
		return a.tags(ctx, ref)
	})
}
