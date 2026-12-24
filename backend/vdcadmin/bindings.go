package vdcadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/providerconns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/secret"
	"github.com/fakebizprez/proxcenter-go/backend/vdcnet"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// A binding gives a vDC a namespace on a Backup Server: a token that may only
// use this namespace, and a storage on the cluster that logs in with it.
//
// Intended differences from Node:
//
//   - A datastore or a namespace with a name Proxmox does not take is refused.
//     An empty namespace gave the tenant rights on the whole datastore.
//   - A second binding of a vDC on one server shares the token of the first.
//     Node made a new secret, and the first storage stopped working. Unbinding
//     one takes only its rights away while another is left.
//   - A namespace inside or around one of another tenant is refused, because
//     rights reach down to the namespaces below.
//   - A storage that is there already must lead to the same place.
//   - Unbinding stops when Proxmox does not delete the storage, and says when
//     the token could not be revoked.
//   - A binding by hand only takes a storage of the cluster of the vDC, and is
//     written with it or not at all.
type binding struct {
	ID        string   `json:"id"`
	VDC       string   `json:"vdcId"`
	Server    string   `json:"pbsConnectionId"`
	Datastore string   `json:"datastore"`
	Namespace string   `json:"namespace"`
	Mode      string   `json:"mode"`
	Token     *string  `json:"pbsTokenId"`
	CreatedAt web.Time `json:"createdAt"`

	secret *string // as stored
}

// credential is the token a tenant's storage logs in with.
type credential struct{ id, secret string }

const bindingColumns = `id, vdc_id, pbs_connection_id, datastore, namespace, coalesce(mode, 'auto'), pbs_token_id, created_at, pbs_token_secret`

func scanBinding(row pgx.CollectableRow) (b binding, err error) {
	return b, row.Scan(&b.ID, &b.VDC, &b.Server, &b.Datastore, &b.Namespace, &b.Mode, &b.Token, &b.CreatedAt, &b.secret)
}

func bindings(ctx context.Context, k *api.Kit, where string, args ...any) ([]binding, error) {
	rows, _ := k.DB.Query(ctx, `SELECT `+bindingColumns+` FROM vdc_pbs_namespaces WHERE `+where+` ORDER BY created_at, id`, args...)
	return pgx.CollectRows(rows, scanBinding)
}

// bindingNow serializes the changes, because the bindings of a vDC share a token
// and the name of their storage.
var bindingNow sync.Mutex

func registerBindings(k *api.Kit, path string) {
	row := func(action string) *audit.Route {
		return &audit.Route{Category: "admin", ResourceType: "pbs_binding", ResourceParam: "bindingId", Action: action}
	}
	k.Path(path, map[string]api.Route{
		"GET":  {Do: superAdmin(listBindings)},
		"POST": {Do: superAdmin(bind), Audit: &audit.Route{Category: "admin", ResourceType: "vdc", ResourceParam: "id"}},
	})
	k.Path(path+"/{bindingId}", map[string]api.Route{"DELETE": {Do: superAdmin(unbind), Audit: row("")}})
	k.Path(path+"/{bindingId}/retry-pve-storage", map[string]api.Route{"POST": {Do: superAdmin(retryStorage), Audit: row("sync")}})
}

func superAdmin(do func(*api.Call) error) func(*api.Call) error {
	return func(c *api.Call) error {
		if err := providerconns.SuperAdmin(c); err != nil {
			return err
		}
		return do(c)
	}
}

func listBindings(c *api.Call) error {
	all, err := bindings(c.Context(), c.Kit, `vdc_id = $1`, c.Param("id"))
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{append([]binding{}, all...)})
}

// place is what a binding needs to know of its vDC.
type place struct {
	id, slug, tenant, tenantSlug, connection string
	nodes                                    []string
}

func readPlace(ctx context.Context, k *api.Kit, id string) (p place, err error) {
	err = k.DB.QueryRow(ctx, `SELECT v.id, v.slug, t.id, t.slug, v.connection_id, ARRAY(SELECT node_name FROM vdc_nodes WHERE vdc_id = v.id ORDER BY node_name)
		FROM vdcs v JOIN tenants t ON t.id = v.tenant_id WHERE v.id = $1`, id).Scan(&p.id, &p.slug, &p.tenant, &p.tenantSlug, &p.connection, &p.nodes)
	if errors.Is(err, pgx.ErrNoRows) {
		err = wrong("vDC not found: " + id)
	}
	return p, err
}

// storageName is the name of the storage on the cluster.
func (p place) storageName() string {
	name := "pbs-" + notPlain.ReplaceAllString(strings.ToLower(p.tenantSlug), "") + "-" + notPlain.ReplaceAllString(strings.ToLower(p.slug), "")
	return name[:min(len(name), 40)]
}

func (p place) tokenName() string { return "vdc-" + p.id[:min(len(p.id), 8)] }

// server is a Backup Server and what a cluster needs to use it.
type server struct {
	proxmox.Connection
	id, host, fingerprint, user string
}

func readServer(ctx context.Context, k *api.Kit, id string) (s server, err error) {
	var kind string
	var fingerprint *string
	err = k.DB.QueryRow(ctx, `SELECT type, fingerprint FROM "Connection" WHERE id = $1`, id).Scan(&kind, &fingerprint)
	switch {
	case errors.Is(err, pgx.ErrNoRows) || err == nil && kind != "pbs":
		return s, wrong("PBS connection not found: " + id)
	case err != nil:
		return s, err
	case fingerprint == nil || *fingerprint == "":
		return s, wrong("PBS fingerprint missing — capture it on the connection first")
	}
	if s.Connection, err = k.Loader.PBSUnchecked(ctx, id); err != nil {
		return s, err
	}
	s.id, s.fingerprint = id, *fingerprint
	var named bool
	if s.user, _, named = strings.Cut(string(s.Token), "!"); !named || s.user == "" {
		return s, wrong("Unexpected PBS root token format; expected user@realm!tokenid:secret")
	}
	s.host = hostOf(s.BaseURL)
	return s, nil
}

var portForm = regexp.MustCompile(`:\d{1,5}$`)

func hostOf(address string) string {
	_, host, found := strings.Cut(address, "://")
	if !found {
		host = address
	}
	host, _, _ = strings.Cut(host, "/")
	return portForm.ReplaceAllString(host, "")
}

var pbsName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// checkNames refuses what is no datastore or namespace. An empty namespace is
// the whole datastore.
func checkNames(datastore, namespace string) error {
	const deepest, longest = 7, 256 // as Proxmox Backup Server has it
	if !pbsName.MatchString(datastore) {
		return bad(`"%s" is not the name of a datastore`, datastore)
	}
	parts := strings.Split(namespace, "/")
	ok := len(parts) <= deepest && len(namespace) <= longest
	for _, part := range parts {
		ok = ok && pbsName.MatchString(part)
	}
	if !ok {
		return bad(`"%s" is not a namespace a vDC can have`, namespace)
	}
	return nil
}

func bind(c *api.Call) error {
	in, err := loose.ReadOr(c.R.Body)
	if err != nil {
		in = nil
	}
	b := binding{ID: ids.UUID(), VDC: c.Param("id"), Server: in.String("pbsConnectionId"), Datastore: in.String("datastore"), Mode: "auto", CreatedAt: web.Time{Time: now()}}
	if b.Server == "" || b.Datastore == "" {
		return bad("Missing pbsConnectionId or datastore")
	}
	if in["mode"] == "manual" {
		b.Mode = "manual"
	}
	b.Namespace = in.String("namespace")
	if b.Mode == "manual" && b.Namespace == "" {
		return bad("Missing namespace (required in manual mode)")
	}
	ctx := context.WithoutCancel(c.Context())
	bindingNow.Lock()
	defer bindingNow.Unlock()
	p, err := readPlace(ctx, c.Kit, b.VDC)
	if err != nil {
		return err
	}
	if in["namespace"] == nil {
		b.Namespace = "tenant-" + p.tenantSlug + "/vdc-" + p.slug
	}
	if err := checkNames(b.Datastore, b.Namespace); err != nil {
		return err
	}
	var steps any
	if b.Mode == "manual" {
		steps, err = bindByHand(ctx, c, p, b, in)
	} else {
		steps, err = bindAuto(ctx, c, p, &b)
	}
	if err != nil {
		return failed(http.StatusInternalServerError, "", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"data": b, "steps": steps})
}

func (b binding) exists() error {
	return wrong(fmt.Sprintf("Binding already exists (%s/%s). Delete it first if you want to recreate.", b.Datastore, b.Namespace))
}

// checkOwner lets only a server of the provider be bound: a tenant with a
// server of its own shares it with nobody.
func checkOwner(ctx context.Context, k *api.Kit, id string) error {
	var owner string
	err := k.DB.QueryRow(ctx, `SELECT tenant_id FROM "Connection" WHERE id = $1`, id).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return wrong("PBS connection " + id + " not found")
	}
	if err == nil && owner != "default" {
		return wrong("PBS connection " + id + " is owned by tenant " + owner + "; vDC bindings can only target provider-pool PBS")
	}
	return err
}

func (b binding) insert(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `INSERT INTO vdc_pbs_namespaces (id, vdc_id, pbs_connection_id, datastore, namespace, mode, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		b.ID, b.VDC, b.Server, b.Datastore, b.Namespace, b.Mode, b.CreatedAt.Time)
	return b.explain(err, "")
}

// explain words a row that exists already.
func (b binding) explain(err error, storage string) error {
	var e *pgconn.PgError
	if !duplicate(err) || !errors.As(err, &e) {
		return err
	}
	if strings.Contains(e.ConstraintName, "storage_name") {
		return wrong(`The storage "` + storage + `" already belongs to a binding on this cluster`)
	}
	return b.exists()
}

// insertStorage writes down the storage of a binding and lets the vDC use it.
func (b binding) insertStorage(ctx context.Context, tx pgx.Tx, connection, name string, managed bool) error {
	if _, err := tx.Exec(ctx, `INSERT INTO vdc_pbs_pve_storages (id, vdc_pbs_namespace_id, pve_connection_id, pve_storage_name, managed, created_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		ids.UUID(), b.ID, connection, name, managed, now()); err != nil {
		return b.explain(err, name)
	}
	_, err := tx.Exec(ctx, `INSERT INTO vdc_storages (id, vdc_id, storage_id) VALUES ($1, $2, $3) ON CONFLICT (vdc_id, storage_id) DO NOTHING`, ids.UUID(), b.VDC, name)
	return err
}

func bindByHand(ctx context.Context, c *api.Call, p place, b binding, in loose.Object) (any, error) {
	var kind string
	err := c.DB.QueryRow(ctx, `SELECT type FROM "Connection" WHERE id = $1`, b.Server).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && kind != "pbs" {
		return nil, wrong("PBS connection not found: " + b.Server)
	}
	if err == nil {
		err = checkOwner(ctx, c.Kit, b.Server)
	}
	if err != nil {
		return nil, err
	}
	name := in.String("pveStorageName")
	if name != "" && !storageID.MatchString(name) {
		return nil, bad(`"%s" is not the name of a storage`, name)
	}
	if on := in["pveConnectionId"]; name != "" && on != nil && on != p.connection {
		return nil, bad("The storage must be on the cluster of the vDC")
	}
	steps := map[string]string{"mode": "manual", "pveStorage": "skipped"}
	return steps, tx(ctx, c.Kit, func(tx pgx.Tx) error {
		if err := b.insert(ctx, tx); err != nil || name == "" {
			return err
		}
		steps["pveStorage"] = "ok"
		return b.insertStorage(ctx, tx, p.connection, name, false)
	})
}

type storageStep struct {
	Connection string `json:"pveConnectionId"`
	Name       string `json:"name"`
	Status     string `json:"status"` // ok or failed
	Error      string `json:"error,omitempty"`
}

type autoSteps struct {
	Namespace string        `json:"namespace"`
	Token     string        `json:"token"`
	ACL       string        `json:"acl"`
	Storages  []storageStep `json:"pveStorages"`
}

// bindAuto makes the namespace, a token for it, and the storage. A storage that
// fails is told in the steps, because it can be tried again. Before that, a
// failure takes back what was made, except for the namespace, which may have
// been there with backups in it.
func bindAuto(ctx context.Context, c *api.Call, p place, b *binding) (any, error) {
	s, err := readServer(ctx, c.Kit, b.Server)
	if err != nil {
		return nil, err
	}
	if same, err := bindings(ctx, c.Kit, `pbs_connection_id = $1 AND datastore = $2 AND namespace = $3`, b.Server, b.Datastore, b.Namespace); err != nil || len(same) > 0 {
		return nil, errors.Join(err, b.exists())
	}
	var owner string
	err = c.DB.QueryRow(ctx, `SELECT v.name FROM vdc_pbs_namespaces b JOIN vdcs v ON v.id = b.vdc_id WHERE b.pbs_connection_id = $1 AND b.datastore = $2 AND v.tenant_id <> $4
		AND (starts_with(b.namespace || '/', $3 || '/') OR starts_with($3 || '/', b.namespace || '/')) LIMIT 1`, b.Server, b.Datastore, b.Namespace, p.tenant).Scan(&owner)
	if err == nil {
		return nil, conflict(`The namespace "%s" would share its backups with vDC "%s" of another tenant`, b.Namespace, owner)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	if err := checkOwner(ctx, c.Kit, b.Server); err != nil {
		return nil, err
	}
	// The row goes first. It keeps the server from being deleted or given away
	// meanwhile, and shows that somebody uses the token.
	if err := tx(ctx, c.Kit, func(tx pgx.Tx) error { return b.insert(ctx, tx) }); err != nil {
		return nil, err
	}
	token, err := b.provision(ctx, c.Kit, s, p)
	if err != nil {
		return nil, err
	}
	b.Token = &token.id
	steps := autoSteps{"ok", "ok", "ok", []storageStep{{Connection: p.connection, Name: p.storageName(), Status: "ok"}}}
	if err := b.addStorage(ctx, c.Kit, s, p, token); err != nil {
		step := &steps.Storages[0]
		step.Status, step.Error = "failed", explain(c, err)
	}
	return steps, nil
}

// provision makes the namespace and the token with its rights, and completes
// the row, or takes back the token and the row.
func (b binding) provision(ctx context.Context, k *api.Kit, s server, p place) (token credential, err error) {
	minted, granted := false, false
	defer func() {
		if err == nil {
			return
		}
		if _, lost := k.DB.Exec(ctx, `DELETE FROM vdc_pbs_namespaces WHERE id = $1`, b.ID); lost != nil {
			k.Log.Error("a binding stays that was not finished", "binding", b.ID, "error", lost)
		}
		var undo error
		if minted {
			undo = s.deleteToken(ctx, k, p.tokenName())
		} else if granted {
			undo = s.grant(ctx, k, token.id, b.Datastore, b.Namespace, "DatastoreBackup", true)
		}
		if undo != nil {
			k.Log.Error("a token keeps rights on a backup server that it should not have", "connection", s.id, "token", p.tokenName(), "error", undo)
		}
	}()
	if err := s.makeNamespace(ctx, k, b.Datastore, b.Namespace); err != nil {
		return token, err
	}
	shared, err := bindings(ctx, k, `vdc_id = $1 AND pbs_connection_id = $2 AND id <> $3 AND pbs_token_id IS NOT NULL AND pbs_token_secret IS NOT NULL`, b.VDC, b.Server, b.ID)
	if err != nil {
		return token, err
	}
	if len(shared) > 0 {
		token, err = shared[0].token(k)
	} else {
		token, err = s.mint(ctx, k, p.tokenName())
		minted = err == nil || proxmox.MaybeDone(err)
	}
	if err != nil {
		return token, err
	}
	granted = true
	if err := s.grant(ctx, k, token.id, b.Datastore, b.Namespace, "DatastoreBackup", false); err != nil {
		return token, err
	}
	if err := s.grant(ctx, k, token.id, b.Datastore, "", "DatastoreAudit", false); err != nil {
		return token, err
	}
	if err := s.waitFor(ctx, k, token, b.Datastore); err != nil {
		return token, err
	}
	sealed, err := k.Keys.Encrypt(token.secret)
	if err != nil {
		return token, err
	}
	done, err := k.DB.Exec(ctx, `UPDATE vdc_pbs_namespaces SET pbs_token_id = $2, pbs_token_secret = $3 WHERE id = $1`, b.ID, token.id, sealed)
	if err == nil && done.RowsAffected() == 0 {
		err = conflict("The vDC or the backup server was deleted meanwhile")
	}
	return token, err
}

// token opens the token of a binding. Old rows have the secret as it is.
func (b binding) token(k *api.Kit) (credential, error) {
	if b.Token == nil || *b.Token == "" || b.secret == nil || *b.secret == "" {
		return credential{}, bad("Binding has no token — delete and recreate it")
	}
	plain := *b.secret
	if secret.IsSealed(plain) {
		var err error
		if plain, err = k.Keys.Decrypt(plain); err != nil {
			return credential{}, err
		}
	}
	return credential{id: *b.Token, secret: plain}, nil
}

func (s server) send(ctx context.Context, k *api.Kit, method, path string, body any) (json.RawMessage, error) {
	return k.Proxmox.PBS(ctx, s.Connection, proxmox.Request{Method: method, Path: path, Body: body})
}

type level struct {
	Name   string `json:"name"`
	Parent string `json:"parent,omitempty"`
}

func (s server) makeNamespace(ctx context.Context, k *api.Kit, datastore, namespace string) error {
	path, parent := "/admin/datastore/"+proxmox.Escape(datastore)+"/namespace", ""
	for _, name := range strings.Split(namespace, "/") {
		whole := name
		if parent != "" {
			whole = parent + "/" + name
		}
		raw, err := s.send(ctx, k, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		var have []struct{ NS string }
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &have); err != nil {
				return err
			}
		}
		there := false
		for _, n := range have {
			there = there || n.NS == whole
		}
		if !there {
			if _, err := s.send(ctx, k, http.MethodPost, path, level{name, parent}); err != nil {
				return err
			}
		}
		parent = whole
	}
	return nil
}

func (s server) tokenPath(name string) string {
	return "/access/users/" + s.user + "/token/" + proxmox.Escape(name)
}

// mint makes a token. Only then does the server show the secret, so a token
// that is there already is made again.
func (s server) mint(ctx context.Context, k *api.Kit, name string) (credential, error) {
	for again := range 2 {
		if again > 0 {
			if err := s.deleteToken(ctx, k, name); err != nil {
				return credential{}, err
			}
		}
		var there struct{ TokenID string }
		if raw, err := s.send(ctx, k, http.MethodGet, s.tokenPath(name), nil); err == nil && json.Unmarshal(raw, &there) == nil && there.TokenID != "" {
			continue
		}
		raw, err := s.send(ctx, k, http.MethodPost, s.tokenPath(name), map[string]any{})
		if err != nil {
			return credential{}, err
		}
		made := struct{ TokenID, Value string }{TokenID: s.user + "!" + name}
		if err := json.Unmarshal(raw, &made); err == nil && made.Value != "" {
			return credential{id: made.TokenID, secret: made.Value}, nil
		}
	}
	return credential{}, wrong("Failed to mint sub-token (no secret)")
}

func (s server) deleteToken(ctx context.Context, k *api.Kit, name string) error {
	if _, err := s.send(ctx, k, http.MethodDelete, s.tokenPath(name), nil); err != nil && !vdcnet.Gone(err) {
		return err
	}
	return nil
}

// grant gives a token a role on a namespace, or on a datastore without one, or
// takes it away.
func (s server) grant(ctx context.Context, k *api.Kit, token, datastore, namespace, role string, away bool) error {
	path := "/datastore/" + datastore
	if namespace != "" {
		path += "/" + namespace
	}
	_, err := s.send(ctx, k, http.MethodPut, "/access/acl", struct {
		Path      string `json:"path"`
		Token     string `json:"auth-id"`
		Role      string `json:"role"`
		Propagate bool   `json:"propagate"`
		Delete    bool   `json:"delete,omitempty"`
	}{path, token, role, true, away})
	return err
}

// A Backup Server takes some seconds until new rights count. The cluster would
// say that it cannot find the datastore.
var readyWithin, readyEvery = 15 * time.Second, 250 * time.Millisecond

func (s server) waitFor(ctx context.Context, k *api.Kit, token credential, datastore string) error {
	as, tries, start := s, 0, time.Now()
	as.Token = proxmox.Token(token.id + ":" + token.secret)
	for {
		tries++
		_, err := as.send(ctx, k, http.MethodGet, "/admin/datastore/"+proxmox.Escape(datastore)+"/status", nil)
		if err == nil {
			return nil
		}
		if time.Since(start) >= readyWithin {
			text, _ := vdcnet.Words(err)
			return wrong(fmt.Sprintf("PBS sub-token %s not ready on /admin/datastore/%s/status after %dms (%d polls): %s", token.id, datastore, readyWithin.Milliseconds(), tries, text))
		}
		time.Sleep(readyEvery)
	}
}

// probeFailed matches what Proxmox VE says while the rights of a new token do
// not count yet.
var probeFailed = regexp.MustCompile(`(?i)cannot find datastore|no such datastore|403|401|authentication failed|permission check failed|no such namespace`)

var storageWaits = []time.Duration{1500 * time.Millisecond, 3 * time.Second, 5 * time.Second}

// addStorage makes the storage on the cluster and writes it down.
func (b binding) addStorage(ctx context.Context, k *api.Kit, s server, p place, token credential) error {
	conn, err := k.Loader.PVE(ctx, provider, p.connection)
	if err != nil {
		return err
	}
	name := p.storageName()
	made, err := b.makeStorage(ctx, k, conn, name, s, p, token)
	if err != nil {
		return err
	}
	err = tx(ctx, k, func(tx pgx.Tx) error { return b.insertStorage(ctx, tx, p.connection, name, true) })
	if err != nil && made {
		if undo := deleteStorage(ctx, k, conn, name); undo != nil {
			k.Log.Error("a storage stays in Proxmox that belongs to no binding", "storage", name, "error", undo)
		}
	}
	return err
}

func (b binding) makeStorage(ctx context.Context, k *api.Kit, conn proxmox.Connection, name string, s server, p place, token credential) (made bool, err error) {
	path := "/storage/" + proxmox.Escape(name)
	find := func() (there bool, err error) {
		have, err := proxmox.Get[map[string]any](ctx, k.Proxmox, conn, path)
		if err != nil || have == nil {
			if vdcnet.Gone(err) {
				err = nil
			}
			return false, err
		}
		for key, want := range map[string]string{"type": "pbs", "server": s.host, "datastore": b.Datastore, "namespace": b.Namespace, "username": token.id} {
			if loose.Text(have[key]) != want {
				return true, conflict(`A storage named "%s" exists already and leads somewhere else`, name)
			}
		}
		return true, nil
	}
	there, err := find()
	if err != nil {
		return false, err
	}
	if there {
		// It may still have the secret of an earlier token.
		_, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPut, Path: path, Body: proxmox.Form{{"password", token.secret}, {"fingerprint", s.fingerprint}}})
		return false, err
	}
	form := proxmox.Form{{"storage", name}, {"type", "pbs"}, {"server", s.host}, {"datastore", b.Datastore}, {"namespace", b.Namespace}, {"username", token.id}, {"password", token.secret}, {"fingerprint", s.fingerprint}, {"content", "backup"}}
	if len(p.nodes) > 0 {
		form.Add("nodes", strings.Join(p.nodes, ","))
	}
	for try := 0; ; try++ {
		_, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPost, Path: "/storage", Body: form})
		if err == nil {
			return true, nil
		}
		if proxmox.MaybeDone(err) {
			if there, lookup := find(); there && lookup == nil {
				return true, nil
			}
			return false, err
		}
		if try == len(storageWaits) || !probeFailed.MatchString(err.Error()) {
			return false, err
		}
		time.Sleep(storageWaits[try])
	}
}

func deleteStorage(ctx context.Context, k *api.Kit, conn proxmox.Connection, name string) error {
	if _, err := k.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodDelete, Path: "/storage/" + proxmox.Escape(name)}); err != nil && !vdcnet.Gone(err) {
		return err
	}
	return nil
}

var errNoBinding = api.Refuse(http.StatusNotFound, "Binding not found")

// retryStorage makes the storage of a binding that is still without one.
func retryStorage(c *api.Call) error {
	ctx := context.WithoutCancel(c.Context())
	bindingNow.Lock()
	defer bindingNow.Unlock()
	found, err := bindings(ctx, c.Kit, `id = $1 AND vdc_id = $2`, c.Param("bindingId"), c.Param("id"))
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return errNoBinding
	}
	b := found[0]
	token, err := b.token(c.Kit)
	if err != nil {
		return err
	}
	answer := func(status, name string) error {
		return c.JSON(http.StatusOK, data{map[string]string{"status": status, "storageName": name}})
	}
	have, err := storagesOf(ctx, c.Kit, b.ID)
	if err != nil {
		return err
	}
	if len(have) > 0 {
		return answer("already_exists", have[0].Name)
	}
	p, err := readPlace(ctx, c.Kit, b.VDC)
	if err != nil {
		return err
	}
	s, err := readServer(ctx, c.Kit, b.Server)
	if err != nil {
		return err
	}
	if err := b.addStorage(ctx, c.Kit, s, p, token); err != nil {
		return failed(http.StatusInternalServerError, "", err)
	}
	return answer("created", p.storageName())
}

type boundStorage struct {
	Connection, Name string
	Managed          bool
}

func storagesOf(ctx context.Context, k *api.Kit, id string) ([]boundStorage, error) {
	rows, _ := k.DB.Query(ctx, `SELECT pve_connection_id, pve_storage_name, managed FROM vdc_pbs_pve_storages WHERE vdc_pbs_namespace_id = $1 ORDER BY created_at, id`, id)
	return pgx.CollectRows(rows, pgx.RowToStructByPos[boundStorage])
}

func unbind(c *api.Call) error {
	ctx := context.WithoutCancel(c.Context())
	bindingNow.Lock()
	defer bindingNow.Unlock()
	found, err := bindings(ctx, c.Kit, `id = $1`, c.Param("bindingId"))
	if err != nil {
		return err
	}
	answer := map[string]any{"ok": true}
	if len(found) == 0 { // as in Node, it is gone
		return c.JSON(http.StatusOK, answer)
	}
	if found[0].VDC != c.Param("id") {
		return errNoBinding
	}
	warning, err := found[0].remove(ctx, c.Kit)
	if err != nil {
		return err
	}
	if warning != "" {
		answer["warnings"] = []string{warning}
		if _, err := c.Audit.Record(ctx, audit.Entry{Action: "delete", Category: "admin", ResourceType: "pbs_binding", ResourceID: found[0].ID, Details: map[string]any{"vdcId": found[0].VDC, "warnings": []string{warning}}}); err != nil {
			return err
		}
	}
	return c.JSON(http.StatusOK, answer)
}

// unbindAll removes the bindings of a vDC that is about to be deleted.
func unbindAll(ctx context.Context, k *api.Kit, vdcID string) (warnings []string, err error) {
	bindingNow.Lock()
	defer bindingNow.Unlock()
	all, err := bindings(ctx, k, `vdc_id = $1`, vdcID)
	if err != nil {
		return nil, err
	}
	for _, b := range all {
		warning, err := b.remove(ctx, k)
		if err != nil {
			return nil, err
		}
		if warning != "" {
			warnings = append(warnings, warning)
		}
	}
	return warnings, nil
}

// remove deletes the storage, the token and the row of a binding. The
// namespace stays with its backups. When the storage stays, so does the row,
// and the removal can be repeated. A server that is gone for good must not keep
// a binding forever, so a token that stays is only a warning.
func (b binding) remove(ctx context.Context, k *api.Kit) (warning string, err error) {
	storages, err := storagesOf(ctx, k, b.ID)
	if err != nil {
		return "", err
	}
	names := []string{}
	for _, s := range storages {
		names = append(names, s.Name)
		if !s.Managed {
			continue
		}
		conn, err := k.Loader.PVE(ctx, provider, s.Connection)
		if errors.Is(err, proxmox.ErrNotFound) {
			continue // the cluster is no longer ours
		}
		if err == nil {
			err = deleteStorage(ctx, k, conn, s.Name)
		}
		if err != nil {
			return "", failed(http.StatusBadGateway, `Cannot delete the storage "`+s.Name+`": `, err)
		}
	}
	if b.Mode == "auto" && b.Token != nil && *b.Token != "" {
		if err := b.revoke(ctx, k); err != nil {
			k.Log.Error("cannot revoke the token of a binding", "binding", b.ID, "error", err)
			warning = "The token " + *b.Token + " could not be revoked on the backup server. Delete it there."
		}
	}
	return warning, tx(ctx, k, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM vdc_storages WHERE vdc_id = $1 AND storage_id = ANY ($2)`, b.VDC, names); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM vdc_pbs_namespaces WHERE id = $1`, b.ID)
		return err
	})
}

// revoke deletes the token, or only its rights on this namespace while another
// binding uses it.
func (b binding) revoke(ctx context.Context, k *api.Kit) error {
	s, err := readServer(ctx, k, b.Server)
	if err != nil {
		return err
	}
	others, err := bindings(ctx, k, `pbs_connection_id = $1 AND pbs_token_id = $2 AND id <> $3`, b.Server, *b.Token, b.ID)
	if err != nil {
		return err
	}
	if len(others) > 0 {
		return s.grant(ctx, k, *b.Token, b.Datastore, b.Namespace, "DatastoreBackup", true)
	}
	_, name, ok := strings.Cut(*b.Token, "!")
	if !ok {
		return errors.New("the token has no name")
	}
	return s.deleteToken(ctx, k, name)
}
