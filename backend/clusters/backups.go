package clusters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// ourToken starts the name of every token made for a storage.
const ourToken = "pxc-"

var (
	backupName    = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9._-]*$`)
	namespaceName = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	notInToken    = regexp.MustCompile(`[^a-z0-9]+`)
	notThere      = regexp.MustCompile(`(?i)\b404\b|does not exist`)
	// Proxmox VE looks at the server while it adds the storage, and the server
	// takes seconds to know a new token.
	notYet = regexp.MustCompile(`(?i)cannot find datastore|no such datastore|403|401|authentication failed|permission check failed|no such namespace`)
)

func checkBackupName(name string) error {
	switch {
	case name == "":
		return coded(http.StatusBadRequest, "Storage name is required", "storage_required")
	case len(name) > 40:
		return coded(http.StatusBadRequest, "Storage name must be at most 40 characters", "storage_too_long")
	case !backupName.MatchString(name):
		return coded(http.StatusBadRequest, "Storage name must start with a letter and hold only letters, digits, dots, dashes or underscores", "storage_invalid")
	}
	return nil
}

func cleanNamespace(s string) (string, error) {
	s = strings.Trim(strings.TrimSpace(s), "/")
	if s == "" {
		return "", nil
	}
	levels := strings.Split(s, "/")
	if len(levels) > 8 {
		return "", coded(http.StatusBadRequest, "Namespace must be at most 8 levels deep", "namespace_too_deep")
	}
	if slices.ContainsFunc(levels, func(l string) bool { return !namespaceName.MatchString(l) }) {
		return "", coded(http.StatusBadRequest, "Namespace levels may hold only letters, digits, dashes and underscores", "namespace_invalid")
	}
	return s, nil
}

// tokenFor names the token of one storage of one cluster. The hash keeps two
// clusters of the same name apart: a new secret for the one would stop the
// backups of the other.
func tokenFor(connection, name, storage string) string {
	slug := func(s string, most int) string {
		s = strings.Trim(notInToken.ReplaceAllString(strings.ToLower(s), "-"), "-")
		return s[:min(len(s), most)]
	}
	sum := sha256.Sum256([]byte(connection))
	parts := []string{"pxc", slug(name, 16), slug(storage, 20), hex.EncodeToString(sum[:])[:6]}
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), "-")
}

// backupServer is a Proxmox Backup Server as a cluster reaches it.
type backupServer struct {
	client      *proxmox.Client
	conn        proxmox.Connection
	host        string
	port        int
	fingerprint string
	user        string // the owner of our token, and of the tokens we make
}

func (k cluster) backupServer(id string) (s backupServer, err error) {
	var fingerprint *string
	if err := k.DB.QueryRow(k.ctx, `SELECT fingerprint FROM "Connection" WHERE id = $1 AND type = 'pbs' AND tenant_id = $2`, id, k.Caller.Tenant).Scan(&fingerprint); err != nil {
		return s, err
	}
	if fingerprint == nil || *fingerprint == "" {
		return s, api.Refuse(http.StatusInternalServerError, "PBS fingerprint missing — capture it on the connection first")
	}
	s.client, s.fingerprint = k.Proxmox, *fingerprint
	if s.conn, err = k.PBS(id); err != nil {
		return s, err
	}
	token := string(s.conn.Token)
	user, _, ok := strings.Cut(token, "!")
	if !ok || user == "" {
		return s, api.Refuse(http.StatusInternalServerError, "Unexpected PBS root token format; expected user@realm!tokenid:secret")
	}
	s.user = user
	s.host, s.port = hostPort(s.conn.BaseURL)
	return s, nil
}

const usualPort = 8007

func hostPort(baseURL string) (string, int) {
	rest := strings.TrimPrefix(strings.TrimPrefix(baseURL, "https://"), "http://")
	rest, _, _ = strings.Cut(rest, "/")
	if at := strings.LastIndex(rest, ":"); at >= 0 {
		if port, err := strconv.ParseUint(rest[at+1:], 10, 16); err == nil {
			return rest[:at], int(port)
		}
	}
	return rest, usualPort
}

func (s backupServer) send(ctx context.Context, method, path string, body any) (v any, err error) {
	raw, err := s.client.PBS(ctx, s.conn, proxmox.Request{Method: method, Path: path, Body: body})
	if err == nil && raw != nil {
		err = json.Unmarshal(raw, &v)
	}
	return v, err
}

// makeNamespace makes each level of a namespace that is not there.
func (s backupServer) makeNamespace(ctx context.Context, datastore, namespace string) error {
	path, parent := "/admin/datastore/"+proxmox.Escape(datastore)+"/namespace", ""
	for _, name := range strings.Split(namespace, "/") {
		at := strings.TrimPrefix(parent+"/"+name, "/")
		v, err := s.send(ctx, http.MethodGet, path, nil)
		if err != nil {
			return err
		}
		known, _ := objects(v)
		if !slices.ContainsFunc(known, func(r row) bool { return r["ns"] == at }) {
			body := row{"name": name}
			if parent != "" {
				body["parent"] = parent
			}
			if _, err := s.send(ctx, http.MethodPost, path, body); err != nil {
				return err
			}
		}
		parent = at
	}
	return nil
}

func (s backupServer) tokenPath(name string) string {
	return "/access/users/" + s.user + "/token/" + proxmox.Escape(name)
}

// makeToken makes a token and returns its secret, which the server shows once.
// Without one, the token was there already.
func (s backupServer) makeToken(ctx context.Context, name string) (id, secret string, err error) {
	id = s.user + "!" + name
	if v, err := s.send(ctx, http.MethodGet, s.tokenPath(name), nil); err == nil {
		if known, _ := v.(row); loose.Truthy(known["tokenid"]) {
			return id, "", nil
		}
	}
	v, err := s.send(ctx, http.MethodPost, s.tokenPath(name), row{})
	if err != nil {
		return "", "", err
	}
	made, _ := v.(row)
	if given := text(made["tokenid"]); given != "" {
		id = given
	}
	return id, text(made["value"]), nil
}

func (s backupServer) dropToken(ctx context.Context, name string) error {
	_, err := s.send(ctx, http.MethodDelete, s.tokenPath(name), nil)
	if refused := (*proxmox.StatusError)(nil); errors.As(err, &refused) && refused.Status == http.StatusNotFound {
		return nil
	}
	return err
}

func (s backupServer) grant(ctx context.Context, path, token, role string) error {
	_, err := s.send(ctx, http.MethodPut, "/access/acl", struct {
		Path      string `json:"path"`
		Token     string `json:"auth-id"`
		Role      string `json:"role"`
		Propagate bool   `json:"propagate"`
	}{path, token, role, true})
	return err
}

// waitFor waits until the server knows a new token and its rights.
func (s backupServer) waitFor(ctx context.Context, datastore, token, secret string) error {
	const patience = 15 * time.Second
	s.conn.Token = proxmox.Token(token + ":" + secret)
	path := "/admin/datastore/" + proxmox.Escape(datastore) + "/status"
	var last error
	looks := 0
	for end := time.Now().Add(patience); time.Now().Before(end); time.Sleep(250 * time.Millisecond) {
		looks++
		if _, last = s.send(ctx, http.MethodGet, path, nil); last == nil {
			return nil
		}
	}
	return api.Refuse(http.StatusInternalServerError, fmt.Sprintf("PBS sub-token %s not ready on /admin/datastore/%s/status after %dms (%d polls): %v", token, datastore, patience.Milliseconds(), looks, last))
}

func (k cluster) hasStorage(name string) (bool, error) {
	v, err := k.get("/storage/" + proxmox.Escape(name))
	if err != nil {
		if notThere.MatchString(err.Error()) {
			return false, nil
		}
		return false, err
	}
	return loose.Truthy(v), nil
}

// attachment is a datastore to attach to a cluster.
type attachment struct {
	storage, datastore, namespace string
	nodes                         []string
}

// attachBackups adds a datastore of a known Backup Server to a cluster. The
// cluster gets a token of its own that only reaches that datastore, never the
// one ProxCenter uses, which every node could read.
func attachBackups(c *api.Call, body loose.Object) error {
	server := loose.Text(body["pbsConnectionId"])
	if !loose.Truthy(body["pbsConnectionId"]) || server == "" {
		return coded(http.StatusBadRequest, "pbsConnectionId is required: only a backup server declared in the connections can be attached", "pbs_connection_required")
	}
	name := strings.TrimSpace(loose.Text(body["storage"]))
	k, err := toChange(c)
	k.id = c.Param("id")
	var answer row
	if err == nil {
		// Without this check the route would open a datastore to someone who may
		// not see it.
		if err := c.Can("backup.view", authz.Resource{Kind: authz.KindPBS, ID: server}); err != nil {
			return err
		}
		var known bool
		err = c.DB.QueryRow(k.ctx, `SELECT EXISTS (SELECT 1 FROM "Connection" WHERE id = $1 AND type = 'pbs' AND tenant_id = $2)`, server, c.Caller.Tenant).Scan(&known)
		if err == nil && !known {
			return api.Refuse(http.StatusNotFound, "PBS connection not found")
		}
	}
	a := attachment{storage: name, datastore: strings.TrimSpace(loose.Text(body["datastore"]))}
	if err == nil {
		values, _ := body["nodes"].(list)
		var asked []string
		for _, v := range values {
			asked = append(asked, loose.Text(v))
		}
		if err = k.unknownNodes(asked); isRefusal(err) {
			return err
		}
		a.nodes = asked
	}
	if err == nil {
		answer, err = k.attach(a, loose.Text(body["namespace"]), server)
	}
	if err != nil {
		if name == "" {
			name = "(unnamed)"
		}
		message := err.Error()
		if isRefusal(err) || ours(err) {
			message = problem(err)
		}
		k.record("create", name, audit.Failure, message, row{"type": "pbs", "pbsConnectionId": server})
		return err
	}
	k.record("create", name, audit.Success, "", row{
		"connectionName": k.conn.Name, "type": "pbs", "server": answer["server"], "datastore": a.datastore, "namespace": or(answer["namespace"], nil),
		"nodes": answer["nodes"], "credentials": answer["credentials"], "pbsConnectionId": server,
	})
	return c.JSON(http.StatusCreated, data{answer})
}

func (k cluster) attach(a attachment, namespace, server string) (row, error) {
	if err := checkBackupName(a.storage); err != nil {
		return nil, err
	}
	var err error
	if a.namespace, err = cleanNamespace(namespace); err != nil {
		return nil, err
	}
	if a.datastore == "" {
		return nil, coded(http.StatusBadRequest, "Datastore is required", "datastore_required")
	}
	// The name must be free before anything happens on the server: a new secret
	// for the token of a storage in use would stop its backups.
	if there, err := k.hasStorage(a.storage); err != nil {
		return nil, err
	} else if there {
		return nil, coded(http.StatusConflict, fmt.Sprintf(`A storage named "%s" already exists on this cluster`, a.storage), "storage_exists")
	}
	s, err := k.backupServer(server)
	if err != nil {
		return nil, err
	}
	name := tokenFor(k.id, k.conn.Name, a.storage)
	steps := row{"namespace": "skipped", "token": "created", "acl": "ok"}
	if a.namespace != "" {
		if err := s.makeNamespace(k.ctx, a.datastore, a.namespace); err != nil {
			return nil, err
		}
		steps["namespace"] = "created"
	}
	token, secret, err := s.makeToken(k.ctx, name)
	if err == nil && secret == "" {
		// A token of an earlier storage. Nothing uses it, because no storage has
		// this name, so it is made again to get a secret.
		steps["token"] = "rotated"
		if err = s.dropToken(k.ctx, name); err == nil {
			token, secret, err = s.makeToken(k.ctx, name)
		}
	}
	if err != nil {
		return nil, err
	}
	if secret == "" {
		return nil, coded(http.StatusBadGateway, "PBS returned no secret for the storage token", "token_secret_missing")
	}
	if err := k.useToken(s, a, token, secret); err != nil {
		if e := s.dropToken(k.ctx, name); e != nil {
			k.Log.Error("a token that nothing uses is left on a backup server", "server", server, "token", token, "error", e)
		}
		return nil, err
	}
	nodes := append([]string{}, a.nodes...)
	return row{"storage": a.storage, "server": s.host, "datastore": a.datastore, "namespace": a.namespace, "nodes": nodes, "credentials": "scoped-token", "tokenId": token, "steps": steps}, nil
}

// useToken gives a token its rights and hands it to the cluster.
func (k cluster) useToken(s backupServer, a attachment, token, secret string) error {
	path := "/datastore/" + a.datastore
	// Proxmox VE has to see the datastore itself. This role shows names only.
	if err := s.grant(k.ctx, path, token, "DatastoreAudit"); err != nil {
		return err
	}
	if a.namespace != "" {
		path += "/" + a.namespace
	}
	if err := s.grant(k.ctx, path, token, "DatastoreBackup"); err != nil {
		return err
	}
	if err := s.waitFor(k.ctx, a.datastore, token, secret); err != nil {
		return err
	}
	if there, err := k.hasStorage(a.storage); err != nil || there {
		return err
	}
	form := proxmox.Form{{"storage", a.storage}, {"type", "pbs"}, {"server", s.host}, {"datastore", a.datastore}}
	if a.namespace != "" {
		form.Add("namespace", a.namespace) // Proxmox refuses an empty one
	}
	form = append(form, proxmox.Form{{"username", token}, {"password", secret}, {"fingerprint", s.fingerprint}, {"content", "backup"}}...)
	if len(a.nodes) > 0 {
		form.Add("nodes", strings.Join(a.nodes, ","))
	}
	if s.port != usualPort {
		form.Add("port", strconv.Itoa(s.port))
	}
	waits := []time.Duration{1500 * time.Millisecond, 3 * time.Second, 5 * time.Second}
	for try := 0; ; try++ {
		_, err := k.Proxmox.PVE(k.ctx, k.conn, proxmox.Request{Method: http.MethodPost, Path: "/storage", Body: form})
		var refused *proxmox.StatusError
		if err == nil || try == len(waits) || !errors.As(err, &refused) || !notYet.MatchString(err.Error()) {
			return err
		}
		time.Sleep(waits[try])
	}
}

// detachBackups takes a Backup Server storage off a cluster and revokes the
// token made for it, unless another storage may still use that.
func (k cluster) detachBackups(name string) (row, error) {
	type connection struct{ ID, Name, Type string }
	rows, err := k.DB.Query(k.ctx, `SELECT id, name, type FROM "Connection" WHERE type IN ('pve', 'pbs') AND tenant_id = $1 ORDER BY name, id`, k.Caller.Tenant)
	if err != nil {
		return nil, err
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[connection])
	if err != nil {
		return nil, err
	}
	name = strings.TrimSpace(name)
	if err := checkBackupName(name); err != nil {
		return nil, err
	}
	config, err := k.config(name)
	if err != nil && !notThere.MatchString(err.Error()) {
		return nil, err
	}
	if err != nil || config == nil {
		return nil, coded(http.StatusNotFound, fmt.Sprintf(`Storage "%s" does not exist on this cluster`, name), "storage_not_found")
	}
	if kind := text(config["type"]); kind != "pbs" {
		if kind == "" {
			kind = "unknown"
		}
		return nil, coded(http.StatusBadRequest, fmt.Sprintf(`Storage "%s" is of type %s; only PBS storages can be detached here`, name, kind), "storage_not_pbs")
	}
	if err := k.deleteStorage(name); err != nil && !notThere.MatchString(err.Error()) {
		return nil, err
	}

	token := loose.Text(config["username"])
	finish := func(fate string, usedBy []string) (row, error) {
		answer, status := row{"storage": name, "token": fate}, audit.Success
		details := row{"connectionName": k.conn.Name, "type": "pbs", "token": fate, "tokenId": nil, "usedBy": nil}
		if fate != "kept-unmanaged" {
			answer["tokenId"], details["tokenId"] = token, token
		}
		if len(usedBy) > 0 {
			answer["usedBy"], details["usedBy"] = usedBy, usedBy
		}
		if fate == "revoke-failed" {
			status = audit.Warning
		}
		k.record("delete", name, status, "", details)
		return answer, nil
	}
	_, short, _ := strings.Cut(token, "!")
	if last := token[strings.LastIndex(token, "!")+1:]; short == "" || !strings.HasPrefix(last, ourToken) {
		return finish("kept-unmanaged", nil)
	}
	// A cluster that cannot be asked counts as one that uses the token. A token
	// too many can be revoked later, while a revoked one stops backups.
	var usedBy, unreachable []string
	for _, other := range all {
		if other.Type != "pve" || other.ID == k.id {
			continue
		}
		conn, err := k.PVE(other.ID)
		if err != nil {
			k.Log.Warn("cannot check a cluster for a token", "connection", other.ID, "error", err)
			unreachable = append(unreachable, other.Name)
			continue
		}
		storages, err := proxmox.Get[[]row](k.ctx, k.Proxmox, conn, "/storage")
		if err != nil || slices.ContainsFunc(storages, func(s row) bool { return s["type"] == "pbs" && loose.Text(s["username"]) == token }) {
			usedBy = append(usedBy, other.Name)
		}
	}
	if usedBy = append(usedBy, unreachable...); len(usedBy) > 0 {
		return finish("kept-in-use", usedBy)
	}
	host := strings.ToLower(strings.TrimSpace(loose.Text(config["server"])))
	for _, other := range all {
		if other.Type != "pbs" || host == "" {
			continue
		}
		s, err := k.backupServer(other.ID)
		if err != nil || strings.ToLower(s.host) != host {
			continue // it cannot be the one that gave us the token
		}
		if err := s.dropToken(k.ctx, short); err != nil {
			k.Log.Error("cannot revoke the token of a storage", "server", other.ID, "token", token, "error", err)
			return finish("revoke-failed", nil)
		}
		return finish("revoked", nil)
	}
	return finish("kept-unknown-pbs", nil)
}
