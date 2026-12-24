package k8sregistry

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	managedBy    = "app.kubernetes.io/managed-by"
	registryName = "proxcenter.io/registry"
	registryID   = "proxcenter.io/registry-id"
	secretType   = "kubernetes.io/dockerconfigjson"
	secretKey    = ".dockerconfigjson"
)

var (
	label     = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

func isLabel(s string) bool     { return len(s) <= 63 && label.MatchString(s) }
func isSubdomain(s string) bool { return len(s) <= 253 && subdomain.MatchString(s) }

type login struct {
	Username *string `json:"username,omitempty"`
	Password *string `json:"password,omitempty"`
	Auth     string  `json:"auth"`
}

// hostKey is the name kubelets know a registry by.
func (r remote) hostKey() string {
	if r.Host == hubHost {
		return "https://index.docker.io/v1/"
	}
	return r.Host
}

func (r remote) login() login {
	user := deref(r.Username)
	return login{&user, &r.Secret, base64.StdEncoding.EncodeToString([]byte(user + ":" + r.Secret))}
}

// dockerConfig is what a kubelet reads the credentials of a registry from.
func (r remote) dockerConfig() ([]byte, error) {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	err := e.Encode(map[string]any{"auths": map[string]login{r.hostKey(): r.login()}})
	return bytes.TrimSuffix(b.Bytes(), []byte("\n")), err
}

// current reports whether a docker config has the credentials the registry has
// now.
func (r remote) current(config []byte) bool {
	if deref(r.Username) == "" || r.Secret == "" {
		return false
	}
	var have struct{ Auths map[string]*login }
	if json.Unmarshal(config, &have) != nil || have.Auths[r.hostKey()] == nil {
		return false
	}
	is, want := *have.Auths[r.hostKey()], r.login()
	if is.Username != nil || is.Password != nil {
		return is.Username != nil && is.Password != nil && *is.Username == *want.Username && *is.Password == *want.Password
	}
	return is.Auth == want.Auth
}

// pullSecret is one that ProxCenter wrote, without what it holds.
type pullSecret struct {
	ClusterID       string    `json:"clusterId"`
	ClusterName     string    `json:"clusterName"`
	Namespace       string    `json:"namespace"`
	Name            string    `json:"name"`
	ServiceAccounts []string  `json:"serviceAccounts"`
	CreatedAt       *web.Time `json:"createdAt"`
	Current         bool      `json:"current"`
}

// pullSecrets shows where ProxCenter wrote the credentials of a registry, in the
// clusters the caller sees, and whether they are still the right ones.
func pullSecrets(c *api.Call) error {
	r, sees, err := readable(c)
	if err != nil {
		return err
	}
	found, clusters, err := acrossClusters(c, sees.Has, r.secretsIn)
	if err != nil {
		return err
	}
	slices.SortStableFunc(found, func(a, b pullSecret) int {
		return cmp.Or(loose.Compare(a.ClusterName, b.ClusterName), loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name))
	})
	if found == nil {
		found = []pullSecret{}
	}
	return c.JSON(http.StatusOK, map[string]any{"items": found, "clusters": clusters})
}

func (r *registry) secretsIn(ctx context.Context, cl *k8s.Client, of k8s.Row) ([]pullSecret, bool, error) {
	secrets, err := listSome(ctx, cl, "/api/v1/secrets", "labelSelector", managedBy+"=proxcenter", "fieldSelector", "type="+secretType)
	if err != nil || len(secrets.Items) == 0 {
		return nil, secrets.More, err
	}
	accounts, err := listSome(ctx, cl, "/api/v1/serviceaccounts")
	if err != nil {
		return nil, false, err
	}
	users := map[[2]string][]string{}
	for _, a := range accounts.Items {
		for _, ref := range k8s.Items(a, "imagePullSecrets") {
			key := [2]string{k8s.Namespace(a), k8s.Text(ref, "name")}
			users[key] = append(users[key], k8s.Name(a))
		}
	}
	var out []pullSecret
	for _, s := range secrets.Items {
		config, isText := k8s.At(s, "data", secretKey).(string)
		if k8s.Namespace(s) == "" || k8s.Name(s) == "" || !isText || !r.owns(s) {
			continue
		}
		raw, _ := base64.StdEncoding.DecodeString(config)
		one := pullSecret{of.ID, of.Name, k8s.Namespace(s), k8s.Name(s), users[[2]string{k8s.Namespace(s), k8s.Name(s)}], nil, r.current(raw)}
		if one.ServiceAccounts == nil {
			one.ServiceAccounts = []string{}
		}
		slices.Sort(one.ServiceAccounts)
		if at, err := time.Parse(time.RFC3339, k8s.Text(s, "metadata", "creationTimestamp")); err == nil {
			one.CreatedAt = &web.Time{Time: at}
		}
		out = append(out, one)
	}
	return out, secrets.More || accounts.More, nil
}

// owns reports whether a secret was written for this registry. Old ones have
// only the name.
func (r *registry) owns(secret any) bool {
	if id := k8s.Text(secret, "metadata", "annotations", registryID); id != "" {
		return id == r.ID
	}
	return k8s.Text(secret, "metadata", "annotations", registryName) == r.Name
}

func isOurs(o any) bool { return k8s.Text(o, "metadata", "labels", managedBy) == "proxcenter" }

var errConflict = &k8s.Error{Status: http.StatusConflict}

// writePullSecret puts the credentials of a registry into a namespace, where the
// kubelets find them, and into a service account when that is asked. They are
// neither in the answer nor in the log.
func writePullSecret(c *api.Call) error {
	id := c.Param("id")
	if err := k8s.Can(c, k8s.Manage, id); err != nil {
		return err
	}
	body := k8s.Body(c)
	text := func(field string) string { s, _ := body[field].(string); return strings.TrimSpace(s) }
	registry, namespace, name, account := text("registryId"), text("namespace"), text("name"), text("serviceAccount")
	switch bad := func(code string) error { return api.Refuse(http.StatusBadRequest, code) }; {
	case registry == "":
		return bad("invalid_registry")
	case !isLabel(namespace):
		return bad("invalid_namespace")
	case !isSubdomain(name):
		return bad("invalid_name")
	case account != "" && !isSubdomain(account):
		return bad("invalid_service_account")
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	r, err := find(c.Context(), c, c.DB, registry, "")
	if err != nil {
		return err
	}
	if deref(r.Username) == "" || r.Secret == "" {
		return api.Refuse(http.StatusBadRequest, "no_credentials")
	}
	details := map[string]any{"cluster": cl.Name, "namespace": namespace, "registry": r.Name, "serviceAccount": nullable(account)}
	row := audit.Entry{Action: "create", ResourceType: "kubernetesPullSecret", ResourceID: id + "/" + namespace + "/" + name, ResourceName: name, Details: details}
	created, added, err := r.writeInto(c.Context(), cl, namespace, name, account)
	if err != nil {
		return failed(c, row, err)
	}
	details["created"], details["serviceAccountUpdated"] = created, added
	status := http.StatusCreated
	if !created {
		row.Action, status = "update", http.StatusOK
	}
	if err := k8s.Record(c, row); err != nil {
		return err
	}
	return c.JSON(status, map[string]any{"created": created, "serviceAccountUpdated": added})
}

// failed records a change that the cluster did not make in full, and refuses.
func failed(c *api.Call, row audit.Entry, err error) error {
	row.Status, row.Details["error"] = audit.Failure, k8s.Code(err)
	if err := k8s.Record(c, row); err != nil {
		return err
	}
	return k8s.Refuse(err)
}

func (r *registry) writeInto(ctx context.Context, cl *k8s.Cluster, namespace, name, account string) (created, added bool, err error) {
	client, err := cl.Client()
	if err != nil {
		return false, false, err
	}
	defer client.Close()
	accountAt := k8s.Path("/api/v1/namespaces", namespace, "serviceaccounts", account)
	var pulls []any
	if account != "" { // first, so that a missing one fails before anything is written
		sa, err := client.Get(ctx, accountAt)
		if err != nil {
			return false, false, err
		}
		pulls = k8s.Items(sa, "imagePullSecrets")
	}
	config, err := r.dockerConfig()
	if err != nil {
		return false, false, err
	}
	meta := k8s.Object{"name": name, "namespace": namespace, "labels": k8s.Object{managedBy: "proxcenter"}, "annotations": k8s.Object{registryName: r.Name, registryID: r.ID}}
	secret := k8s.Object{"apiVersion": "v1", "kind": "Secret", "type": secretType, "metadata": meta, "data": k8s.Object{secretKey: base64.StdEncoding.EncodeToString(config)}}
	all := k8s.Path("/api/v1/namespaces", namespace, "secrets")
	have, err := client.Get(ctx, k8s.Path(all, name))
	switch {
	case k8s.IsNotFound(err):
		created = true
		_, err = client.Send(ctx, http.MethodPost, all, secret, "")
	case err == nil && !isOurs(have):
		err = errConflict
	case err == nil:
		meta["resourceVersion"] = k8s.Text(have, "metadata", "resourceVersion")
		_, err = client.Send(ctx, http.MethodPut, k8s.Path(all, name), secret, "")
	}
	if err != nil || account == "" || at(pulls, name) >= 0 {
		return created, false, err
	}
	// Only this one is added, whatever happens to the others meanwhile.
	patch := []any{k8s.Object{"op": "add", "path": "/imagePullSecrets/-", "value": k8s.Object{"name": name}}}
	if len(pulls) == 0 {
		patch = []any{k8s.Object{"op": "add", "path": "/imagePullSecrets", "value": []any{k8s.Object{"name": name}}}}
	}
	_, err = client.Send(ctx, http.MethodPatch, accountAt, patch, k8s.JSONPatch)
	return created, err == nil, err
}

// at returns the place of a secret in the list of a service account, or -1.
func at(pulls []any, name string) int {
	return slices.IndexFunc(pulls, func(p any) bool { return k8s.Text(p, "name") == name })
}

// deletePullSecret takes a secret that ProxCenter wrote out of the service
// accounts of its namespace, and then deletes it.
func deletePullSecret(c *api.Call) error {
	id := c.Param("id")
	if err := k8s.Can(c, k8s.Manage, id); err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, name := strings.TrimSpace(q.Get("namespace")), strings.TrimSpace(q.Get("name"))
	if !isLabel(namespace) {
		return api.Refuse(http.StatusBadRequest, "invalid_namespace")
	}
	if !isSubdomain(name) {
		return api.Refuse(http.StatusBadRequest, "invalid_name")
	}
	cl, err := k8s.Load(c, id)
	if err != nil {
		return err
	}
	row := audit.Entry{Action: "delete", ResourceType: "kubernetesPullSecret", ResourceID: id + "/" + namespace + "/" + name, ResourceName: name,
		Details: map[string]any{"cluster": cl.Name, "namespace": namespace}}
	cleared, err := takeOut(c.Context(), cl, namespace, name)
	if err != nil {
		return failed(c, row, err)
	}
	row.Details["serviceAccounts"] = cleared
	if err := k8s.Record(c, row); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"serviceAccounts": cleared})
}

func takeOut(ctx context.Context, cl *k8s.Cluster, namespace, name string) ([]string, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	path := k8s.Path("/api/v1/namespaces", namespace, "secrets", name)
	secret, err := client.Get(ctx, path)
	if err != nil {
		return nil, err
	}
	if !isOurs(secret) {
		return nil, errConflict
	}
	accounts, err := listSome(ctx, client, k8s.Path("/api/v1/namespaces", namespace, "serviceaccounts"))
	if err != nil {
		return nil, err
	}
	cleared := []string{}
	for _, a := range accounts.Items {
		i := at(k8s.Items(a, "imagePullSecrets"), name)
		if i < 0 {
			continue
		}
		// The test makes this fail when the list has moved, or it would take out
		// another secret.
		place := "/imagePullSecrets/" + strconv.Itoa(i)
		if _, err := client.Send(ctx, http.MethodPatch, k8s.Path("/api/v1/namespaces", namespace, "serviceaccounts", k8s.Name(a)),
			[]any{k8s.Object{"op": "test", "path": place + "/name", "value": name}, k8s.Object{"op": "remove", "path": place}}, k8s.JSONPatch); err != nil {
			return nil, err
		}
		cleared = append(cleared, k8s.Name(a))
	}
	slices.Sort(cleared)
	return cleared, client.Delete(ctx, path)
}
