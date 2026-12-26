package k8sbricks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8scharts"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/k8spolicies"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// work is one step of a run.
type work struct {
	*k8sruns.Run
	plan
	addOn  *addOn
	cl     *k8s.Cluster
	client *k8s.Client
}

func do(r *k8sruns.Run, step string) error {
	w := &work{Run: r}
	if err := r.Plan(&w.plan); err != nil {
		return err
	}
	if w.addOn = addOns[w.Brick]; w.addOn == nil {
		return errors.New("this version of ProxCenter does not know the add-on")
	}
	// A run that goes on after a failure is at work again.
	state := map[string]string{"install": "installing", "uninstall": "uninstalling"}[w.Op]
	if _, err := r.DB.Exec(r.Context(), `UPDATE k8s_infra_bricks SET status = $2, error = NULL, updated_at = now() WHERE run_id = $1 AND status <> $2`, r.ID, state); err != nil {
		return err
	}
	var err error
	if w.cl, err = k8s.Load(r.Call, r.Cluster); err != nil {
		return err
	}
	if w.client, err = w.cl.Client(); err != nil {
		return err
	}
	return map[string]func() error{
		"identity": w.identity, "labels": w.labels, "chart": w.chart, "wait": w.wait, "finish": w.finish, "pool": w.pool, "policies": w.policies,
		"remove": w.remove, "forget": w.forget, "unrule": w.unrule, "sweep": w.sweep,
		"certificates": w.certificates, "plugin": w.plugin, "plugged": w.plugged, "addresses": w.addresses, "unplug": w.unplug, "clear": w.clear,
	}[step]()
}

// privileges are what the driver needs on its storages and on the machines of its
// nodes, and nothing more.
var privileges = []string{"Datastore.Allocate", "Datastore.AllocateSpace", "Datastore.Audit", "VM.Audit", "VM.Config.Disk"}

const tokenName = "csi"

// userOf is the driver's user in Proxmox. The end of the id keeps two clusters
// with the same name apart.
func userOf(cl *k8s.Cluster) string {
	tail := "-" + strings.ToLower(cl.ID[max(0, len(cl.ID)-6):]) + "@pve"
	name := k8sinfra.Users + slug(cl.Name)
	return strings.TrimSuffix(name[:min(len(name), 64-len(tail))], "-") + tail
}

func (w *work) vmids() (out []int) {
	for _, g := range w.Guests {
		out = append(out, g.VMID)
	}
	return out
}

// commands are what an administrator runs when the account of the connection may
// not make the user.
func (w *work) byHand(id k8sinfra.Identity) []string {
	return append([]string{
		"pveum role add " + k8sinfra.Role + ` --privs "` + strings.Join(privileges, ",") + `"`,
		"pveum user add " + id.User + ` --comment "ProxCenter CSI driver"`,
		"pveum user token add " + id.User + " " + tokenName + " --privsep 1",
	}, id.GrantCommands(id.Storages, id.VMIDs)...)
}

// identity gives the driver its user, token and rights in Proxmox, or takes the
// token that an administrator made.
func (w *work) identity() error {
	old, err := k8sinfra.IdentityOf(w.Context(), w.DB, &w.cl.Row)
	if err != nil {
		return err
	}
	if w.CSI.Token != nil {
		if old != nil && old.Managed {
			if err := w.Keep("replaced", replaced{old.Connection, *old}); err != nil {
				return err
			}
		}
		var t token
		if err := w.Secret(&t); err != nil {
			return err
		}
		user, _, _ := strings.Cut(t.ID, "!")
		id := k8sinfra.Identity{Connection: w.Connection, User: user, Token: t.ID, Storages: w.CSI.Storages, VMIDs: w.vmids()}
		w.Say("The driver uses the token %s. It needs these rights, which only an administrator can give it. Run this as root on a Proxmox node:", t.ID)
		for _, line := range id.GrantCommands(id.Storages, id.VMIDs) {
			w.Say("%s", line)
		}
		return w.store(id, t.Secret)
	}
	if err := w.Can("connection.manage", authz.Connection(w.Connection)); err != nil {
		return err
	}
	conn, err := w.PVE(w.Connection)
	if err != nil {
		return err
	}
	id := k8sinfra.Identity{Connection: w.Connection, Managed: true, User: userOf(w.cl), Storages: w.CSI.Storages, VMIDs: w.vmids()}
	if old != nil && old.Managed && old.Connection == w.Connection {
		id.User = old.User
	}
	id.Token = id.User + "!" + tokenName
	err = w.make(conn, id, old)
	var refused *proxmox.StatusError
	if errors.As(err, &refused) && (refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden) {
		w.Warn("The account of the connection may not make this user. Let an administrator run this as root on a Proxmox node:")
		for _, line := range w.byHand(id) {
			w.Warn("%s", line)
		}
		return fmt.Errorf("Proxmox refused: %w. Run the commands in the log, then install the driver again with the token that they print", err)
	}
	return err
}

func (w *work) store(id k8sinfra.Identity, secret string) error {
	var sealed *string
	if secret != "" {
		text, err := w.Keys.Encrypt(secret)
		if err != nil {
			return err
		}
		sealed = &text
	}
	_, err := w.DB.Exec(w.Through(), `INSERT INTO k8s_csi_identities (cluster_id, tenant_id, connection_id, pve_user, token_id, token_enc, managed, storages, vmids, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
		ON CONFLICT (cluster_id) DO UPDATE SET connection_id = excluded.connection_id, pve_user = excluded.pve_user, token_id = excluded.token_id, token_enc = excluded.token_enc, managed = excluded.managed, storages = excluded.storages, vmids = excluded.vmids, updated_at = now()`,
		w.cl.ID, w.cl.Tenant, id.Connection, id.User, id.Token, sealed, id.Managed, id.Storages, id.VMIDs)
	return err
}

// tokenOf returns the stored secret of the driver's token, or nothing.
func (w *work) tokenOf(tokenID string) (string, error) {
	var sealed *string
	var id string
	if err := w.DB.QueryRow(w.Context(), `SELECT token_id, token_enc FROM k8s_csi_identities WHERE cluster_id = $1`, w.cl.ID).Scan(&id, &sealed); err != nil {
		return "", err
	}
	if sealed == nil || *sealed == "" || id != tokenID {
		return "", nil
	}
	secret, err := w.Keys.Decrypt(*sealed)
	w.Hide(secret)
	return secret, err
}

// make makes what is missing of an identity: the role, the user, the token and the
// rights. The row of the identity is there before its user, as the proof that
// ProxCenter made it.
func (w *work) make(conn proxmox.Connection, id k8sinfra.Identity, old *k8sinfra.Identity) error {
	ctx := w.Through()
	post := func(path string, body proxmox.Form) (json.RawMessage, error) {
		return w.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodPost, Path: path, Body: body})
	}
	roles, err := proxmox.Get[[]struct{ RoleID, Privs string }](ctx, w.Proxmox, conn, "/access/roles")
	if err != nil {
		return err
	}
	users, err := proxmox.Get[[]struct{ UserID string }](ctx, w.Proxmox, conn, "/access/users")
	if err != nil {
		return err
	}
	at := slices.IndexFunc(roles, func(r struct{ RoleID, Privs string }) bool { return r.RoleID == k8sinfra.Role })
	if at < 0 {
		if _, err := post("/access/roles", proxmox.Form{{"roleid", k8sinfra.Role}, {"privs", strings.Join(privileges, ",")}}); err != nil {
			return err
		}
		w.Say("Made the role %s with %s.", k8sinfra.Role, strings.Join(privileges, ", "))
	} else {
		have := strings.FieldsFunc(roles[at].Privs, func(r rune) bool { return r == ',' || r == ' ' })
		slices.Sort(have)
		if !slices.Equal(have, privileges) {
			return fmt.Errorf("the role %s in Proxmox has other privileges than the driver needs (%s). ProxCenter did not change it. Remove it or set these: %s", k8sinfra.Role, strings.Join(have, ", "), strings.Join(privileges, ", "))
		}
	}
	there := slices.ContainsFunc(users, func(u struct{ UserID string }) bool { return u.UserID == id.User })
	ours := old != nil && old.Managed && old.User == id.User && old.Connection == id.Connection
	if there && !ours {
		return fmt.Errorf("Proxmox has a user %s already, and ProxCenter has no record of making it. Remove the user, or install the driver with a token of it", id.User)
	}
	if !ours {
		if old != nil && old.Managed {
			if err := w.Keep("replaced", replaced{old.Connection, *old}); err != nil {
				return err
			}
		}
		empty := id
		empty.Storages, empty.VMIDs = []string{}, []int{}
		if err := w.store(empty, ""); err != nil {
			return err
		}
	}
	if !there {
		// Without a password, nobody can sign in as this user.
		if _, err := post("/access/users", proxmox.Form{{"userid", id.User}, {"comment", "ProxCenter CSI driver of " + w.cl.Name}}); err != nil {
			return err
		}
		w.Say("Made the user %s.", id.User)
	}
	secret, err := w.tokenOf(id.Token)
	if err != nil {
		return err
	}
	base := "/access/users/" + proxmox.Escape(id.User) + "/token"
	tokens, err := proxmox.Get[[]struct{ TokenID string }](ctx, w.Proxmox, conn, base)
	if err != nil {
		return err
	}
	has := slices.ContainsFunc(tokens, func(t struct{ TokenID string }) bool { return t.TokenID == tokenName })
	if secret == "" || !has {
		if has { // its secret was shown once, and is lost
			if _, err := w.Proxmox.PVE(ctx, conn, proxmox.Request{Method: http.MethodDelete, Path: base + "/" + tokenName}); err != nil {
				return err
			}
		}
		raw, err := post(base+"/"+tokenName, proxmox.Form{{"privsep", "1"}, {"comment", "ProxCenter CSI driver"}})
		if err != nil {
			return err
		}
		var made struct{ Value string }
		if err := json.Unmarshal(raw, &made); err != nil || made.Value == "" {
			return errors.New("Proxmox made a token and did not say its secret")
		}
		secret = made.Value
		w.Hide(secret)
		w.Say("Made its token.")
	}
	// Until the end, the row also has the rights that are taken away then.
	all := id
	if ours {
		all.Storages, all.VMIDs = union(id.Storages, old.Storages), union(id.VMIDs, old.VMIDs)
	}
	if err := w.store(all, secret); err != nil {
		return err
	}
	given, err := w.rights(conn)
	if err != nil {
		return err
	}
	for _, path := range k8sinfra.Paths(id.Storages, id.VMIDs) {
		if given[path+" "+id.User] && given[path+" "+id.Token] {
			continue
		}
		if err := w.right(conn, id, path, false); err != nil {
			return err
		}
		w.Say("Gave it %s on %s.", k8sinfra.Role, path)
	}
	return nil
}

func union[T comparable](a, b []T) []T {
	out := slices.Clone(a)
	for _, v := range b {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// rights lists who has the role of the driver, as "path who".
func (w *work) rights(conn proxmox.Connection) (map[string]bool, error) {
	all, err := proxmox.Get[[]struct{ Path, RoleID, UGID string }](w.Through(), w.Proxmox, conn, "/access/acl")
	out := map[string]bool{}
	for _, a := range all {
		if a.RoleID == k8sinfra.Role {
			out[a.Path+" "+a.UGID] = true
		}
	}
	return out, err
}

func (w *work) right(conn proxmox.Connection, id k8sinfra.Identity, path string, remove bool) error {
	body := proxmox.Form{{"path", path}, {"roles", k8sinfra.Role}, {"users", id.User}, {"tokens", id.Token}}
	if remove {
		body = append(body, [2]string{"delete", "1"})
	}
	_, err := w.Proxmox.PVE(w.Through(), conn, proxmox.Request{Method: http.MethodPut, Path: "/access/acl", Body: body})
	return err
}

// labels tells the nodes in which Proxmox cluster and on which node they run,
// because the driver places volumes by that.
func (w *work) labels() error {
	conn, err := w.PVE(w.Connection)
	if err != nil {
		return err
	}
	region, err := regionOf(w.Context(), w.Proxmox, conn)
	if err != nil {
		return err
	}
	zones := map[string]string{}
	for _, g := range w.Guests {
		zones[g.Node] = g.Host
	}
	changed, err := label(w.Through(), w.cl, region, zones)
	if len(changed) > 0 {
		w.Say("Labelled %s.", strings.Join(changed, ", "))
	}
	return err
}

func (w *work) chart() (err error) {
	var values map[string]any
	switch {
	case w.MetalLB != nil:
		values = metallbValues()
	case w.Kyverno != nil:
		values = kyvernoValues(*w.Kyverno)
	case w.CSI != nil:
		if values, err = w.csi(); err != nil {
			return err
		}
	case w.Databases != nil:
		if values, err = w.operator(); err != nil {
			return err
		}
	}
	return w.put(w.addOn, values)
}

func (w *work) put(a *addOn, values map[string]any) error {
	manifest, err := a.Put(w.Run, w.client, values)
	if err == nil {
		w.Held = manifest
	}
	return err
}

func (w *work) csi() (map[string]any, error) {
	id, err := k8sinfra.IdentityOf(w.Context(), w.DB, &w.cl.Row)
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, errors.New("the driver has no user in Proxmox")
	}
	secret, err := w.tokenOf(id.Token)
	if err != nil {
		return nil, err
	}
	conn, err := w.PVE(id.Connection)
	if err != nil {
		return nil, err
	}
	region, err := regionOf(w.Context(), w.Proxmox, conn)
	if err != nil {
		return nil, err
	}
	classes, err := w.client.List(w.Context(), classesPath, nil)
	if err != nil {
		return nil, err
	}
	// Without any default class, a chart that names none would wait for its volume
	// forever, so the first of ours becomes it. One that is ours already stays.
	standard, now := w.CSI.Default, ""
	for _, c := range classes.Items {
		if isDefault(c) {
			now = k8s.Name(c)
		}
	}
	i := slices.IndexFunc(w.CSI.Storages, func(s string) bool { return classOf(s) == now })
	switch {
	case now == "" && standard == "":
		standard = w.CSI.Storages[0]
	case now != "" && i < 0 && !w.CSI.Make:
		standard = ""
	case standard == "" && i >= 0:
		standard = w.CSI.Storages[i]
	}
	if err := w.Keep("standard", standard); err != nil {
		return nil, err
	}
	insecure := conn.InsecureTLS || conn.Trust != nil
	if insecure {
		w.Warn("The driver knows only public certificate authorities, so it does not check the certificate of Proxmox.")
	}
	return csiValues(strings.TrimRight(conn.BaseURL, "/")+"/api2/json", insecure, id.Token, secret, region, w.CSI.Storages, standard), nil
}

const classesPath = "/apis/storage.k8s.io/v1/storageclasses"

func isDefault(class any) bool {
	return k8s.Text(class, "metadata", "annotations", defaultClass) == "true"
}

func (w *work) wait() error { return w.runs(w.addOn) }

func (w *work) runs(a *addOn) error {
	manifest, _ := w.Held.(string)
	if manifest == "" { // it goes on after a stop
		var err error
		if manifest, err = a.Manifest(w.Context(), w.client); err != nil {
			return err
		}
	}
	return k8scharts.Ready(w.Run, w.client, manifest, a.Namespace)
}

// replaced is an identity that the driver does not use any more.
type replaced struct {
	Connection string            `json:"connection"`
	Identity   k8sinfra.Identity `json:"identity"`
}

// finish leaves one default class, and takes away the rights that the driver no
// longer needs.
func (w *work) finish() error {
	var standard string
	if w.Kept("standard", &standard); standard != "" {
		classes, err := w.client.List(w.Context(), classesPath, nil)
		if err != nil {
			return err
		}
		for _, c := range classes.Items {
			if name := k8s.Name(c); isDefault(c) && name != classOf(standard) {
				body := k8s.Object{"metadata": k8s.Object{"annotations": k8s.Object{defaultClass: "false"}}}
				if _, err := w.client.Send(w.Through(), http.MethodPatch, k8s.Path(classesPath, name), body, k8s.MergePatch); err != nil {
					return err
				}
				w.Say("“%s” is no longer the default storage class.", name)
			}
		}
		w.Say("“%s” is the default storage class.", classOf(standard))
	}
	var gone replaced
	if w.Kept("replaced", &gone) {
		gone.Identity.Connection = gone.Connection
		w.takeAway(gone.Identity)
	}
	id, err := k8sinfra.IdentityOf(w.Context(), w.DB, &w.cl.Row)
	if err != nil || id == nil || !id.Managed {
		return err
	}
	conn, err := w.PVE(id.Connection)
	if err != nil {
		return err
	}
	wanted := k8sinfra.Paths(w.CSI.Storages, w.vmids())
	for _, path := range k8sinfra.Paths(id.Storages, id.VMIDs) {
		if !slices.Contains(wanted, path) {
			if err := w.right(conn, *id, path, true); err != nil {
				return err
			}
			w.Say("Took its rights on %s away.", path)
		}
	}
	_, err = w.DB.Exec(w.Through(), `UPDATE k8s_csi_identities SET storages = $2, vmids = $3, updated_at = now() WHERE cluster_id = $1`, w.cl.ID, w.CSI.Storages, w.vmids())
	return err
}

// takeAway removes an identity that ProxCenter made. What stays is in the log.
func (w *work) takeAway(id k8sinfra.Identity) (clean bool) {
	conn, err := w.PVE(id.Connection)
	left, commands := []string{"user " + id.User}, id.RemoveCommands()
	if err == nil {
		left, commands = id.Remove(w.Through(), w.Proxmox, conn)
	}
	if len(left) == 0 {
		w.Say("Removed the user %s from Proxmox.", id.User)
		return true
	}
	w.Warn("This stays in Proxmox: %s. Run this as root on a Proxmox node:", strings.Join(left, ", "))
	for _, line := range commands {
		w.Warn("%s", line)
	}
	return false
}

// everybodys is the name of the pool that any Service gets an address from.
const everybodys = "proxcenter"

// pool gives MetalLB its addresses.
func (w *work) pool() error { return w.hand(everybodys, w.MetalLB.Range) }

// hand lets MetalLB hand out a range. Its webhook takes a moment to answer.
func (w *work) hand(name, text string) error {
	span, what := parseRange(text)
	if what != "" {
		return errors.New("the range cannot be read")
	}
	for kind, o := range map[string]k8s.Object{"ipaddresspools": pool(name, span, name == everybodys), "l2advertisements": announcement(name)} {
		var last error
		err := w.Until(slowest, pause, "MetalLB did not take its addresses", func() (bool, error) {
			_, last = w.client.Do(w.Through(), k8s.Request{Method: http.MethodPatch, Path: metallbObjects + kind + "/" + name,
				Query: url.Values{"fieldManager": {"proxcenter"}, "force": {"true"}}, Body: o, Type: k8s.ApplyPatch})
			var refused *k8s.Error
			if errors.As(last, &refused) && refused.Status < 500 && refused.Status != http.StatusNotFound {
				return false, last
			}
			return last == nil, nil
		})
		if err != nil {
			if last != nil && w.Check() == nil {
				return fmt.Errorf("%w: %s", err, k8sruns.Words(last))
			}
			return err
		}
	}
	w.Say("MetalLB hands out %s.", span)
	return nil
}

const metallbObjects = "/apis/metallb.io/v1beta1/namespaces/metallb-system/"

var slowest, pause = 2 * time.Minute, 3 * time.Second

// policies writes the policies that were set before, if any.
func (w *work) policies() error {
	s, err := k8spolicies.Load(w.Context(), w.DB, &w.cl.Row)
	if err != nil {
		return err
	}
	if !anyRule(s) {
		w.Say("No policy is set. Kyverno judges nothing until one is.")
		return nil
	}
	var last error
	err = w.Until(slowest, pause, "Kyverno did not take the policies", func() (bool, error) {
		_, _, last = k8spolicies.Apply(w.Through(), w.Kit, w.cl, s, "", k8spolicies.ExposureOf(w.cl))
		var refused *k8spolicies.Refused
		if errors.As(last, &refused) && refused.Code != "cluster" {
			return false, last
		}
		return last == nil, nil
	})
	if err != nil && last != nil && w.Check() == nil {
		return fmt.Errorf("%w: %s", err, k8sruns.Words(last))
	}
	return err
}

func anyRule(s k8spolicies.Settings) bool {
	for _, r := range s.Rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// remove uninstalls the chart. For the driver it looks once more whether volumes
// need it, and for the operator whether there are databases.
func (w *work) remove() error {
	if w.Brick == "csi" {
		d, err := k8sinfra.Detect(w.Context(), w.client, nil)
		if err != nil {
			return err
		}
		if len(d.Volumes) > 0 {
			return fmt.Errorf("the cluster has %d volumes of this driver by now, such as %s/%s. Nothing was removed", len(d.Volumes), d.Volumes[0].Namespace, d.Volumes[0].Claim)
		}
	}
	if w.Brick == "databases" {
		if err := w.noDatabases(); err != nil {
			return err
		}
	}
	err := w.addOn.Remove(w.Run, w.client)
	if err != nil && w.Brick == "kyverno" {
		// It still runs, so its policies come back.
		s, err2 := k8spolicies.Load(w.Through(), w.DB, &w.cl.Row)
		if err2 == nil && anyRule(s) {
			_, _, err2 = k8spolicies.Apply(w.Through(), w.Kit, w.cl, s, "", k8spolicies.ExposureOf(w.cl))
		}
		if err2 != nil {
			w.Warn("The policies could not be written back: %s", k8sruns.Words(err2))
		} else {
			w.Say("The policies are in place again.")
		}
	}
	return err
}

// forget removes the driver's user from Proxmox, now that nothing uses it.
func (w *work) forget() error {
	id, err := k8sinfra.IdentityOf(w.Context(), w.DB, &w.cl.Row)
	if err != nil || id == nil {
		return err
	}
	if !id.Managed {
		w.Warn("The user %s was made by hand, so it stays. To remove it, run this as root on a Proxmox node:", id.User)
		for _, line := range id.RemoveCommands() {
			w.Warn("%s", line)
		}
	} else if !w.takeAway(*id) {
		return nil // the row stays, so that removing the cluster tries again
	}
	_, err = w.DB.Exec(w.Through(), `DELETE FROM k8s_csi_identities WHERE cluster_id = $1`, w.cl.ID)
	return err
}

// unrule takes the policies of ProxCenter away while Kyverno runs, and leaves the
// settings, so that they can come back.
func (w *work) unrule() error {
	all, err := w.client.List(w.Context(), k8spolicies.Path, url.Values{"limit": {"500"}})
	if k8s.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, o := range all.Items {
		if rule := k8spolicies.RuleOf(o); rule != "" {
			if err := w.client.Delete(w.Through(), k8s.Path(k8spolicies.Path, k8s.Name(o))); err != nil && !k8s.IsNotFound(err) {
				return err
			}
			w.Say("Deleted the policy “%s”.", rule)
		}
	}
	return nil
}

var kyvernoGroup = regexp.MustCompile(`(^|\.)kyverno\.io$|^wgpolicyk8s\.io$`)

// sweep takes away the webhooks of a Kyverno that is gone, because the cluster
// would wait for them at every request, and the kinds that hold nothing.
func (w *work) sweep() error {
	for _, kind := range []string{"validatingwebhookconfigurations", "mutatingwebhookconfigurations"} {
		path := "/apis/admissionregistration.k8s.io/v1/" + kind
		all, err := w.client.List(w.Context(), path, url.Values{"labelSelector": {"webhook.kyverno.io/managed-by=kyverno"}, "limit": {"500"}})
		if err != nil {
			return err
		}
		for _, o := range all.Items {
			if err := w.client.Delete(w.Through(), k8s.Path(path, k8s.Name(o))); err != nil && !k8s.IsNotFound(err) {
				return err
			}
			w.Say("Deleted the webhook “%s”.", k8s.Name(o))
		}
	}
	const definitions = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions"
	all, err := w.client.List(w.Context(), definitions, url.Values{"labelSelector": {"app.kubernetes.io/instance=kyverno"}, "limit": {"500"}})
	if err != nil {
		return err
	}
	for _, d := range all.Items {
		if !kyvernoGroup.MatchString(k8s.Text(d, "spec", "group")) {
			continue
		}
		held, err := w.holds(w.Context(), d)
		if err != nil {
			return err
		}
		if held {
			w.Warn("“%s” stays, because the cluster has objects of this kind.", k8s.Name(d))
			continue
		}
		if err := w.client.Delete(w.Through(), k8s.Path(definitions, k8s.Name(d))); err != nil && !k8s.IsNotFound(err) {
			return err
		}
	}
	w.Say("The namespace “%s” stays.", w.addOn.Namespace)
	_, err = w.DB.Exec(w.Through(), `DELETE FROM k8s_policy_settings WHERE cluster_id = $1`, w.cl.ID)
	return err
}

// holds reports whether a cluster has any object of a kind.
func (w *work) holds(ctx context.Context, definition any) (bool, error) {
	for _, v := range k8s.Items(definition, "spec", "versions") {
		if served, _ := k8s.At(v, "served").(bool); served {
			all, err := w.client.List(ctx, k8s.Path("/apis", k8s.Text(definition, "spec", "group"), k8s.Text(v, "name"), k8s.Text(definition, "spec", "names", "plural")), url.Values{"limit": {"1"}})
			if k8s.IsNotFound(err) {
				return false, nil
			}
			return len(all.Items) > 0, err
		}
	}
	return false, nil
}
