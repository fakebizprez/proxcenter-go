package k8saccess

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const (
	core = "/api/v1"
	rbac = "/apis/rbac.authorization.k8s.io/v1"

	// home is the namespace of the ServiceAccounts. No pod runs in it.
	home = "proxcenter-users"

	managedBy   = "app.kubernetes.io/managed-by"
	accessLabel = "proxcenter.io/user-access"
	userNote    = "proxcenter.io/user"

	// minToken is the shortest life of a token that Kubernetes takes.
	minToken = 10 * time.Minute
)

// gone takes no notice of an object that is not there.
func gone(err error) error {
	if k8s.IsNotFound(err) {
		return nil
	}
	return err
}

func accountBinding(account string) string { return prefix + "user-access:" + account }

// binding is a binding of a role to one subject. ns is empty for the whole
// cluster.
func binding(name, ns string, labels map[string]string, role string, subject k8s.Object) k8s.Object {
	meta := k8s.Object{"name": name, "labels": labels}
	if ns != "" {
		meta["namespace"] = ns
	}
	return k8s.Object{
		"metadata": meta,
		"roleRef":  k8s.Object{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": role},
		"subjects": []any{subject},
	}
}

// bindings is where the bindings of a namespace are, or those of the cluster.
func bindings(ns string) string {
	if ns == "" {
		return rbac + "/clusterrolebindings"
	}
	return k8s.Path(rbac+"/namespaces", ns, "rolebindings")
}

func accountGrant(account, ns, role string) k8s.Object {
	return binding(accountBinding(account), ns, map[string]string{managedBy: "proxcenter", accessLabel: account}, role,
		k8s.Object{"kind": "ServiceAccount", "name": account, "namespace": home})
}

// everything reads a list to its end. One that is too long is an error, because
// what is not seen would be taken for what is not there.
func everything(ctx context.Context, cl *k8s.Client, path string, q url.Values) ([]any, error) {
	l, err := cl.All(ctx, path, q)
	if err == nil && l.More {
		err = errors.New("the cluster has too many objects of a kind")
	}
	return l.Items, err
}

// allBindings reads the bindings of the cluster and then those of namespaces.
func allBindings(ctx context.Context, cl *k8s.Client, selector string) ([]any, error) {
	var q url.Values
	if selector != "" {
		q = url.Values{"labelSelector": {selector}}
	}
	of, err := everything(ctx, cl, bindings(""), q)
	if err != nil {
		return nil, err
	}
	in, err := everything(ctx, cl, rbac+"/rolebindings", q)
	return append(of, in...), err
}

// reconcile gives an account exactly some grants. What it may no longer have
// goes first, so that a right is gone even when a later call fails.
func reconcile(ctx context.Context, cl *k8s.Client, account string, g Grants) error {
	found, err := allBindings(ctx, cl, accessLabel+"="+account)
	if err != nil {
		return err
	}
	kept := map[string]bool{}
	for _, b := range found {
		ns := k8s.Namespace(b)
		want := g.Namespaces[ns]
		if ns == "" {
			want = g.role()
		}
		if want != "" && k8s.Text(b, "roleRef", "name") == want && !kept[ns] {
			kept[ns] = true
			continue
		}
		if err := gone(cl.Delete(ctx, k8s.Path(bindings(ns), k8s.Name(b)))); err != nil {
			return err
		}
	}
	if g.Cluster != nil && !kept[""] {
		if _, err := cl.Send(ctx, http.MethodPost, bindings(""), accountGrant(account, "", *g.Cluster), ""); err != nil {
			return err
		}
	}
	for _, ns := range slices.Sorted(maps.Keys(g.Namespaces)) {
		if kept[ns] {
			continue
		}
		if _, err := cl.Send(ctx, http.MethodPost, bindings(ns), accountGrant(account, ns, g.Namespaces[ns]), ""); gone(err) != nil {
			return err
		}
	}
	return nil
}

// removeAccount takes an account and its bindings out of a cluster. Its token
// ends with it.
func removeAccount(ctx context.Context, cl *k8s.Client, account string) error {
	if err := gone(cl.Delete(ctx, k8s.Path(core+"/namespaces", home, "serviceaccounts", account))); err != nil {
		return err
	}
	return reconcile(ctx, cl, account, none())
}

// issue makes an account anew, with some grants and one token. A token from
// before stops working. The bindings come first, so that no account works
// when a call fails half way.
func issue(ctx context.Context, cl *k8s.Client, account, email string, g Grants, life time.Duration) (token string, ends time.Time, err error) {
	defer func() {
		if err != nil {
			_ = removeAccount(context.WithoutCancel(ctx), cl, account) // the regular check does the rest
		}
	}()
	ns, err := cl.Get(ctx, k8s.Path(core+"/namespaces", home))
	switch {
	case k8s.IsNotFound(err):
		_, err = cl.Send(ctx, http.MethodPost, core+"/namespaces", k8s.Object{"metadata": k8s.Object{
			"name": home, "labels": map[string]string{managedBy: "proxcenter", "pod-security.kubernetes.io/enforce": "restricted"},
		}}, "")
	case err == nil && k8s.Text(ns, "metadata", "labels", managedBy) != "proxcenter":
		// Someone else made it, and may have rights in it.
		err = &k8s.Error{Status: http.StatusForbidden}
	}
	if err != nil {
		return "", ends, err
	}
	accounts := k8s.Path(core+"/namespaces", home, "serviceaccounts")
	if err = gone(cl.Delete(ctx, k8s.Path(accounts, account))); err != nil {
		return "", ends, err
	}
	if err = reconcile(ctx, cl, account, g); err != nil {
		return "", ends, err
	}
	if _, err = cl.Send(ctx, http.MethodPost, accounts, k8s.Object{
		"metadata": k8s.Object{
			"name": account, "namespace": home, "labels": map[string]string{managedBy: "proxcenter", accessLabel: account}, "annotations": map[string]string{userNote: email},
		},
		"automountServiceAccountToken": false,
	}, ""); err != nil {
		return "", ends, err
	}
	life = max(life, minToken)
	asked := time.Now()
	t, err := cl.Send(ctx, http.MethodPost, k8s.Path(accounts, account, "token"), k8s.Object{
		"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest", "spec": k8s.Object{"expirationSeconds": int(life / time.Second), "audiences": []string{}},
	}, "")
	if err != nil {
		return "", ends, err
	}
	if token = k8s.Text(t, "status", "token"); token == "" {
		return "", ends, errors.New("the cluster returned no token")
	}
	// The cluster may give it a shorter life.
	ends, unread := time.Parse(time.RFC3339, k8s.Text(t, "status", "expirationTimestamp"))
	if unread != nil {
		ends = asked.Add(life)
	}
	return token, ends.UTC(), nil
}

// drift is what enforce put right.
type drift struct {
	Restored []string
	Foreign  []string // bindings of others that reached the accounts
	Secrets  []string
	Orphans  []string
	missing  []string // accounts the cluster no longer has
}

func (d *drift) any() bool { return len(d.Restored)+len(d.Foreign)+len(d.Secrets)+len(d.Orphans) > 0 }

// ours reports whether a subject is one of the accounts, or all of them.
func ours(s any) bool {
	name := k8s.Text(s, "name")
	switch k8s.Text(s, "kind") {
	case "ServiceAccount":
		return k8s.Text(s, "namespace") == home
	case "User":
		return strings.HasPrefix(name, "system:serviceaccount:"+home+":")
	case "Group":
		return name == "system:serviceaccounts:"+home
	}
	return false
}

// exactGrant reports whether a binding is just as accountGrant makes it.
func exactGrant(b any, account, role string) bool {
	s := k8s.Items(b, "subjects")
	return k8s.Name(b) == accountBinding(account) && k8s.Text(b, "roleRef", "kind") == "ClusterRole" && k8s.Text(b, "roleRef", "name") == role &&
		len(s) == 1 && k8s.Text(s[0], "kind") == "ServiceAccount" && k8s.Text(s[0], "name") == account && k8s.Text(s[0], "namespace") == home
}

// roles returns the grants by namespace, with "" for the whole cluster.
func (g Grants) roles() map[string]string {
	out := maps.Clone(g.Namespaces)
	if g.Cluster != nil {
		if out == nil {
			out = map[string]string{}
		}
		out[""] = *g.Cluster
	}
	return out
}

func place(ns string) string {
	if ns == "" {
		return "cluster"
	}
	return ns
}

// enforce makes a cluster hold exactly the accounts in want, whatever someone
// changed there by hand:
//   - bindings of the accounts that differ are made anew;
//   - other bindings lose the accounts as subjects;
//   - any binding in the namespace of the accounts goes, since it would let its
//     subject act as them, and so does any token Secret, which never ends;
//   - an account that is not in want goes.
//
// A namespace of that name that someone else made is left alone. Node empties it.
// Groups of the whole cluster, such as system:authenticated, are the business
// of whoever runs it.
func enforce(ctx context.Context, cl *k8s.Client, want map[string]Grants) (*drift, error) {
	d := &drift{}
	names := slices.Sorted(maps.Keys(want))
	ns, err := cl.Get(ctx, k8s.Path(core+"/namespaces", home))
	switch {
	case k8s.IsNotFound(err):
		d.missing = names // and nothing that anyone could have widened
		return d, nil
	case err != nil:
		return nil, err
	case len(names) == 0 && k8s.Text(ns, "metadata", "labels", managedBy) != "proxcenter":
		return d, nil // someone else made it, and none of our accounts is in it
	}
	accounts, secrets := k8s.Path(core+"/namespaces", home, "serviceaccounts"), k8s.Path(core+"/namespaces", home, "secrets")
	list, err := everything(ctx, cl, accounts, nil)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, a := range list {
		name := k8s.Name(a)
		if !strings.HasPrefix(name, "pxc-") {
			continue
		}
		if _, ok := want[name]; ok {
			have[name] = true
			continue
		}
		if err := gone(cl.Delete(ctx, k8s.Path(accounts, name))); err != nil {
			return nil, err
		}
		d.Orphans = append(d.Orphans, name)
	}
	d.missing = slices.DeleteFunc(slices.Clone(names), func(a string) bool { return have[a] })

	tokens, err := everything(ctx, cl, secrets, url.Values{"fieldSelector": {"type=kubernetes.io/service-account-token"}})
	if err != nil {
		return nil, err
	}
	for _, s := range tokens {
		if err := gone(cl.Delete(ctx, k8s.Path(secrets, k8s.Name(s)))); err != nil {
			return nil, err
		}
		d.Secrets = append(d.Secrets, k8s.Name(s))
	}

	found, err := allBindings(ctx, cl, "")
	if err != nil {
		return nil, err
	}
	kept := map[[2]string]bool{} // account and namespace
	for _, b := range found {
		if err := d.check(ctx, cl, b, want, have, kept); gone(err) != nil {
			return nil, err
		}
	}
	for _, account := range names {
		roles := want[account].roles()
		for _, ns := range slices.Sorted(maps.Keys(roles)) {
			if !have[account] || kept[[2]string{account, ns}] {
				continue
			}
			_, err := cl.Send(ctx, http.MethodPost, bindings(ns), accountGrant(account, ns, roles[ns]), "")
			if ns != "" && k8s.IsNotFound(err) {
				continue // the namespace is gone
			}
			if err != nil {
				return nil, err
			}
			d.Restored = append(d.Restored, account+": "+place(ns)+"/"+roles[ns]+" added")
		}
	}
	return d, nil
}

// check puts one binding right.
func (d *drift) check(ctx context.Context, cl *k8s.Client, b any, want map[string]Grants, have map[string]bool, kept map[[2]string]bool) error {
	name, ns, account := k8s.Name(b), k8s.Namespace(b), k8s.Text(b, "metadata", "labels", accessLabel)
	at := k8s.Path(bindings(ns), name)
	subjects := k8s.Items(b, "subjects")
	rest := slices.DeleteFunc(slices.Clone(subjects), ours)
	switch {
	case account != "":
		key := [2]string{account, ns}
		if role := want[account].roles()[ns]; ns != home && role != "" && have[account] && !kept[key] && exactGrant(b, account, role) {
			kept[key] = true
			return nil
		}
		d.Restored = append(d.Restored, account+": "+place(ns)+"/"+k8s.Text(b, "roleRef", "name")+" removed")
		return cl.Delete(ctx, at)
	case ns == home || len(rest) == 0 && len(subjects) > 0:
		d.Foreign = append(d.Foreign, place(ns)+"/"+name)
		return cl.Delete(ctx, at)
	case len(rest) < len(subjects):
		d.Foreign = append(d.Foreign, place(ns)+"/"+name)
		changed := k8s.Clone(b).(k8s.Object)
		changed["subjects"] = rest
		_, err := cl.Send(ctx, http.MethodPut, at, changed, "")
		return err
	}
	return nil
}
