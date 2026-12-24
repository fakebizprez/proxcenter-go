package k8sobjects

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// subject is who a binding names. Key is the same whichever way a service account
// is written: user:<name>, group:<name> or sa:<namespace>/<name>.
type subject struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Key       string `json:"key"`
}

// subjectOf reads a subject, and returns nil for a kind Kubernetes does not have.
// A service account without a namespace is one of the namespace of the binding.
func subjectOf(raw any, namespace string) *subject {
	name := k8s.String(raw, "name")
	switch k8s.Text(raw, "kind") {
	case "ServiceAccount":
		return serviceAccount(cmp.Or(k8s.String(raw, "namespace"), namespace), name)
	case "Group":
		return &subject{Kind: "Group", Name: name, Key: "group:" + name}
	case "User":
		if account, ok := strings.CutPrefix(name, "system:serviceaccount:"); ok {
			if ns, account, _ := strings.Cut(account, ":"); ns != "" && account != "" && !strings.Contains(account, ":") {
				return serviceAccount(ns, account)
			}
		}
		return &subject{Kind: "User", Name: name, Key: "user:" + name}
	}
	return nil
}

func serviceAccount(namespace, name string) *subject {
	return &subject{"ServiceAccount", name, namespace, "sa:" + namespace + "/" + name}
}

// rule is a rule of a role. Sensitive ones are those an attacker would want.
type rule struct {
	Groups    []string `json:"apiGroups"`
	Resources []string `json:"resources"`
	Names     []string `json:"resourceNames"`
	Verbs     []string `json:"verbs"`
	URLs      []string `json:"nonResourceURLs"`
	Sensitive bool     `json:"sensitive"`
}

func rulesOf(role any) []rule {
	out := []rule{}
	for _, r := range k8s.Items(role, "rules") {
		one := rule{k8s.Strings(r, "apiGroups"), k8s.Strings(r, "resources"), k8s.Strings(r, "resourceNames"), k8s.Strings(r, "verbs"), k8s.Strings(r, "nonResourceURLs"), false}
		one.Sensitive = one.sensitive()
		out = append(out, one)
	}
	return out
}

// sensitive reports whether a rule reads secrets, runs code in pods or widens
// its own rights.
func (r rule) sensitive() bool {
	verb := func(any ...string) bool {
		return slices.ContainsFunc(any, func(v string) bool { return slices.Contains(r.Verbs, v) })
	}
	if verb("*") {
		return true
	}
	if slices.Contains(r.Resources, "*") {
		// Reading everything of a group without secrets tells little.
		return len(r.Groups) == 0 || slices.Contains(r.Groups, "") || slices.Contains(r.Groups, "*") ||
			slices.ContainsFunc(r.Verbs, func(v string) bool { return v != "get" && v != "list" && v != "watch" })
	}
	if verb("escalate", "bind", "impersonate") {
		return true
	}
	return slices.ContainsFunc(r.Resources, func(what string) bool {
		switch what {
		case "nodes/proxy":
			return true
		case "secrets":
			return verb("get", "list", "watch")
		case "pods/exec", "pods/attach", "pods/portforward":
			return verb("get", "create") // get was enough before Kubernetes 1.35
		case "pods", "serviceaccounts/token":
			return verb("create")
		}
		return false
	})
}

// grant is what a binding gives a subject.
type grant struct {
	Binding boundBy   `json:"binding"`
	Role    boundRole `json:"role"`
	Scope   any       `json:"scope"`
	Via     string    `json:"via,omitempty"` // the group everyone of its sort is in
	Rules   []rule    `json:"rules"`
	whole   bool
}

type boundBy struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
}

type boundRole struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Missing   bool   `json:"missing,omitempty"`
	Unknown   bool   `json:"unknown,omitempty"` // its list could not be read to the end
}

func (g grant) admin() bool {
	return g.whole && g.Role.Kind == "ClusterRole" && g.Role.Name == "cluster-admin"
}

// rights is who may do what in a cluster, from its roles and bindings. Groups
// that a user gets from elsewhere are not known here.
type rights struct {
	Truncated []string `json:"truncated"`
	Refused   []string `json:"refused"`
	Failed    []string `json:"failed"`

	direct   map[string][]grant // by key
	subjects []listed
}

// listed is a subject in the list of all.
type listed struct {
	subject
	Bindings  int  `json:"bindings"`
	Admin     bool `json:"clusterAdmin"`
	Sensitive bool `json:"sensitive"`
	System    bool `json:"system"`
}

var rightsLists = []struct{ name, path string }{
	{"clusterroles", "/apis/rbac.authorization.k8s.io/v1/clusterroles"},
	{"clusterrolebindings", "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings"},
	{"roles", "/apis/rbac.authorization.k8s.io/v1/roles"},
	{"rolebindings", "/apis/rbac.authorization.k8s.io/v1/rolebindings"},
	{"serviceaccounts", "/api/v1/serviceaccounts"},
}

func readRights(c *api.Call, cl *k8s.Cluster) (*rights, error) {
	client, err := cl.Client()
	if err != nil {
		return nil, err
	}
	lists, failed := make([]k8s.List, len(rightsLists)), make([]error, len(rightsLists))
	var all sync.WaitGroup
	for i, l := range rightsLists {
		all.Go(func() { lists[i], failed[i] = client.All(c.Context(), l.path, nil) })
	}
	all.Wait()
	r := &rights{Truncated: []string{}, Refused: []string{}, Failed: []string{}}
	read := map[string][]any{}
	for i, l := range rightsLists {
		switch {
		case failed[i] == nil:
			read[l.name] = lists[i].Items
			if lists[i].More {
				r.Truncated = append(r.Truncated, l.name)
			}
		case k8s.Code(failed[i]) == k8s.Forbidden:
			r.Refused = append(r.Refused, l.name)
		default:
			r.Failed = append(r.Failed, l.name)
		}
	}
	if len(r.Refused)+len(r.Failed) == len(rightsLists) {
		return nil, failed[0]
	}
	r.index(read)
	return r, nil
}

func (r *rights) index(read map[string][]any) {
	clusterRoles, roles := map[string]any{}, map[string]any{}
	for _, o := range read["clusterroles"] {
		clusterRoles[k8s.Name(o)] = o
	}
	for _, o := range read["roles"] {
		roles[k8s.Namespace(o)+"/"+k8s.Name(o)] = o
	}
	r.direct = map[string][]grant{}
	seen := map[string]*subject{}
	bindings := map[string]int{}
	add := func(b any, whole bool) {
		ns := k8s.Namespace(b)
		g := grant{Binding: boundBy{"RoleBinding", k8s.Name(b), ns}, Role: boundRole{Kind: "ClusterRole", Name: k8s.String(b, "roleRef", "name")}, Scope: map[string]string{"namespace": ns}, whole: whole}
		if whole {
			g.Binding, g.Scope = boundBy{Kind: "ClusterRoleBinding", Name: k8s.Name(b)}, map[string]bool{"cluster": true}
		}
		role, from := clusterRoles[g.Role.Name], "clusterroles"
		if k8s.Text(b, "roleRef", "kind") == "Role" {
			g.Role.Kind, g.Role.Namespace = "Role", ns
			role, from = roles[ns+"/"+g.Role.Name], "roles"
		}
		if role == nil {
			g.Role.Unknown = slices.Contains(slices.Concat(r.Truncated, r.Refused, r.Failed), from)
			g.Role.Missing = !g.Role.Unknown
		}
		g.Rules = rulesOf(role)
		named := map[string]bool{}
		for _, raw := range k8s.Items(b, "subjects") {
			if whole {
				ns = ""
			}
			s := subjectOf(raw, ns)
			if s == nil || named[s.Key] {
				continue
			}
			named[s.Key] = true
			if seen[s.Key] == nil {
				seen[s.Key] = s
			}
			r.direct[s.Key] = append(r.direct[s.Key], g)
			bindings[s.Key]++
		}
	}
	for _, b := range read["clusterrolebindings"] {
		add(b, true)
	}
	for _, b := range read["rolebindings"] {
		add(b, false)
	}
	for _, a := range read["serviceaccounts"] {
		if s := serviceAccount(k8s.Namespace(a), k8s.Name(a)); seen[s.Key] == nil {
			seen[s.Key] = s
		}
	}
	r.subjects = []listed{}
	for key, s := range seen {
		one := listed{subject: *s, Bindings: bindings[key]}
		for _, g := range r.of(key) {
			one.Admin = one.Admin || g.admin()
			one.Sensitive = one.Sensitive || slices.ContainsFunc(g.Rules, func(r rule) bool { return r.Sensitive })
		}
		one.System = s.system(one.Admin || one.Sensitive)
		r.subjects = append(r.subjects, one)
	}
	first := func(a, b bool) int {
		if a == b {
			return 0
		}
		if a {
			return -1
		}
		return 1
	}
	slices.SortFunc(r.subjects, func(a, b listed) int {
		return cmp.Or(first(a.Admin, b.Admin), first(a.Sensitive, b.Sensitive), loose.Compare(a.Key, b.Key), strings.Compare(a.Key, b.Key))
	})
}

// of returns what a subject may do: what names it, and then what names a group
// Kubernetes puts everyone of its sort in.
func (r *rights) of(key string) []grant {
	out := slices.Clone(r.direct[key])
	var groups []string
	if account, ok := strings.CutPrefix(key, "sa:"); ok {
		ns, _, _ := strings.Cut(account, "/")
		groups = []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}
	} else if key == "user:system:anonymous" {
		groups = []string{"system:unauthenticated"}
	} else if strings.HasPrefix(key, "user:") {
		groups = []string{"system:authenticated"}
	}
	for _, name := range groups {
		for _, g := range r.direct["group:"+name] {
			g.Via = name
			out = append(out, g)
		}
	}
	return out
}

// system reports whether a subject is one of Kubernetes itself. A group of many
// that holds a strong right is never taken for one.
func (s subject) system(strong bool) bool {
	switch s.Kind {
	case "ServiceAccount":
		return s.Namespace == "kube-system" || s.Namespace == "kube-public" || s.Namespace == "kube-node-lease"
	case "User":
		if s.Name == "system:anonymous" && strong {
			return false
		}
	case "Group":
		if strong && (s.Name == "system:authenticated" || s.Name == "system:unauthenticated" || strings.HasPrefix(s.Name, "system:serviceaccounts")) {
			return false
		}
	}
	return strings.HasPrefix(s.Name, "system:")
}

type keptRights struct{ k8s.Memo[*rights] }

var subjectKey = regexp.MustCompile(`^(user:|group:|sa:[^/]+/).+$`)

func access(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	key := q.Get("subject")
	if q.Has("subject") && !subjectKey.MatchString(key) {
		return api.Refuse(http.StatusBadRequest, "invalid subject")
	}
	age := time.Minute
	if q.Get("refresh") == "1" {
		age = 10 * time.Second // no more often, whoever asks
	}
	r, err := api.Shared(c.Kit, func() *keptRights { return &keptRights{} }).Get(cl, age, func() (*rights, error) { return readRights(c, cl) })
	if err != nil {
		return api.Refuse(http.StatusBadGateway, k8s.Code(err))
	}
	if key == "" {
		return c.JSON(http.StatusOK, struct {
			Subjects []listed `json:"subjects"`
			*rights
		}{r.subjects, r})
	}
	var who *listed
	if i := slices.IndexFunc(r.subjects, func(s listed) bool { return s.Key == key }); i >= 0 {
		who = &r.subjects[i]
	}
	grants := r.of(key)
	if grants == nil {
		grants = []grant{}
	}
	return c.JSON(http.StatusOK, struct {
		Subject *listed `json:"subject"`
		Grants  []grant `json:"grants"`
		*rights
	}{who, grants, r})
}
