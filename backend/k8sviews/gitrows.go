package k8sviews

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// gitRow is an object of Argo CD or Flux: where it comes from, whether the
// cluster matches it (sync) and how it runs (health).
type gitRow struct {
	Tool      string `json:"tool"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Sync      string `json:"sync"`   // synced, out_of_sync, failed, unknown or none
	Health    string `json:"health"` // healthy, progressing, degraded, suspended, missing, unknown or none
	Suspended bool   `json:"suspended"`
	AutoSync  *bool  `json:"autoSync,omitempty"`
	Operating bool   `json:"operating,omitempty"`
	gitOrigin
	Message string `json:"message,omitempty"` // why it is not well, in the words of the tool
	Updated string `json:"updatedAt,omitempty"`
	// Count is how many applications a set made, or a project has.
	Count   *int64   `json:"count,omitempty"`
	Actions []string `json:"actions"`
}

type gitOrigin struct {
	Source          string `json:"source,omitempty"`
	Path            string `json:"path,omitempty"`
	TargetRevision  string `json:"targetRevision,omitempty"`
	Revision        string `json:"revision,omitempty"`
	Destination     string `json:"destination,omitempty"`
	TargetNamespace string `json:"targetNamespace,omitempty"`
}

type gitCondition struct {
	Type    string `json:"type"`
	Status  string `json:"status,omitempty"`
	Reason  string `json:"reason,omitempty"`
	Message string `json:"message,omitempty"`
	At      string `json:"at,omitempty"`
}

func (c gitCondition) is(kind, status string) bool { return c.Type == kind && c.Status == status }

type gitResource struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace,omitempty"`
	Sync      string `json:"sync,omitempty"`
	Health    string `json:"health,omitempty"`
}

type gitChange struct {
	Revision string `json:"revision"`
	At       string `json:"at,omitempty"`
	By       string `json:"by,omitempty"`
	Status   string `json:"status,omitempty"`
}

type gitDetail struct {
	Row          gitRow         `json:"row"`
	Conditions   []gitCondition `json:"conditions"`
	Resources    []gitResource  `json:"resources"`
	History      []gitChange    `json:"history"`
	Handled      string         `json:"lastHandledReconcileAt,omitempty"`
	Repositories *[]string      `json:"sourceRepos,omitempty"` // what a project allows
	Destinations *[]string      `json:"destinations,omitempty"`
}

var (
	hashed = regexp.MustCompile(`^(.*?)@?(?:sha1|sha256):([0-9a-f]{7,})$`)
	commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// short cuts the commit in a revision, such as main@sha1:0123456789.
func short(revision string) string {
	if m := hashed.FindStringSubmatch(revision); m != nil {
		if m[1] != "" {
			return m[1] + "@" + m[2][:7]
		}
		return m[2][:7]
	}
	if commit.MatchString(revision) {
		return revision[:7]
	}
	return revision
}

// revisionIn returns the revision of an object, or the first of several.
func revisionIn(v any) string {
	if one := k8s.At(v, "revision"); one != nil {
		return short(k8s.Text(one))
	}
	return short(k8s.Text(firstItem(v, "revisions")))
}

func firstItem(v any, path ...string) any {
	if l := k8s.Items(v, path...); len(l) > 0 {
		return l[0]
	}
	return nil
}

func gitConditions(o any) []gitCondition {
	out := []gitCondition{}
	for _, c := range k8s.Items(o, "status", "conditions") {
		if _, ok := k8s.At(c, "type").(string); ok {
			out = append(out, gitCondition{k8s.Text(c, "type"), k8s.Text(c, "status"), k8s.Text(c, "reason"), audit.HidePassword(k8s.Text(c, "message")), k8s.Text(c, "lastTransitionTime")})
		}
	}
	return out
}

func findCondition(all []gitCondition, ok func(gitCondition) bool) gitCondition {
	if i := slices.IndexFunc(all, ok); i >= 0 {
		return all[i]
	}
	return gitCondition{}
}

var argoHealth = map[string]string{"Healthy": "healthy", "Progressing": "progressing", "Degraded": "degraded", "Suspended": "suspended", "Missing": "missing"}

func argoOrigin(spec any) gitOrigin {
	var from any = k8s.Map(spec, "source")
	if k8s.Map(spec, "source") == nil {
		from = firstItem(spec, "sources")
	}
	return gitOrigin{Source: audit.HidePassword(k8s.Text(from, "repoURL")), Path: cmp.Or(k8s.Text(from, "path"), k8s.Text(from, "chart")), TargetRevision: k8s.Text(from, "targetRevision")}
}

func argoDestination(d any) string {
	server := k8s.Text(d, "server")
	if server == "https://kubernetes.default.svc" {
		server = "in-cluster"
	}
	return joined(" / ", cmp.Or(k8s.Text(d, "name"), server), k8s.Text(d, "namespace"))
}

// joined puts the texts that are not empty together.
func joined(by string, parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), by)
}

func rowOf(tool, kind string, o any) gitRow {
	return gitRow{Tool: tool, Kind: kind, Namespace: k8s.Namespace(o), Name: k8s.Name(o), Sync: "none", Health: "none", Actions: []string{}}
}

func applicationRow(o any) gitRow {
	r := rowOf("argocd", "Application", o)
	status := k8s.At(o, "status")
	r.gitOrigin = argoOrigin(k8s.At(o, "spec"))
	r.Destination, r.TargetNamespace = argoDestination(k8s.At(o, "spec", "destination")), k8s.Text(o, "spec", "destination", "namespace")
	r.Sync, r.Health = "unknown", cmp.Or(argoHealth[k8s.Text(status, "health", "status")], "unknown")
	if sync := map[string]string{"Synced": "synced", "OutOfSync": "out_of_sync"}[k8s.Text(status, "sync", "status")]; sync != "" {
		r.Sync, r.Revision = sync, revisionIn(k8s.At(status, "sync"))
	}
	policy := k8s.Map(o, "spec", "syncPolicy", "automated")
	auto := policy != nil && policy["enabled"] != false
	_, kept := keptOf(o)
	r.AutoSync, r.Suspended = &auto, !auto && (policy["enabled"] == false || kept)
	operation := k8s.At(status, "operationState")
	phase := k8s.Text(operation, "phase")
	r.Operating = phase == "Running" || phase == "Terminating" || k8s.At(o, "operation") != nil && k8s.Text(operation, "finishedAt") == ""
	r.Message = findCondition(gitConditions(o), func(c gitCondition) bool {
		return c.Message != "" && (strings.Contains(c.Type, "Error") || strings.Contains(c.Type, "Warning"))
	}).Message
	if r.Message == "" && (phase == "Failed" || phase == "Error") {
		r.Message = audit.HidePassword(k8s.Text(operation, "message"))
	}
	r.Updated = k8s.Text(operation, "finishedAt")
	if past := k8s.Items(status, "history"); r.Updated == "" && len(past) > 0 {
		r.Updated = k8s.Text(past[len(past)-1], "deployedAt")
	}
	for _, may := range []struct {
		action string
		ok     bool
	}{{"sync", !r.Operating}, {"suspend", auto}, {"resume", r.Suspended}} {
		if may.ok {
			r.Actions = append(r.Actions, may.action)
		}
	}
	return r
}

func applicationSetRow(o any) gitRow {
	r := rowOf("argocd", "ApplicationSet", o)
	conditions := gitConditions(o)
	failed := findCondition(conditions, func(c gitCondition) bool { return c.is("ErrorOccurred", "True") })
	fresh := findCondition(conditions, func(c gitCondition) bool { return c.Type == "ResourcesUpToDate" })
	r.gitOrigin = argoOrigin(k8s.At(o, "spec", "template", "spec"))
	r.TargetRevision = ""
	r.Message, r.Updated, r.Health = failed.Message, fresh.At, "unknown"
	switch health := k8s.Text(o, "status", "health", "status"); {
	case health != "":
		r.Health = cmp.Or(argoHealth[health], "unknown")
	case failed.Type != "":
		r.Health = "degraded"
	case slices.ContainsFunc(conditions, func(c gitCondition) bool { return c.is("ResourcesUpToDate", "True") }):
		r.Health = "healthy"
	}
	if _, ok := k8s.At(o, "status", "resourcesCount").(json.Number); ok {
		n := k8s.Int(o, "status", "resourcesCount")
		r.Count = &n
	} else if made, ok := k8s.At(o, "status", "resources").([]any); ok {
		n := int64(len(made))
		r.Count = &n
	}
	return r
}

func projectRow(o any, applications []any) gitRow {
	r := rowOf("argocd", "AppProject", o)
	if from := repositories(o); len(from) == 1 {
		r.Source = from[0]
	}
	r.Message = k8s.Text(o, "spec", "description")
	var n int64
	for _, a := range applications {
		if cmp.Or(k8s.Text(a, "spec", "project"), "default") == r.Name {
			n++
		}
	}
	r.Count = &n
	return r
}

func repositories(project any) []string {
	out := []string{}
	for _, v := range k8s.Items(project, "spec", "sourceRepos") {
		if s, ok := v.(string); ok {
			out = append(out, audit.HidePassword(s))
		}
	}
	return out
}

// fluxRow describes an object of Flux. repositories has the address of each
// GitRepository.
func fluxRow(kind string, o any, repositories map[string]string) gitRow {
	r := rowOf("flux", kind, o)
	spec, status := k8s.At(o, "spec"), k8s.At(o, "status")
	conditions := gitConditions(o)
	ready := findCondition(conditions, func(c gitCondition) bool { return c.Type == "Ready" })
	has := func(kind string) bool {
		return slices.ContainsFunc(conditions, func(c gitCondition) bool { return c.is(kind, "True") })
	}
	r.Suspended, r.Sync, r.Health, r.Updated = k8s.True(spec, "suspend"), "unknown", "unknown", ready.At
	switch {
	case ready.Status == "True":
		r.Sync, r.Health = "synced", "healthy"
	case ready.Status == "False" || has("Stalled"):
		r.Sync, r.Health = "failed", "degraded"
	case has("Reconciling"):
		r.Health = "progressing"
	}
	if ready.Status != "True" {
		r.Message = ready.Message
	}
	r.Actions = []string{"sync", "suspend"}
	if r.Suspended {
		r.Health, r.Actions = "suspended", []string{"resume"}
	}
	from := func(ref any) string {
		kind, name := k8s.Text(ref, "kind"), k8s.Text(ref, "name")
		if kind == "" || name == "" {
			return ""
		}
		return cmp.Or(repositories[kind+"/"+cmp.Or(k8s.Text(ref, "namespace"), r.Namespace)+"/"+name], kind+"/"+name)
	}
	switch kind {
	case "Kustomization":
		r.Source, r.Path, r.Revision = from(k8s.At(spec, "sourceRef")), k8s.Text(spec, "path"), short(k8s.Text(status, "lastAppliedRevision"))
		r.TargetNamespace = k8s.Text(spec, "targetNamespace")
		r.Destination = r.TargetNamespace
	case "HelmRelease":
		chart := k8s.At(spec, "chart", "spec")
		ref := k8s.At(chart, "sourceRef")
		if ref == nil {
			ref = k8s.At(spec, "chartRef")
		}
		r.Source, r.Path, r.TargetRevision = from(ref), k8s.Text(chart, "chart"), k8s.Text(chart, "version")
		r.Revision = cmp.Or(k8s.Text(firstItem(status, "history"), "chartVersion"), k8s.Text(status, "lastAttemptedRevision"))
		r.TargetNamespace = cmp.Or(k8s.Text(spec, "targetNamespace"), r.Namespace)
		r.Destination = r.TargetNamespace
	case "GitRepository":
		ref := k8s.At(spec, "ref")
		r.Source, r.Revision = audit.HidePassword(k8s.Text(spec, "url")), short(k8s.Text(status, "artifact", "revision"))
		r.TargetRevision = cmp.Or(k8s.Text(ref, "name"), k8s.Text(ref, "tag"), k8s.Text(ref, "semver"), k8s.Text(ref, "branch"), k8s.Text(ref, "commit"))
	}
	return r
}

// gitRows describes objects by kind, sorted by tool, namespace and name.
func gitRows(objects map[string][]any) []gitRow {
	addresses := map[string]string{}
	for _, o := range objects["GitRepository"] {
		addresses["GitRepository/"+k8s.Namespace(o)+"/"+k8s.Name(o)] = audit.HidePassword(k8s.Text(o, "spec", "url"))
	}
	out := []gitRow{}
	for _, kind := range gitKinds {
		for _, o := range objects[kind.name] {
			switch kind.name {
			case "Application":
				out = append(out, applicationRow(o))
			case "ApplicationSet":
				out = append(out, applicationSetRow(o))
			case "AppProject":
				out = append(out, projectRow(o, objects["Application"]))
			default:
				out = append(out, fluxRow(kind.name, o, addresses))
			}
		}
	}
	slices.SortStableFunc(out, func(a, b gitRow) int {
		return cmp.Or(loose.Compare(a.Tool, b.Tool), loose.Compare(a.Namespace, b.Namespace), loose.Compare(a.Name, b.Name), loose.Compare(a.Kind, b.Kind))
	})
	return out
}

// gitDetailOf describes one object with what it manages and its past. objects
// has it too, with what its row needs.
func gitDetailOf(kind gitKind, o any, objects map[string][]any) gitDetail {
	rows := gitRows(objects)
	d := gitDetail{Row: rows[slices.IndexFunc(rows, func(r gitRow) bool { return r.Kind == kind.name })], Conditions: gitConditions(o), Resources: []gitResource{}, History: []gitChange{},
		Handled: k8s.Text(o, "status", "lastHandledReconcileAt")}
	past := k8s.Items(o, "status", "history")
	switch kind.name {
	case "Application", "ApplicationSet":
		for _, r := range k8s.Items(o, "status", "resources") {
			if k8s.Text(r, "kind") != "" && k8s.Text(r, "name") != "" {
				d.Resources = append(d.Resources, gitResource{k8s.Text(r, "kind"), k8s.Text(r, "name"), k8s.Text(r, "namespace"), k8s.Text(r, "status"), k8s.Text(r, "health", "status")})
			}
		}
	case "AppProject":
		from, to := repositories(o), []string{}
		for _, v := range k8s.Items(o, "spec", "destinations") {
			if text := argoDestination(v); text != "" {
				to = append(to, text)
			}
		}
		d.Repositories, d.Destinations = &from, &to
	default:
		for _, e := range k8s.Items(o, "status", "inventory", "entries") {
			// <namespace>_<name>_<group>_<kind>
			if parts := strings.Split(k8s.Text(e, "id"), "_"); len(parts) == 4 && parts[1] != "" && parts[3] != "" {
				d.Resources = append(d.Resources, gitResource{Kind: parts[3], Name: parts[1], Namespace: parts[0]})
			}
		}
	}
	for _, h := range past {
		switch kind.name {
		case "Application":
			by := k8s.Text(h, "initiatedBy", "username")
			if k8s.True(h, "initiatedBy", "automated") {
				by = "automated"
			}
			d.History = slices.Insert(d.History, 0, gitChange{Revision: revisionIn(h), At: k8s.Text(h, "deployedAt"), By: by})
		case "HelmRelease":
			number := ""
			if n, ok := k8s.At(h, "version").(json.Number); ok {
				number = "v" + n.String()
			}
			d.History = append(d.History, gitChange{Revision: joined(" ", k8s.Text(h, "chartVersion"), number), At: k8s.Text(h, "lastDeployed"), Status: k8s.Text(h, "status")})
		case "Kustomization":
			d.History = append(d.History, gitChange{Revision: short(k8s.Text(h, "metadata", "revision")), At: k8s.Text(h, "lastReconciled"), Status: k8s.Text(h, "lastReconciledStatus")})
		}
	}
	return d
}

// fluxSource returns what an object of Flux is made from.
func fluxSource(kind string, o any) (sourceKind, namespace, name string) {
	ref := k8s.At(o, "spec", "chartRef")
	switch chart := k8s.Text(o, "status", "helmChart"); {
	case kind == "Kustomization":
		ref = k8s.At(o, "spec", "sourceRef")
	case kind != "HelmRelease":
		return "", "", ""
	case strings.Contains(chart, "/"):
		parts := strings.Split(chart, "/")
		return "HelmChart", parts[0], parts[1]
	}
	return k8s.Text(ref, "kind"), cmp.Or(k8s.Text(ref, "namespace"), k8s.Namespace(o)), k8s.Text(ref, "name")
}
