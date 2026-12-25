package client

import (
	"context"
	"net/http"
	"strings"
	"time"
)

// KubeQuota is what the pods of a namespace may ask for together. An empty field
// is no limit.
type KubeQuota struct {
	CPU    string `json:"cpu,omitempty"`
	Memory string `json:"memory,omitempty"`
	Pods   int    `json:"pods,omitempty"`
}

// KubeProject groups namespaces of a cluster for the people who work in them.
type KubeProject struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Quota       *KubeQuota `json:"quota"` // of each namespace made in it
	Isolated    bool       `json:"networkIsolation"`
	Namespaces  []string   `json:"namespaces"`
	Members     *int       `json:"members"` // nil for who may not see them
}

// Exposure are the kinds of services members may make besides the usual one.
type Exposure struct {
	NodePort     bool `json:"nodePort"`
	LoadBalancer bool `json:"loadBalancer"`
}

// KubeProjects are the projects of a cluster.
type KubeProjects struct {
	Projects []KubeProject `json:"projects"`
	Exposure Exposure      `json:"memberExposure"`
	Access   struct {
		All    bool     `json:"all"`
		Manage []string `json:"manage"`
		Owns   []string `json:"namespaceProjects"`
	} `json:"access"`
}

// KubeProjects lists the projects.
func (c *Client) KubeProjects(ctx context.Context, cluster string) (KubeProjects, error) {
	return kubeGet[KubeProjects](ctx, c, under(cluster, "/projects"))
}

// Partly are namespaces that the cluster did not change with their project.
type Partly struct {
	Labels  []string `json:"labelErrors"`
	Network []any    `json:"networkErrors"`
	Quota   string   `json:"quotaError"`
}

func (p Partly) err() error {
	switch {
	case p.Quota != "":
		return &Error{Status: http.StatusOK, Message: "The namespace is there, but the cluster did not take its limits."}
	case len(p.Labels)+len(p.Network) > 0:
		return &Error{Status: http.StatusOK, Message: "This is saved, but the cluster did not take it in every namespace. Write the network rules again."}
	}
	return nil
}

func partly(ctx context.Context, c *Client, method, path string, body any) error {
	a, err := kube[Partly](ctx, c, method, path, body)
	if err != nil {
		return err
	}
	return a.err()
}

// SaveKubeProject makes a project, or changes the one with its id.
func (c *Client) SaveKubeProject(ctx context.Context, cluster string, p KubeProject) error {
	body := map[string]any{"name": p.Name, "description": p.Description, "quota": p.Quota, "networkIsolation": p.Isolated}
	if p.ID == "" {
		return partly(ctx, c, http.MethodPost, under(cluster, "/projects"), body)
	}
	return partly(ctx, c, http.MethodPatch, under(cluster, "/projects", p.ID), body)
}

// DeleteKubeProject deletes a project with the roles in it. Its namespaces stay.
func (c *Client) DeleteKubeProject(ctx context.Context, cluster, id string) error {
	return partly(ctx, c, http.MethodDelete, under(cluster, "/projects", id), nil)
}

// SeparateAgain writes the network rules of a project again.
func (c *Client) SeparateAgain(ctx context.Context, cluster, id string) error {
	return partly(ctx, c, http.MethodPost, under(cluster, "/projects", id)+"/isolation", nil)
}

// JoinProject puts a namespace into a project, or takes it out.
func (c *Client) JoinProject(ctx context.Context, cluster, id, namespace string, in bool) error {
	method := http.MethodPost
	if !in {
		method = http.MethodDelete
	}
	return partly(ctx, c, method, under(cluster, "/projects", id)+"/namespaces", map[string]string{"namespace": namespace})
}

// SetExposure says which kinds of services members may make.
func (c *Client) SetExposure(ctx context.Context, cluster string, e Exposure) error {
	return kubeDo(ctx, c, http.MethodPatch, under(cluster, "/projects")+"/exposure", e)
}

// ProjectRoles are the roles for members of a project, the strongest first.
var ProjectRoles = []struct{ ID, Name string }{{"role_k8s_project_owner", "Owner"}, {"role_k8s_project_member", "Member"}, {"role_k8s_project_viewer", "Viewer"}}

// OneProject is a scope of roles, named by the id of the project.
const OneProject = "k8s_project"

// ProjectMember is someone with a role in a project.
type ProjectMember struct {
	Assignment
	User struct {
		ID    string `json:"id"`
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
}

// ProjectMembers lists who has a role in a project.
func (c *Client) ProjectMembers(ctx context.Context, project string) ([]ProjectMember, error) {
	all, err := read[[]ProjectMember](ctx, c, "/api/v1/rbac/assignments")
	var out []ProjectMember
	for _, m := range all {
		if m.Scope == OneProject && m.Target == project {
			out = append(out, m)
		}
	}
	return out, inWords(err)
}

// NewSpace is a namespace to make. Project may be empty.
type NewSpace struct {
	Name    string     `json:"name"`
	Project string     `json:"project,omitempty"`
	Level   string     `json:"podSecurity,omitempty"` // privileged, baseline or restricted
	Quota   *KubeQuota `json:"quota"`
}

// AddSpace makes a namespace.
func (c *Client) AddSpace(ctx context.Context, cluster string, n NewSpace) error {
	return partly(ctx, c, http.MethodPost, under(cluster, "/namespaces"), n)
}

// KubeSpace is a namespace with what is in it.
type KubeSpace struct {
	Name        string            `json:"name"`
	Phase       string            `json:"phase"`
	Labels      map[string]string `json:"labels"`
	Annotations map[string]string `json:"annotations"`
	Level       string            `json:"podSecurity"`
	Quota       *KubeQuota        `json:"quota"`
	OtherQuotas []string          `json:"otherQuotas"`
	Contents    *struct {
		Pods         int `json:"pods"`
		Deployments  int `json:"deployments"`
		StatefulSets int `json:"statefulsets"`
		DaemonSets   int `json:"daemonsets"`
		Services     int `json:"services"`
		Volumes      int `json:"volumes"`
	} `json:"contents"` // nil when it could not be counted
	Releases  []string `json:"helmReleases"`
	GitOps    string   `json:"gitops"`
	Protected bool     `json:"protected"` // nobody deletes it
	Project   *struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"project"`
}

// KubeSpace reads a namespace.
func (c *Client) KubeSpace(ctx context.Context, cluster, name string) (KubeSpace, error) {
	return kubeGet[KubeSpace](ctx, c, under(cluster, "/namespaces", name))
}

// ChangeSpace sets the labels, limits and level of safety of a namespace, all as
// they are in s.
func (c *Client) ChangeSpace(ctx context.Context, cluster string, s KubeSpace) error {
	return kubeDo(ctx, c, http.MethodPatch, under(cluster, "/namespaces", s.Name), map[string]any{"labels": s.Labels, "annotations": s.Annotations, "podSecurity": s.Level, "quota": s.Quota})
}

// DeleteSpace deletes a namespace with everything in it.
func (c *Client) DeleteSpace(ctx context.Context, cluster, name string) error {
	return partly(ctx, c, http.MethodDelete, under(cluster, "/namespaces", name), nil)
}

// Two ways to use kubectl: an account in the cluster itself, or through the
// server, which acts as the user there.
const (
	Direct  = "/user-access"
	Through = "/relay"
)

// KubectlRights is what kubectl may do: a role for the whole cluster, or one for
// some namespaces.
type KubectlRights struct {
	Cluster    string            `json:"cluster"`
	Namespaces map[string]string `json:"namespaces"`
}

// KubectlPass is an access someone has.
type KubectlPass struct {
	User     string        `json:"userId"`
	Email    string        `json:"userEmail"`
	Grants   KubectlRights `json:"grants"`
	State    string        `json:"state"`
	Issued   time.Time     `json:"issuedAt"`
	Ends     time.Time     `json:"expiresAt"`
	LastUsed *time.Time    `json:"lastUsedAt"`
}

// Kubectl is one way to use kubectl on a cluster.
type Kubectl struct {
	Enabled   bool          `json:"enabled"`
	Hours     int           `json:"ttlHours"`
	Days      int           `json:"retentionDays"` // ended sessions stay listed, only Through
	HTTPS     bool          `json:"https"`         // the server has an address for it, only Through
	Factor    bool          `json:"twoFactor"`     // the user has a second factor
	Password  bool          `json:"passwordRequired"`
	Grants    KubectlRights `json:"grants"`
	Limit     string        `json:"limit"` // read or none, set by an administrator
	CanManage bool          `json:"canManage"`
	Access    *KubectlPass  `json:"access"` // the user's own
	Token     *KubectlPass  `json:"token"`
	Accesses  []KubectlPass `json:"accesses"` // of everyone
	Tokens    []KubectlPass `json:"tokens"`
}

// Kubectl reads one way to use kubectl. The user's own access is in Access, and
// everyone's in Accesses, for both.
func (c *Client) Kubectl(ctx context.Context, cluster, way string) (Kubectl, error) {
	k, err := kubeGet[Kubectl](ctx, c, under(cluster, way))
	if way == Through {
		k.Access, k.Accesses = k.Token, k.Tokens
	}
	return k, err
}

// KubectlConfig is a new kubeconfig. The server shows it only once.
type KubectlConfig struct {
	Text string    `json:"kubeconfig"`
	Name string    `json:"name"` // of the cluster
	Ends time.Time `json:"expiresAt"`
}

// AskKubectl gives the user access, which replaces the one before.
func (c *Client) AskKubectl(ctx context.Context, cluster, way, password, code string) (KubectlConfig, error) {
	return kube[KubectlConfig](ctx, c, http.MethodPost, under(cluster, way), map[string]string{"password": password, "totpCode": strings.TrimSpace(code)})
}

// EndKubectl takes an access back. An empty user is the caller.
func (c *Client) EndKubectl(ctx context.Context, cluster, way, user string) error {
	return kubeDo(ctx, c, http.MethodDelete, asking(under(cluster, way), "user", user), nil)
}

// SetKubectl switches a way on or off. days counts only for Through.
func (c *Client) SetKubectl(ctx context.Context, cluster, way string, on bool, hours, days int) error {
	body := map[string]any{"enabled": on, "ttlHours": hours}
	if way == Through {
		body["retentionDays"] = days
	}
	return kubeDo(ctx, c, http.MethodPatch, under(cluster, way)+"/settings", body)
}

// KubectlLimit holds someone to less than their roles allow.
type KubectlLimit struct {
	User  string `json:"userId"`
	Email string `json:"userEmail"`
	Limit string `json:"limit"` // read or none
}

// Person is someone who could use kubectl.
type Person struct {
	ID    string `json:"id"`
	Email string `json:"email"`
}

// KubectlLimits lists the limits, and who sees the cluster.
func (c *Client) KubectlLimits(ctx context.Context, cluster string) ([]KubectlLimit, []Person, error) {
	a, err := kubeGet[struct {
		Limits     []KubectlLimit
		Candidates []Person
	}](ctx, c, under(cluster, Direct)+"/limits")
	return a.Limits, a.Candidates, err
}

// LimitKubectl sets a limit: read, none, or "" for no limit.
func (c *Client) LimitKubectl(ctx context.Context, cluster, user, limit string) error {
	body := map[string]any{"userId": user, "limit": limit}
	if limit == "" {
		body["limit"] = nil
	}
	return kubeDo(ctx, c, http.MethodPut, under(cluster, Direct)+"/limits", body)
}

// KubectlSession is an access through the server that ended.
type KubectlSession struct {
	ID     string     `json:"id"`
	Email  string     `json:"userEmail"`
	Issued time.Time  `json:"issuedAt"`
	Last   *time.Time `json:"lastCallAt"`
	IP     string     `json:"lastIp"`
	Client string     `json:"client"`
	Calls  int        `json:"calls"`
	Reason string     `json:"revokedReason"` // empty when its time was over
}

// KubectlSessions lists the last ones that ended.
func (c *Client) KubectlSessions(ctx context.Context, cluster string) ([]KubectlSession, error) {
	a, err := kubeGet[struct{ Sessions []KubectlSession }](ctx, c, asking(under(cluster, Through)+"/sessions", "state", "past", "pageSize", "100"))
	return a.Sessions, err
}
