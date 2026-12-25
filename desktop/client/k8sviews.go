package client

import (
	"cmp"
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// absent reports whether a cluster lacks the add-on behind a page.
func absent(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// Release is an application that Helm installed.
type Release struct {
	Namespace   string `json:"namespace"`
	Name        string `json:"name"`
	Revision    int    `json:"revision"`
	Status      string `json:"status"`
	Chart       string `json:"chart"`
	Version     string `json:"chartVersion"`
	AppVersion  string `json:"appVersion"`
	Description string `json:"description"`
	Updated     Moment `json:"updatedAt"`
	Revisions   int    `json:"revisions"`
}

// Releases lists the Helm releases.
func (c *Client) Releases(ctx context.Context, cluster string) ([]Release, error) {
	a, err := kubeGet[struct{ Releases []Release }](ctx, c, under(cluster, "/helm/releases"))
	return a.Releases, err
}

// ReleaseHistory lists the revisions of a release, the newest first.
func (c *Client) ReleaseHistory(ctx context.Context, cluster, namespace, name string) ([]Release, error) {
	a, err := kubeGet[struct{ Revisions []Release }](ctx, c, under(cluster, "/helm/releases", namespace, name))
	return a.Revisions, err
}

// ReleaseDetail is what one revision installed, without its secrets.
type ReleaseDetail struct {
	Notes    string `json:"notes"`
	Values   string `json:"values"`         // those people gave
	Computed string `json:"computedValues"` // with those of the chart
	Manifest string `json:"manifest"`       // "" when it cannot be shown
}

// ReleaseRevision reads one revision of a release.
func (c *Client) ReleaseRevision(ctx context.Context, cluster, namespace, name string, revision int) (ReleaseDetail, error) {
	return kubeGet[ReleaseDetail](ctx, c, under(cluster, "/helm/releases", namespace, name)+"/revisions/"+strconv.Itoa(revision))
}

// Application is what belongs together in a cluster.
type Application struct {
	Name      string   `json:"name"`
	Source    string   `json:"source"`
	Health    string   `json:"health"` // healthy, degraded, unhealthy or idle
	System    bool     `json:"system"`
	Ready     int      `json:"ready"`
	Desired   int      `json:"desired"`
	Versions  []string `json:"versions"`
	Instances []struct {
		Namespace string `json:"namespace"`
		Health    string `json:"health"`
		Workloads []struct {
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
			Ready     int    `json:"ready"`
			Desired   int    `json:"desired"`
			Health    string `json:"health"`
			Version   string `json:"version"`
		} `json:"workloads"`
	} `json:"instances"`
}

// Applications lists the applications.
func (c *Client) Applications(ctx context.Context, cluster string) ([]Application, error) {
	a, err := kubeGet[struct{ Applications []Application }](ctx, c, under(cluster, "/applications"))
	return a.Applications, err
}

// GitRow is something Argo CD or Flux keeps like it is in a repository.
type GitRow struct {
	Tool      string   `json:"tool"`
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	Sync      string   `json:"sync"`
	Health    string   `json:"health"`
	Suspended bool     `json:"suspended"`
	Source    string   `json:"source"`
	Path      string   `json:"path"`
	Revision  string   `json:"revision"`
	Into      string   `json:"targetNamespace"`
	Message   string   `json:"message"`
	Updated   Moment   `json:"updatedAt"`
	Actions   []string `json:"actions"` // sync, suspend and resume, as far as they fit now
}

// Tools tells which of them a cluster has.
type Tools struct{ Argo, Flux bool }

// GitOps lists what Argo CD and Flux keep.
func (c *Client) GitOps(ctx context.Context, cluster string) ([]GitRow, Tools, error) {
	a, err := kubeGet[struct {
		Argo bool `json:"argocd"`
		Flux bool `json:"flux"`
		Rows []GitRow
	}](ctx, c, under(cluster, "/gitops"))
	return a.Rows, Tools{a.Argo, a.Flux}, err
}

// GitDetail is what one of them did.
type GitDetail struct {
	Conditions []struct {
		Type    string `json:"type"`
		Status  string `json:"status"`
		Message string `json:"message"`
		At      Moment `json:"at"`
	} `json:"conditions"`
	Resources []struct {
		Kind      string `json:"kind"`
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Sync      string `json:"sync"`
		Health    string `json:"health"`
	} `json:"resources"`
	History []struct {
		Revision string `json:"revision"`
		At       Moment `json:"at"`
		By       string `json:"by"`
		Status   string `json:"status"`
	} `json:"history"`
}

// GitDetail reads what one of them did.
func (c *Client) GitDetail(ctx context.Context, cluster string, r GitRow) (GitDetail, error) {
	return kubeGet[GitDetail](ctx, c, under(cluster, "/gitops", r.Kind, r.Namespace, r.Name))
}

// GitDo tells Argo CD or Flux to sync, suspend or resume one.
func (c *Client) GitDo(ctx context.Context, cluster string, r GitRow, action string) error {
	err := kubeDo(ctx, c, http.MethodPost, under(cluster, "/gitops", r.Kind, r.Namespace, r.Name), map[string]string{"action": action})
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusConflict {
		e.Message = "It is at work, or in a state where this does not fit. Read it again."
	}
	return err
}

// Flaws counts the known vulnerabilities of an image.
type Flaws struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"` // of the report
	Kind      string `json:"workloadKind"`
	Workload  string `json:"workloadName"`
	Container string `json:"container"`
	Image     string `json:"image"`
	Critical  int    `json:"critical"`
	High      int    `json:"high"`
	Medium    int    `json:"medium"`
	Low       int    `json:"low"`
	Scanned   Moment `json:"scannedAt"`
}

// Vulnerabilities lists the reports of the scanner. found is false when the
// cluster has none.
func (c *Client) Vulnerabilities(ctx context.Context, cluster string) (all []Flaws, found bool, err error) {
	a, err := kubeGet[struct{ Rows []Flaws }](ctx, c, under(cluster, "/vulnerabilities"))
	if absent(err) {
		return nil, false, nil
	}
	return a.Rows, true, err
}

// Flaw is one known vulnerability.
type Flaw struct {
	ID        string  `json:"id"`
	Severity  string  `json:"severity"`
	Package   string  `json:"package"`
	Installed string  `json:"installed"`
	Fixed     string  `json:"fixed"`
	Title     string  `json:"title"`
	Score     float64 `json:"score"`
}

// ImageFlaws lists the vulnerabilities of a report, the worst first.
func (c *Client) ImageFlaws(ctx context.Context, cluster, namespace, report string) ([]Flaw, error) {
	a, err := kubeGet[struct{ Vulnerabilities []Flaw }](ctx, c, under(cluster, "/vulnerabilities", namespace, report))
	return a.Vulnerabilities, err
}

// NodeUse is what a node uses now.
type NodeUse struct {
	Name        string  `json:"name"`
	CPU         float64 `json:"cpuUsedMilli"` // thousandths of a processor
	CPUTotal    float64 `json:"cpuAllocMilli"`
	Memory      float64 `json:"memUsedBytes"`
	MemoryTotal float64 `json:"memAllocBytes"`
}

// errNoMetrics is for a cluster that does not measure, or does not answer.
var errNoMetrics = errors.New("The cluster does not tell what it uses. It needs the metrics server.") //nolint:staticcheck // a sentence for the user

// NodesUse tells what each node uses.
func (c *Client) NodesUse(ctx context.Context, cluster string) ([]NodeUse, error) {
	a, err := kubeGet[struct{ Nodes []NodeUse }](ctx, c, under(cluster, "/metrics"))
	var e *Error
	if errors.As(err, &e) && e.Status == http.StatusBadGateway {
		return nil, errNoMetrics
	}
	return a.Nodes, err
}

// metricWords says why Prometheus gives no numbers.
var metricWords = map[string]string{
	"no_prometheus": "No Prometheus was found in the cluster. Choose one as the source.",
	"no_cadvisor":   "Prometheus does not measure the containers of this cluster.",
	"unreachable":   "Prometheus does not answer.",
	"forbidden":     "Prometheus refuses the request.",
	"timeout":       "Prometheus takes too long to answer.",
	"bad_answer":    "What answers there is no Prometheus.",
	"config":        "The source is not set up fully.",
	"tls":           "The certificate of Prometheus is not trusted.",
	"blocked":       "This address must not be used.",
	"too_large":     "Prometheus answers with too much.",
	"not_found":     "It is not there any more.",

	"invalid_url":      "The address must start with https.",
	"invalid_service":  "Choose a service of the cluster.",
	"invalid_port":     "The port is a number from 1 to 65535.",
	"invalid_token":    "The token is too long.",
	"invalid_matchers": `The filter must look like cluster="lab".`,
}

func noNumbers(code string) error {
	if code == "" {
		return nil
	}
	return errors.New(cmp.Or(metricWords[code], code))
}

// PodUse is how much a pod uses of one thing.
type PodUse struct {
	Namespace string  `json:"namespace"`
	Pod       string  `json:"pod"`
	Value     float64 `json:"value"`
}

// BusiestPods lists the pods that use the most: processors, and bytes of memory.
func (c *Client) BusiestPods(ctx context.Context, cluster string) (cpu, memory []PodUse, err error) {
	a, err := kubeGet[struct {
		CPU, Memory []PodUse
		Error       string
	}](ctx, c, under(cluster, "/metrics/top"))
	return a.CPU, a.Memory, cmp.Or(err, noNumbers(a.Error))
}

// Line is a number over time. A point is a time in seconds and a value, nil
// where nothing was measured.
type Line struct {
	Name   string        `json:"name"`
	Points [][2]*float64 `json:"points"`
}

// Use is what a pod or a workload used over a period.
type Use struct {
	CPU, Memory []Line // of the containers of a pod, or a total
	Restarts    int
	Killed      int // because it used too much memory
}

// UsageOf reads what a pod or a workload used. period is 1h, 6h, 24h or 7d.
func (c *Client) UsageOf(ctx context.Context, r KubeRef, period string) (Use, error) {
	a, err := kubeGet[struct {
		CPU         []Line `json:"cpu"`
		Memory      []Line `json:"memory"`
		CPUTotal    []Line `json:"cpuSum"`
		MemoryTotal []Line `json:"memSum"`
		Restarts    []any  `json:"restarts"`
		Kills       []any  `json:"ooms"`
		Error       string `json:"error"`
	}](ctx, c, asking(under(r.Cluster, "/metrics/series"), "kind", r.Kind, "namespace", r.Namespace, "name", r.Name, "period", period))
	return Use{append(a.CPU, a.CPUTotal...), append(a.Memory, a.MemoryTotal...), len(a.Restarts), len(a.Kills)}, cmp.Or(err, noNumbers(a.Error))
}

// Source is where the numbers of a cluster come from.
type Source struct {
	Mode      string `json:"mode"` // auto, service or external
	Namespace string `json:"serviceNamespace,omitempty"`
	Name      string `json:"serviceName,omitempty"`
	Port      int    `json:"servicePort,omitempty"`
	Address   string `json:"externalUrl,omitempty"`
	CA        string `json:"caDataPem,omitempty"`
	Insecure  bool   `json:"insecureSkipTlsVerify"`
	Filter    string `json:"matchers,omitempty"`
	HasToken  bool   `json:"hasToken,omitempty"`
	Token     string `json:"token,omitempty"` // only to set one
}

// KubeService is a port of a service in a cluster.
type KubeService struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Port      int    `json:"port"`
}

// MetricSource reads where the numbers come from, and the services that look like
// a Prometheus.
func (c *Client) MetricSource(ctx context.Context, cluster string) (Source, []KubeService, error) {
	a, err := kubeGet[struct {
		Source     Source
		Candidates []KubeService
	}](ctx, c, under(cluster, "/metrics/source"))
	return a.Source, a.Candidates, err
}

func metric(err error) error {
	var e *Error
	if errors.As(err, &e) && metricWords[e.Message] != "" {
		e.Message = metricWords[e.Message]
	}
	return err
}

// TrySource counts what a source measures, before it is saved.
func (c *Client) TrySource(ctx context.Context, cluster string, s Source) (series int, err error) {
	a, err := Send[struct {
		Series float64
		Error  string
	}](ctx, c, http.MethodPost, under(cluster, "/metrics/source/test"), s)
	return int(a.Series), cmp.Or(inWords(metric(err)), noNumbers(a.Error))
}

// SaveSource sets where the numbers come from.
func (c *Client) SaveSource(ctx context.Context, cluster string, s Source) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, under(cluster, "/metrics/source"), s)
	return inWords(metric(err))
}

// KubeCost is what something in a cluster costs.
type KubeCost struct {
	Name      string   `json:"name"`
	Special   string   `json:"special"` // idle, unmounted or unallocated
	Kind      string   `json:"kind"`
	Namespace string   `json:"namespace"`
	CPU       float64  `json:"cpuCost"`
	Memory    float64  `json:"ramCost"`
	Volumes   float64  `json:"pvCost"`
	Network   float64  `json:"networkCost"`
	GPU       float64  `json:"gpuCost"`
	Total     float64  `json:"totalCost"`
	Use       *float64 `json:"totalEfficiency"` // of what it reserved
}

// KubeCosts are the costs of a cluster over a time.
type KubeCosts struct {
	Rows    []KubeCost `json:"rows"`
	Total   float64    `json:"total"`
	Pricing struct {
		Source   string `json:"source"` // default, custom or proxcenter
		Currency string `json:"currency"`
	} `json:"pricing"`
	Missing bool `json:"-"` // the cluster has no OpenCost
}

// KubeCosts reads the costs over 24h, 7d or 30d, by namespace, controller or node.
func (c *Client) KubeCosts(ctx context.Context, cluster, window, by string) (KubeCosts, error) {
	a, err := kubeGet[KubeCosts](ctx, c, asking(under(cluster, "/costs"), "window", window, "aggregate", by))
	if absent(err) {
		return KubeCosts{Missing: true}, nil
	}
	return a, err
}

// KubePrices are the prices of one hour of a processor, of a gigabyte of memory and of
// one of storage.
type KubePrices struct {
	Currency string  `json:"currency"`
	CPU      float64 `json:"cpu"`
	Memory   float64 `json:"ram"`
	Storage  float64 `json:"storage"`
}

// KubeCurrencies are those the server takes.
var KubeCurrencies = []string{"EUR", "USD", "GBP", "CHF", "CAD", "AUD", "JPY", "KRW", "CNY"}

// KubePrices reads the prices set for a cluster, nil when there are none.
func (c *Client) KubePrices(ctx context.Context, cluster string) (*KubePrices, error) {
	a, err := kubeGet[struct{ Rates *KubePrices }](ctx, c, under(cluster, "/costs/rates"))
	return a.Rates, err
}

// SetKubePrices sets the prices. nil takes them away again.
func (c *Client) SetKubePrices(ctx context.Context, cluster string, p *KubePrices) error {
	if p == nil {
		return kubeDo(ctx, c, http.MethodDelete, under(cluster, "/costs/rates"), nil)
	}
	return kubeDo(ctx, c, http.MethodPut, under(cluster, "/costs/rates"), p)
}

// PolicyRule is how one of the rules is set.
type PolicyRule struct {
	Enabled  bool           `json:"enabled"`
	Mode     string         `json:"mode"` // Audit only reports, Enforce refuses
	Params   map[string]any `json:"params"`
	Excluded []string       `json:"excluded"`
}

// KubePolicy is a rule as the cluster has it.
type KubePolicy struct {
	Name    string   `json:"name"`
	Ready   *bool    `json:"ready"`
	Message string   `json:"message"`
	Actions []string `json:"actions"`
}

// Policies are the rules about what a cluster takes.
type Policies struct {
	Presence string `json:"presence"` // absent, foreign or proxcenter
	Settings struct {
		Rules  map[string]PolicyRule `json:"rules"`
		Closed bool                  `json:"failClosed"`
	} `json:"settings"`
	Policies struct {
		Ours     map[string]KubePolicy `json:"ours"`
		External []KubePolicy          `json:"external"`
	} `json:"policies"`
	Counts    map[string]int `json:"counts"`
	Count     int            `json:"violationCount"`
	CanManage bool           `json:"canManage"`
}

// KubePolicies reads the rules.
func (c *Client) KubePolicies(ctx context.Context, cluster string) (Policies, error) {
	return kubeGet[Policies](ctx, c, under(cluster, "/policies"))
}

// SavePolicies sets all rules. closed refuses what could not be checked.
func (c *Client) SavePolicies(ctx context.Context, cluster string, rules map[string]PolicyRule, closed bool) error {
	return kubeDo(ctx, c, http.MethodPut, under(cluster, "/policies"), map[string]any{"rules": rules, "failClosed": closed})
}

// Violation is something in a cluster that breaks a rule.
type Violation struct {
	Policy    string `json:"policy"`
	Rule      string `json:"rule"`
	Result    string `json:"result"`
	Message   string `json:"message"`
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	At        Moment `json:"at"`
}

// Violations lists what breaks a rule.
func (c *Client) Violations(ctx context.Context, cluster string) ([]Violation, error) {
	a, err := kubeGet[struct{ Violations []Violation }](ctx, c, under(cluster, "/policies/violations"))
	return a.Violations, err
}

// NetPolicy is a rule about who may reach the pods of a namespace.
type NetPolicy struct {
	Name      string `json:"name"`
	Origin    string `json:"origin"` // isolation, proxcenter, external or cilium
	Ingress   bool   `json:"ingress"`
	Egress    bool   `json:"egress"`
	Removable bool   `json:"removable"`
}

// NetSpace is a namespace with its rules.
type NetSpace struct {
	Name    string `json:"name"`
	State   string `json:"state"` // open, partial or isolated
	Project *struct {
		Name     string `json:"name"`
		Isolated bool   `json:"isolation"`
	} `json:"project"`
	Apps *struct {
		Total     int `json:"total"`
		Protected int `json:"protected"`
	} `json:"apps"`
	Policies []NetPolicy `json:"policies"`
	Editable bool        `json:"-"`
}

// NetSpaces lists the namespaces with their network rules.
func (c *Client) NetSpaces(ctx context.Context, cluster string) ([]NetSpace, error) {
	a, err := kubeGet[struct {
		Namespaces []NetSpace
		Editable   []string
	}](ctx, c, under(cluster, "/policies/network"))
	may := map[string]bool{}
	for _, name := range a.Editable {
		may[name] = true
	}
	for i := range a.Namespaces {
		a.Namespaces[i].Editable = may[a.Namespaces[i].Name]
	}
	return a.Namespaces, err
}

// PortRule is a port that addresses may reach.
type PortRule struct {
	Protocol string `json:"protocol"`
	Port     int    `json:"port"`
}

// AllowIn adds a rule for a namespace: deny-all, same-namespace, same-project,
// from-ingress or cidr. Only the last one takes a network and ports.
func (c *Client) AllowIn(ctx context.Context, cluster, namespace, preset, network string, ports []PortRule) error {
	body := map[string]any{"namespace": namespace, "preset": preset}
	if preset == "cidr" {
		body["cidr"] = strings.TrimSpace(network)
		if len(ports) > 0 {
			body["ports"] = ports
		}
	}
	return kubeDo(ctx, c, http.MethodPost, under(cluster, "/policies/network"), body)
}

// DropRule deletes a network rule that was made here.
func (c *Client) DropRule(ctx context.Context, cluster, namespace, name string) error {
	return kubeDo(ctx, c, http.MethodDelete, under(cluster, "/policies/network"), map[string]string{"namespace": namespace, "name": name})
}
