package k8sprojects

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const (
	levelLabel   = "pod-security.kubernetes.io/enforce"
	projectLabel = "proxcenter.io/project"
	managedLabel = "app.kubernetes.io/managed-by"
	managed      = "proxcenter"

	quotaName    = "proxcenter-quota"
	defaultsName = "proxcenter-defaults"

	mostEntries     = 64
	mostAnnotation  = 4096
	mostPods        = 100_000
	mostDescription = 500
)

// The levels of Pod Security.
const (
	privileged = "privileged"
	baseline   = "baseline"
	restricted = "restricted"
)

// Protected are the namespaces of Kubernetes and of what ProxCenter installs,
// which hold its credentials. Nobody makes, deletes or gives them to a project.
var Protected = []string{"default", "kube-system", "kube-public", "kube-node-lease", "proxcenter-users", "velero", "csi-proxmox", "metallb-system", "kyverno", "cnpg-system"}

var (
	keyName   = regexp.MustCompile(`^[A-Za-z0-9](?:[-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)
	keyPrefix = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	reserved  = regexp.MustCompile(`(^|\.)(kubernetes\.io|k8s\.io|argoproj\.io|fluxcd\.io)$`)
	cpuForm   = regexp.MustCompile(`^(\d+(\.\d{1,3})?|\d+m)$`)
	sizeForm  = regexp.MustCompile(`^\d+(\.\d+)?(Ki|Mi|Gi|Ti|Pi|k|M|G|T|P)?$`)
	noSize    = regexp.MustCompile(`^0+(\.0+)?[A-Za-z]*$`)
)

// The codes of what is wrong in a request.
var (
	errName        = errors.New("invalid_name")
	errLabels      = errors.New("invalid_labels")
	errAnnotations = errors.New("invalid_annotations")
	errLevel       = errors.New("invalid_pod_security")
	errQuota       = errors.New("invalid_quota")
	errDescription = errors.New("invalid_description")
	errIsolation   = errors.New("invalid_network_isolation")
)

// Quota is what the pods of a namespace may ask for together.
type Quota struct {
	CPU    *string `json:"cpu"`
	Memory *string `json:"memory"`
	Pods   *int    `json:"pods"`
}

// readQuota returns nil for a quota without any limit.
func readQuota(v any) (*Quota, error) {
	if v == nil {
		return nil, nil
	}
	given := k8s.Map(v)
	if given == nil {
		return nil, errQuota
	}
	amount := func(key string, ok func(string) bool) (*string, error) {
		if given[key] == nil || given[key] == "" {
			return nil, nil
		}
		s, _ := given[key].(string)
		if !ok(s) {
			return nil, errQuota
		}
		return &s, nil
	}
	var q Quota
	var err error
	if q.CPU, err = amount("cpu", func(s string) bool { return cpuForm.MatchString(s) && s != "0" && s != "0m" }); err != nil {
		return nil, err
	}
	if q.Memory, err = amount("memory", func(s string) bool { return sizeForm.MatchString(s) && !noSize.MatchString(s) }); err != nil {
		return nil, err
	}
	if v := given["pods"]; v != nil && v != "" {
		number, _ := v.(json.Number)
		f, err := number.Float64()
		if err != nil || f != math.Trunc(f) || f < 1 || f > mostPods {
			return nil, errQuota
		}
		n := int(f)
		q.Pods = &n
	}
	if q == (Quota{}) {
		return nil, nil
	}
	return &q, nil
}

func (q *Quota) hard() k8s.Object {
	out := k8s.Object{}
	if q.CPU != nil {
		out["requests.cpu"] = *q.CPU
	}
	if q.Memory != nil {
		out["requests.memory"] = *q.Memory
	}
	if q.Pods != nil {
		out["pods"] = strconv.Itoa(*q.Pods)
	}
	return out
}

// quotaOf reads a ResourceQuota that ProxCenter wrote.
func quotaOf(o any) *Quota {
	hard := k8s.Texts(o, "spec", "hard")
	var q Quota
	if s := hard["requests.cpu"]; s != "" {
		q.CPU = &s
	}
	if s := hard["requests.memory"]; s != "" {
		q.Memory = &s
	}
	if n, err := strconv.Atoi(hard["pods"]); err == nil && n != 0 {
		q.Pods = &n
	}
	if q == (Quota{}) {
		return nil
	}
	return &q
}

func validKey(key string) bool {
	name := key
	if i := strings.LastIndexByte(key, '/'); i >= 0 {
		if name = key[i+1:]; i > 253 || !keyPrefix.MatchString(key[:i]) {
			return false
		}
	}
	return keyName.MatchString(name)
}

// isReserved reports whether Kubernetes or one of its tools writes a label or an
// annotation. People see it and cannot change it, which would take the namespace
// away from its tool or its project.
func isReserved(key string) bool {
	before, _, ok := strings.Cut(key, "/")
	return key == projectLabel || ok && reserved.MatchString(before)
}

func entries(v any, wrong error, ok func(string) bool) (map[string]string, error) {
	if v == nil {
		return map[string]string{}, nil
	}
	given := k8s.Map(v)
	if given == nil || len(given) > mostEntries {
		return nil, wrong
	}
	out := map[string]string{}
	for key, value := range given {
		s, isText := value.(string)
		if !isText || !validKey(key) || isReserved(key) || !ok(s) {
			return nil, wrong
		}
		out[key] = s
	}
	return out, nil
}

// settings is what people set of a namespace.
type settings struct {
	labels, annotations map[string]string
	level               *string // of Pod Security
	quota               *Quota
}

func readSettings(body k8s.Object) (s settings, err error) {
	if s.labels, err = entries(body["labels"], errLabels, func(v string) bool { return v == "" || keyName.MatchString(v) }); err != nil {
		return s, err
	}
	if s.annotations, err = entries(body["annotations"], errAnnotations, func(v string) bool { return len(utf16.Encode([]rune(v))) <= mostAnnotation }); err != nil {
		return s, err
	}
	if v := body["podSecurity"]; v != nil && v != "" {
		level, _ := v.(string)
		if level != privileged && level != baseline && level != restricted {
			return s, errLevel
		}
		s.level = &level
	}
	s.quota, err = readQuota(body["quota"])
	return s, err
}

// forProject reports whether a project may have a namespace of this level. Its
// members make pods there, and a privileged one gets them onto the node.
func forProject(level *string) bool {
	return level != nil && (*level == baseline || *level == restricted)
}

// input is a project in a request.
type input struct {
	name        string
	description *string
	quota       *Quota
	isolated    *bool // nil keeps it
}

func readProject(body k8s.Object) (in input, err error) {
	if in.name = k8s.Text(body, "name"); !k8s.ValidNamespace(in.name) {
		return in, errName
	}
	if v := body["description"]; v != nil {
		s, ok := v.(string)
		if !ok || len(utf16.Encode([]rune(s))) > mostDescription {
			return in, errDescription
		}
		if s = strings.TrimSpace(s); s != "" {
			in.description = &s
		}
	}
	if in.quota, err = readQuota(body["quota"]); err != nil {
		return in, err
	}
	if v, named := body["networkIsolation"]; named {
		on, ok := v.(bool)
		if !ok {
			return in, errIsolation
		}
		in.isolated = &on
	}
	return in, nil
}

// IsProtected reports whether a namespace is one of Protected, or has databases of
// tenants.
func IsProtected(namespace string) bool {
	return slices.Contains(Protected, namespace) || strings.HasPrefix(namespace, k8s.DatabaseSpaces)
}
