package k8stest

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Live makes the server enough of a cluster for libraries such as Helm: it tells
// which kinds it has, also those of CRDs that were made in it, holds watches
// open, and workloads run as soon as they are there.
func (s *Server) Live() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.live = true
}

// Stick keeps workloads with a name from ever running.
func (s *Server) Stick(name string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stuck == nil {
		s.stuck = map[string]bool{}
	}
	s.stuck[name] = on
}

type resource struct {
	plural, kind string
	cluster      bool // it is in no namespace
}

// builtIn are the kinds of a new cluster, as "plural Kind", with a star for
// those in no namespace.
var builtIn = map[string][]string{
	"v1":                              {"pods Pod", "services Service", "configmaps ConfigMap", "secrets Secret", "serviceaccounts ServiceAccount", "persistentvolumeclaims PersistentVolumeClaim", "events Event", "resourcequotas ResourceQuota", "limitranges LimitRange", "namespaces Namespace *", "nodes Node *", "persistentvolumes PersistentVolume *"},
	"apps/v1":                         {"deployments Deployment", "statefulsets StatefulSet", "daemonsets DaemonSet", "replicasets ReplicaSet"},
	"batch/v1":                        {"jobs Job", "cronjobs CronJob"},
	"rbac.authorization.k8s.io/v1":    {"roles Role", "rolebindings RoleBinding", "clusterroles ClusterRole *", "clusterrolebindings ClusterRoleBinding *"},
	"networking.k8s.io/v1":            {"ingresses Ingress", "networkpolicies NetworkPolicy", "ingressclasses IngressClass *"},
	"policy/v1":                       {"poddisruptionbudgets PodDisruptionBudget"},
	"autoscaling/v2":                  {"horizontalpodautoscalers HorizontalPodAutoscaler"},
	"storage.k8s.io/v1":               {"storageclasses StorageClass *", "csidrivers CSIDriver *", "csinodes CSINode *", "volumeattachments VolumeAttachment *"},
	"scheduling.k8s.io/v1":            {"priorityclasses PriorityClass *"},
	"apiextensions.k8s.io/v1":         {"customresourcedefinitions CustomResourceDefinition *"},
	"admissionregistration.k8s.io/v1": {"validatingwebhookconfigurations ValidatingWebhookConfiguration *", "mutatingwebhookconfigurations MutatingWebhookConfiguration *"},
}

const crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/"

func (s *Server) kinds() map[string][]resource {
	out := map[string][]resource{}
	for version, all := range builtIn {
		for _, one := range all {
			f := strings.Fields(one)
			out[version] = append(out[version], resource{f[0], f[1], len(f) > 2})
		}
	}
	for path, o := range s.objects {
		if !strings.HasPrefix(path, crds) {
			continue
		}
		var c struct {
			Spec struct {
				Group, Scope string
				Names        struct{ Plural, Kind string }
				Versions     []struct{ Name string }
			}
		}
		raw, _ := json.Marshal(o)
		_ = json.Unmarshal(raw, &c)
		for _, v := range c.Spec.Versions {
			out[c.Spec.Group+"/"+v.Name] = append(out[c.Spec.Group+"/"+v.Name], resource{c.Spec.Names.Plural, c.Spec.Names.Kind, c.Spec.Scope == "Cluster"})
		}
	}
	return out
}

func (s *Server) discover(w http.ResponseWriter, r *http.Request) bool {
	answer := func(v any) bool {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
		return true
	}
	if on := r.URL.Query().Get("watch"); on == "true" || on == "1" {
		if r.URL.Query().Get("sendInitialEvents") == "true" {
			w.WriteHeader(http.StatusBadRequest) // the library then lists first
			return true
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return true
	}
	path := strings.Trim(r.URL.Path, "/")
	switch path {
	case "version":
		return answer(object{"major": "1", "minor": "37", "gitVersion": "v1.37.4+k3s1"})
	case "openapi/v2": // an empty document in the binary form
		w.WriteHeader(http.StatusOK)
		return true
	case "openapi/v3":
		return answer(object{"paths": object{}})
	case "api":
		return answer(object{"kind": "APIVersions", "versions": []string{"v1"}})
	}
	s.mu.Lock()
	kinds := s.kinds()
	s.mu.Unlock()
	if path == "apis" {
		groups := map[string][]object{}
		for version := range kinds {
			if group, v, ok := strings.Cut(version, "/"); ok {
				groups[group] = append(groups[group], object{"groupVersion": version, "version": v})
			}
		}
		out := []object{}
		for name, versions := range groups {
			out = append(out, object{"name": name, "versions": versions, "preferredVersion": versions[0]})
		}
		return answer(object{"kind": "APIGroupList", "apiVersion": "v1", "groups": out})
	}
	version := strings.TrimPrefix(strings.TrimPrefix(path, "apis/"), "api/")
	all, known := kinds[version]
	if !known {
		return false
	}
	out := []object{}
	for _, k := range all {
		out = append(out, object{"name": k.plural, "singularName": strings.ToLower(k.kind), "kind": k.kind, "namespaced": !k.cluster, "verbs": []string{"get", "list", "create", "patch", "delete", "watch"}})
	}
	return answer(object{"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": version, "resources": out})
}

// lively gives a new object what a cluster would.
func (s *Server) lively(path string, o object) {
	meta, _ := o["metadata"].(object)
	if meta == nil {
		return
	}
	s.number++
	if was := s.objects[path]; was != nil { // a change leaves what the cluster gave it
		meta["uid"] = at(was, "metadata", "uid")
		if o["status"] == nil && was["status"] != nil {
			o["status"] = was["status"]
		}
	} else if meta["uid"] == nil {
		meta["uid"] = "uid-" + strconv.Itoa(s.number)
	}
	meta["resourceVersion"] = strconv.Itoa(s.number)
	meta["generation"] = 1
	spec, _ := o["spec"].(object)
	replicas := any(1)
	if n := spec["replicas"]; n != nil {
		replicas = n
	}
	name, _ := meta["name"].(string)
	switch o["kind"] {
	case "Deployment", "StatefulSet":
		if s.stuck[name] {
			o["status"] = object{"observedGeneration": 1}
		} else {
			o["status"] = object{"observedGeneration": 1, "replicas": replicas, "updatedReplicas": replicas, "readyReplicas": replicas, "availableReplicas": replicas}
		}
	case "DaemonSet":
		if s.stuck[name] {
			o["status"] = object{"observedGeneration": 1, "desiredNumberScheduled": 1}
		} else {
			o["status"] = object{"observedGeneration": 1, "desiredNumberScheduled": 1, "updatedNumberScheduled": 1, "numberReady": 1}
		}
	case "Job":
		o["status"] = object{"succeeded": 1, "conditions": []any{object{"type": "Complete", "status": "True"}}}
	case "CustomResourceDefinition":
		o["status"] = object{"conditions": []any{object{"type": "Established", "status": "True"}, object{"type": "NamesAccepted", "status": "True"}}}
	}
}

// listed is the answer to a list.
func (s *Server) listed(path, selector string) object {
	out := object{"items": s.list(path, selector)}
	if !s.live {
		return out
	}
	out["metadata"] = object{"resourceVersion": strconv.Itoa(s.number)}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	version, plural := parts[1], parts[len(parts)-1]
	if parts[0] == "apis" {
		version += "/" + parts[2]
	}
	out["apiVersion"] = version
	if i := slices.IndexFunc(s.kinds()[version], func(k resource) bool { return k.plural == plural }); i >= 0 {
		out["kind"] = s.kinds()[version][i].kind + "List"
	}
	return out
}
