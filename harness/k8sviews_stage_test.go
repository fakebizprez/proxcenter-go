package harness

import (
	"testing"
	"time"
)

// The views of a cluster read what its add-ons keep in custom resources and
// Services. These are the groups a cluster has once a scenario asks for them.
func init() {
	for group, kinds := range map[string][]kubeKind{
		"/apis/argoproj.io/v1alpha1":           {{"applications", "Application", true}, {"applicationsets", "ApplicationSet", true}, {"appprojects", "AppProject", true}},
		"/apis/kustomize.toolkit.fluxcd.io/v1": {{"kustomizations", "Kustomization", true}},
		"/apis/helm.toolkit.fluxcd.io/v2":      {{"helmreleases", "HelmRelease", true}},
		"/apis/source.toolkit.fluxcd.io/v1":    {{"gitrepositories", "GitRepository", true}, {"helmcharts", "HelmChart", true}},
		"/apis/aquasecurity.github.io/v1alpha1": {
			{"vulnerabilityreports", "VulnerabilityReport", true},
		},
		"/apis/networking.istio.io/v1":       {{"virtualservices", "VirtualService", true}},
		"/apis/policies.kyverno.io/v1alpha1": {{"validatingpolicies", "ValidatingPolicy", false}},
		"/apis/wgpolicyk8s.io/v1alpha2":      {{"policyreports", "PolicyReport", true}, {"clusterpolicyreports", "ClusterPolicyReport", false}},
		"/apis/metrics.k8s.io/v1beta1":       {{"nodes", "NodeMetrics", false}, {"pods", "PodMetrics", true}},
		"/apis/velero.io/v1":                 {{"backups", "Backup", true}, {"restores", "Restore", true}, {"schedules", "Schedule", true}, {"backupstoragelocations", "BackupStorageLocation", true}, {"deletebackuprequests", "DeleteBackupRequest", true}, {"podvolumebackups", "PodVolumeBackup", true}, {"serverstatusrequests", "ServerStatusRequest", true}, {"backuprepositories", "BackupRepository", true}, {"downloadrequests", "DownloadRequest", true}},
		"/apis/cilium.io/v2":                 {{"ciliumloadbalancerippools", "CiliumLoadBalancerIPPool", false}, {"ciliumnetworkpolicies", "CiliumNetworkPolicy", true}, {"ciliumclusterwidenetworkpolicies", "CiliumClusterwideNetworkPolicy", false}, {"ciliumidentities", "CiliumIdentity", false}, {"ciliumendpoints", "CiliumEndpoint", true}},
		"/apis/metallb.io/v1beta1":           {{"ipaddresspools", "IPAddressPool", true}, {"l2advertisements", "L2Advertisement", true}},
		"/apis/helm.cattle.io/v1":            {{"helmcharts", "HelmChart", true}},
		"/apis/k3s.cattle.io/v1":             {{"etcdsnapshotfiles", "ETCDSnapshotFile", false}},
		"/apis/templates.gatekeeper.sh/v1":   {{"constrainttemplates", "ConstraintTemplate", false}},
	} {
		kubeKinds[group], kubeLate[group] = kinds, true
	}
	kubeKinds["/apis/apps/v1"] = append(kubeKinds["/apis/apps/v1"], kubeKind{"controllerrevisions", "ControllerRevision", true})
	kubeKinds["/apis/networking.k8s.io/v1"] = append(kubeKinds["/apis/networking.k8s.io/v1"], kubeKind{"ingressclasses", "IngressClass", false})
}

func kvAdd(steps map[string][]Step) {
	for name, s := range steps {
		scenarios[name], licensed[name] = s, true
	}
}

// kvUsers are those every route has to tell apart.
var kvUsers = []string{"nobody", "elsewhere", "acme", "viewer", "far", "member", "outsider"}

// kvRefused asks for a view as everyone who may not have it. A member of a
// project may have some: theirs is the status for one.
func kvRefused(what, path string, member int) []Step {
	return []Step{
		tnGet(what+": visitor", "", path, 401),
		tnGet(what+": no rights", "nobody", path, 403),
		tnGet(what+": rights on a connection only", "elsewhere", path, 403),
		tnGet(what+": another tenant", "acme", path, 404),
		tnGet(what+": a grant on another cluster", "far", path, 403),
		tnGet(what+": a project of another cluster", "outsider", path, 403),
		tnGet(what+": a member of a project", "member", path, member),
	}
}

// kvTokens asks for a view with API tokens.
func kvTokens(what, path string) []Step {
	return []Step{
		tnGet(what+": a token", "", path, 200).tnWith("reads"),
		tnGet(what+": a token for other things", "", path, 403).tnWith("else"),
	}
}

func kvDown(down bool) func(testing.TB, *Side) { return kbOn(func(k *Kube) { k.Down(down) }) }

// kvClear takes a refusal back.
func kvClear(call string) func(testing.TB, *Side) {
	return kbOn(func(k *Kube) { k.Refuse(call, KubeNo{}) })
}

// kvAgo is a time before now, as a cluster writes it.
func kvAgo(d time.Duration) string {
	return time.Now().Add(-d).UTC().Truncate(time.Second).Format(time.RFC3339)
}

func kvMerge(all ...obj) obj {
	out := obj{}
	for _, o := range all {
		for k, v := range o {
			out[k] = v
		}
	}
	return out
}
