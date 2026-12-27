package mcp

func init() {
	aCluster := arg{name: "cluster", at: "id", about: "The id of the cluster, from list_kubernetes_clusters."}
	add(
		tool{name: "list_kubernetes_clusters", entry: "k8s-clusters-list", foreign: true, list: "clusters", drop: []string{"clusters.caDataPem"},
			about: "List the Kubernetes clusters with their version and state."},
		tool{name: "get_kubernetes_cluster", entry: "k8s-cluster-get", foreign: true, args: []arg{aCluster}, drop: []string{"cluster.caDataPem"},
			about: "Show one Kubernetes cluster as it was last seen."},
		tool{name: "list_kubernetes_objects", entry: "k8s-cluster-resources", foreign: true, list: "items",
			about: "List the objects of one kind in a Kubernetes cluster, with their state. Secrets come without their content.",
			args: []arg{aCluster,
				{name: "kind", about: "The kind, such as pod, deployment, statefulset, daemonset, job, cronjob, service, ingress, configmap, pvc, node or namespace."},
				{name: "namespace", optional: true, about: "Only this namespace."}}},
		tool{name: "list_kubernetes_events", entry: "k8s-cluster-events", foreign: true, list: "items",
			about: "List the newest events of a Kubernetes cluster, which often say why something does not run.",
			args: []arg{aCluster,
				{name: "namespace", optional: true, about: "Only this namespace."},
				{name: "name", optional: true, about: "Only events about the object with this name."}}},
	)
	without("its answer is a secret, or it is about one", "k8s-cluster-pull-secret", "k8s-cluster-pull-secret-delete",
		"k8s-registries-list", "k8s-registry-create", "k8s-registry-update", "k8s-registry-delete", "k8s-registry-check", "k8s-registry-repositories", "k8s-registry-tags", "k8s-registry-pull-secrets", "k8s-registry-usage")
	without("it fetches from an address that the caller chooses, or runs whatever the caller writes", "k8s-cluster-manifest-apply",
		"k8s-helm-release-install", "k8s-helm-release-upgrade", "k8s-helm-chart-inspect", "k8s-helm-catalog-search", "k8s-helm-catalog-package", "k8s-gitops-action")
	without("it stops or removes what runs in a cluster, or changes who reaches it", "k8s-cluster-action", "k8s-node-cordon", "k8s-node-drain", "k8s-cluster-delete", "k8s-cluster-workers", "k8s-cluster-upgrade",
		"k8s-cluster-namespace-create", "k8s-cluster-namespace-update", "k8s-cluster-namespace-delete", "k8s-helm-rollback", "k8s-helm-uninstall",
		"k8s-traffic-policy-apply", "k8s-traffic-policy-remove", "k8s-cost-rates-save", "k8s-cost-rates-reset")
	without("it builds a cluster, and a connection for it", "k8s-provision-create", "k8s-provision-get", "k8s-provision-logs", "k8s-provision-register")
	without("not there yet: the objects and events show most of it", "k8s-cluster-workers-get", "k8s-cluster-upgrade-get", "k8s-cluster-custom-resources", "k8s-cluster-namespace-get",
		"k8s-helm-releases", "k8s-helm-release-history", "k8s-helm-release-revision", "k8s-helm-release-source", "k8s-helm-release-proxmox", "k8s-helm-release-progress", "k8s-helm-operation",
		"k8s-gitops", "k8s-gitops-object", "k8s-integrations", "k8s-node-vms", "k8s-certificates", "k8s-applications", "k8s-vulnerabilities", "k8s-vulnerability-report",
		"k8s-costs", "k8s-cost-rates", "k8s-traffic", "k8s-traffic-policy")
}
