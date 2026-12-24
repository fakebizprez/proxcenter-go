// Package k8sviews shows what runs in a Kubernetes cluster beyond its objects:
// applications, GitOps tools, reports of scanners, certificates, the history and
// what a form may offer.
//
// Each view reads the cluster with ProxCenter's credential, so the checks here
// are all there is. Most of them are for people who see the whole cluster.
package k8sviews

import (
	"net/http"
	"net/url"
	"strconv"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

// Register adds the routes.
func Register(k *api.Kit) {
	const cluster = "/api/v1/k8s/clusters/{id}"
	get := func(path, token string, do func(*api.Call) error) {
		k.Path(cluster+path, map[string]api.Route{"GET": {Do: do, Token: token}})
	}
	get("/applications", "k8s-applications", applications)
	get("/certificates", "k8s-certificates", certificates)
	get("/custom-resources", "k8s-cluster-custom-resources", customKinds)
	get("/deploy-options", "", deployOptions)
	get("/gitops", "k8s-gitops", listGitOps)
	k.Path(cluster+"/gitops/{kind}/{namespace}/{name}", map[string]api.Route{
		"GET":  {Do: showGitOps, Token: "k8s-gitops-object"},
		"POST": {Do: changeGitOps, Token: "k8s-gitops-action", Audit: &audit.Route{Category: "k8s", ResourceType: "kubernetesGitOps"}},
	})
	get("/history", "", history)
	get("/integrations", "k8s-integrations", integrations)
	get("/revisions", "", revisions)
	get("/vulnerabilities", "k8s-vulnerabilities", vulnerabilities)
	get("/vulnerabilities/{namespace}/{name}", "k8s-vulnerability-report", vulnerabilityReport)
}

// open returns the cluster in the path and its client, for a caller with a
// permission on all of it.
func open(c *api.Call, permission string) (*k8s.Cluster, *k8s.Client, error) {
	cl, err := k8s.Open(c, permission)
	if err != nil {
		return nil, nil, err
	}
	client, err := cl.Client()
	if err != nil {
		return nil, nil, k8s.Refuse(err)
	}
	return cl, client, nil
}

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

// first is the query for no more than n objects.
func first(n int) url.Values { return url.Values{"limit": {strconv.Itoa(n)}} }
