package k8sviews

import (
	"context"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

// csiDriver is the driver that keeps volumes on the storage of Proxmox.
const csiDriver = "csi.proxmox.sinextra.dev"

type class struct {
	Name        string  `json:"name"`
	Default     bool    `json:"isDefault"`
	Provisioner *string `json:"provisioner,omitempty"`
	Proxmox     *bool   `json:"proxmox,omitempty"`
}

type keyed struct {
	Name string   `json:"name"`
	Keys []string `json:"keys"`
}

type quota struct {
	Name string            `json:"name"`
	Hard map[string]string `json:"hard"`
	Used map[string]string `json:"used"`
}

// namespaceOptions is what a form offers in a namespace. It has names and keys,
// and never a value.
type namespaceOptions struct {
	Name        string   `json:"name"`
	ConfigMaps  []keyed  `json:"configMaps"`
	Secrets     []keyed  `json:"secrets"` // those a variable may read
	PullSecrets []string `json:"pullSecrets"`
	TLSSecrets  []string `json:"tlsSecrets"`
	Quotas      []quota  `json:"quotas"`
	Truncated   bool     `json:"truncated"`
}

const formLimit = 200

// deployOptions shows what the form for a deployment may offer. The classes
// belong to the whole cluster: a member of a project gets no more than their names.
func deployOptions(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.Manage)
	if err != nil {
		return err
	}
	namespace := c.R.URL.Query().Get("namespace")
	if namespace != "" && !k8s.ValidNamespace(namespace) {
		return bad("invalid_request")
	}
	if namespace != "" && !scope.Has(namespace) {
		return api.Refuse(http.StatusForbidden, "out_of_project")
	}
	client, err := cl.Client()
	if err != nil {
		return k8s.Refuse(err)
	}
	var (
		storage, ingress k8s.List
		balancer         bool
		options          *namespaceOptions
	)
	err = k8sfind.All(
		func() (err error) {
			storage, err = client.List(c.Context(), "/apis/storage.k8s.io/v1/storageclasses", first(formLimit))
			return err
		},
		func() (err error) {
			ingress, err = client.List(c.Context(), "/apis/networking.k8s.io/v1/ingressclasses", first(formLimit))
			return err
		},
		func() (err error) { balancer, err = k8sfind.Balancer(c.Context(), client); return err },
		func() (err error) {
			if namespace != "" {
				options, err = optionsIn(c.Context(), client, namespace)
			}
			return err
		},
	)
	if err != nil {
		return k8s.Refuse(err)
	}
	types := []string{"ClusterIP"}
	if scope.All || cl.MemberNodePort {
		types = append(types, "NodePort")
	}
	if balancer && (scope.All || cl.MemberLoadBalancer) {
		types = append(types, "LoadBalancer")
	}
	storageClasses := classes(storage.Items, "storageclass.kubernetes.io/is-default-class", func(o any, c *class) {
		provisioner := k8s.String(o, "provisioner")
		proxmox := provisioner == csiDriver
		c.Provisioner, c.Proxmox = &provisioner, &proxmox
	})
	return c.JSON(http.StatusOK, map[string]any{"storageClasses": storageClasses, "ingressClasses": classes(ingress.Items, "ingressclass.kubernetes.io/is-default-class", nil),
		"loadBalancer": balancer, "namespace": options, "serviceTypes": types})
}

func classes(items []any, defaultNote string, more func(any, *class)) []class {
	out := []class{}
	for _, o := range items {
		one := class{Name: k8s.Name(o), Default: k8s.Text(o, "metadata", "annotations", defaultNote) == "true"}
		if more != nil {
			more(o, &one)
		}
		out = append(out, one)
	}
	slices.SortFunc(out, func(a, b class) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Secrets of these types are not for a variable: what Helm keeps of its releases,
// and tokens.
var hiddenSecrets = []string{"helm.sh/release.v1", "kubernetes.io/service-account-token", "bootstrap.kubernetes.io/token"}

func optionsIn(ctx context.Context, client *k8s.Client, namespace string) (*namespaceOptions, error) {
	lists, failed := make([]k8s.List, 3), make([]error, 3)
	k8sfind.Each(3, 3, func(i int) {
		lists[i], failed[i] = client.List(ctx, k8s.Path("/api/v1", "namespaces", namespace, []string{"configmaps", "secrets", "resourcequotas"}[i]), first(formLimit))
	})
	out := &namespaceOptions{Name: namespace, ConfigMaps: []keyed{}, Secrets: []keyed{}, PullSecrets: []string{}, TLSSecrets: []string{}, Quotas: []quota{}}
	for i, l := range lists {
		if failed[i] != nil {
			return nil, failed[i]
		}
		out.Truncated = out.Truncated || l.More
		slices.SortFunc(l.Items, func(a, b any) int { return strings.Compare(k8s.Name(a), k8s.Name(b)) })
	}
	for _, o := range lists[0].Items {
		out.ConfigMaps = append(out.ConfigMaps, keysOf(o))
	}
	for _, o := range lists[1].Items {
		kind := k8s.Text(o, "type")
		switch {
		case kind == "kubernetes.io/dockerconfigjson" || kind == "kubernetes.io/dockercfg":
			out.PullSecrets = append(out.PullSecrets, k8s.Name(o))
		case !slices.Contains(hiddenSecrets, kind):
			out.Secrets = append(out.Secrets, keysOf(o))
		}
		if kind == "kubernetes.io/tls" {
			out.TLSSecrets = append(out.TLSSecrets, k8s.Name(o))
		}
	}
	for _, o := range lists[2].Items {
		hard := k8s.At(o, "status", "hard")
		if hard == nil {
			hard = k8s.At(o, "spec", "hard")
		}
		out.Quotas = append(out.Quotas, quota{k8s.Name(o), amounts(hard), amounts(k8s.At(o, "status", "used"))})
	}
	return out, nil
}

// keysOf returns the name and the keys of a ConfigMap or a Secret.
func keysOf(o any) keyed {
	keys := map[string]bool{}
	for _, part := range []string{"data", "binaryData"} {
		for key := range k8s.Map(o, part) {
			keys[key] = true
		}
	}
	sorted := slices.Sorted(maps.Keys(keys))
	return keyed{k8s.Name(o), append([]string{}, sorted[:min(len(sorted), 100)]...)}
}

func amounts(v any) map[string]string {
	out := map[string]string{}
	for key, value := range k8s.Map(v) {
		out[key] = k8s.String(value)
	}
	return out
}
