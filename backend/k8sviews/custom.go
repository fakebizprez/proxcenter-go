package k8sviews

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sobjects"
)

type counted struct {
	k8sobjects.Defined
	Count *int64 `json:"count"` // nil when it cannot be read
}

// counts are the numbers of objects of a cluster, by namespace.
type counts struct {
	mu  sync.Mutex
	all map[string][]*int64
}

// customKinds shows the custom kinds of a cluster with how many objects each has,
// in one namespace or everywhere.
func customKinds(c *api.Call) error {
	cl, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	namespace := c.R.URL.Query().Get("namespace")
	if namespace != "" && !k8s.ValidNamespace(namespace) {
		return bad("invalid namespace")
	}
	defined, err := k8sobjects.Custom(c.Context(), c.Kit, cl)
	if err != nil {
		status := http.StatusBadGateway
		if k8s.Code(err) == k8s.Forbidden {
			status = http.StatusForbidden
		}
		return api.Refuse(status, k8s.Code(err))
	}
	memo := api.Shared(c.Kit, func() *k8s.Memo[*counts] { return &k8s.Memo[*counts]{} })
	kept, err := memo.Get(cl, time.Minute, func() (*counts, error) { return &counts{all: map[string][]*int64{}}, nil })
	if err != nil {
		return err
	}
	kept.mu.Lock()
	numbers := kept.all[namespace]
	kept.mu.Unlock()
	if len(numbers) != len(defined.Kinds) {
		numbers = countObjects(c.Context(), client, defined.Kinds, namespace)
		if c.Context().Err() == nil {
			kept.mu.Lock()
			kept.all[namespace] = numbers
			kept.mu.Unlock()
		}
	}
	out := make([]counted, len(numbers))
	for i, kind := range defined.Kinds {
		out[i] = counted{kind, numbers[i]}
	}
	return c.JSON(http.StatusOK, map[string]any{"crds": out, "truncated": defined.Truncated})
}

// countObjects asks for one object of each kind: the cluster says how many more
// there are.
func countObjects(ctx context.Context, client *k8s.Client, kinds []k8sobjects.Defined, namespace string) []*int64 {
	out := make([]*int64, len(kinds))
	k8sfind.Each(len(kinds), 10, func(i int) {
		k := kinds[i]
		at := k8s.Path("/apis", k.Group, k.Version, k.Plural)
		if k.Scope == "namespaced" && namespace != "" {
			at = k8s.Path("/apis", k.Group, k.Version, "namespaces", namespace, k.Plural)
		}
		if l, err := client.List(ctx, at, first(1)); err == nil {
			n := int64(len(l.Items)) + max(l.Remaining, 0)
			out[i] = &n
		}
	})
	return out
}
