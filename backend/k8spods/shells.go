package k8spods

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const (
	maxPods   = 500
	maxImages = 5000
)

// shells remembers which images have a shell. An image does not change.
type shells struct {
	mu    sync.Mutex
	known map[image]string // sh, bash or none
}

type image struct{ cluster, id string }

func (s *shells) of(i image) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.known[i]
}

func (s *shells) keep(i image, shell string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.known == nil || len(s.known) >= maxImages {
		s.known = map[image]string{}
	}
	s.known[i] = shell
}

// ask tells which containers of some pods have a shell, so that a page offers a
// terminal only where one opens. It leaves out what it cannot tell.
func (s *shells) ask(c *api.Call) error {
	scope, err := k8s.ScopeOf(c, k8s.Exec, c.Param("id"))
	if err != nil {
		return err
	}
	invalid := api.Refuse(http.StatusBadRequest, "invalid_request")
	body := k8s.Body(c)
	pods, ok := body["pods"].([]any)
	if !ok || len(pods) > maxPods {
		return invalid
	}
	var order []string
	wanted := map[string]map[string]bool{}
	for _, p := range pods {
		namespace, _ := k8s.At(p, "namespace").(string)
		pod, _ := k8s.At(p, "pod").(string)
		if !(target{namespace, pod, "probe"}).valid() {
			return invalid
		}
		if wanted[namespace] == nil {
			wanted[namespace], order = map[string]bool{}, append(order, namespace)
		}
		wanted[namespace][pod] = true
	}
	out := map[string]string{}
	for _, namespace := range order {
		cl, err := enter(c, scope, namespace)
		var no *api.Refusal
		if errors.As(err, &no) {
			continue
		}
		if err != nil {
			return err
		}
		s.look(c.Context(), cl, namespace, wanted[namespace], out)
	}
	return c.JSON(http.StatusOK, map[string]any{"shells": out})
}

// look adds the shells of the running containers of some pods to out.
func (s *shells) look(ctx context.Context, cl *k8s.Cluster, namespace string, pods map[string]bool, out map[string]string) {
	client, err := cl.Client()
	if err != nil {
		return
	}
	defer client.Close()
	list, err := client.List(ctx, k8s.Path("/api/v1/namespaces", namespace, "pods"), nil)
	if err != nil {
		return
	}
	images := map[target]image{}
	first := map[image]target{}
	for _, p := range list.Items {
		if !pods[k8s.Name(p)] {
			continue
		}
		for _, state := range k8s.Items(p, "status", "containerStatuses") {
			t, i := target{namespace, k8s.Name(p), k8s.Text(state, "name")}, image{cl.ID, k8s.Text(state, "imageID")}
			if k8s.Map(state, "state", "running") == nil || i.id == "" || !t.valid() {
				continue
			}
			images[t] = i
			if _, ok := first[i]; !ok && s.of(i) == "" {
				first[i] = t
			}
		}
	}
	slots := make(chan struct{}, 4)
	var all sync.WaitGroup
	for i, t := range first {
		slots <- struct{}{}
		all.Go(func() {
			defer func() { <-slots }()
			if shell := probe(ctx, client, t); shell != "" {
				s.keep(i, shell)
			}
		})
	}
	all.Wait()
	for t, i := range images {
		if shell := s.of(i); shell != "" {
			out[t.Namespace+"/"+t.Pod+"/"+t.Container] = shell
		}
	}
}

// probe returns the shell of a container, "none", or "" when it cannot tell.
func probe(ctx context.Context, cl *k8s.Client, t target) string {
	for _, shell := range []string{"sh", "bash"} {
		r := run(ctx, cl, t, []string{shell, "-c", "exit 0"}, 1024, 8*time.Second)
		if r.code == 0 {
			return shell
		}
		if !r.missing() && !strings.Contains(strings.ToLower(r.failure), "exec format error") {
			return ""
		}
	}
	return "none"
}
