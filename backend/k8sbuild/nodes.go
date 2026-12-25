package k8sbuild

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

const nodesPath = "/api/v1/nodes"

// kube returns the client of a cluster that is in ProxCenter.
func (s *site) kube() (*k8s.Client, error) {
	cl, err := k8s.Load(s.Call, s.cluster)
	if err != nil {
		return nil, err
	}
	return cl.Client()
}

// cordon keeps new pods from a node, or lets them come again. It returns whether
// that was so before.
func (s *site) cordon(client *k8s.Client, node string, on bool) (was bool, err error) {
	at := k8s.Path(nodesPath, node)
	n, err := client.Get(s.Context(), at)
	if err != nil {
		return false, err
	}
	if was = k8s.True(n, "spec", "unschedulable"); was == on {
		return was, nil
	}
	_, err = client.Send(s.Through(), http.MethodPatch, at, k8s.Object{"spec": k8s.Object{"unschedulable": on}}, k8s.StrategicPatch)
	return was, err
}

// drain moves the pods off a node: it evicts them, which waits for what disruption
// budgets allow. Pods of DaemonSets stay. One that nothing would start again stops
// the drain, because it would be lost.
func (s *site) drain(client *k8s.Client, node string) error {
	pods := func() (leaving, lost []any, err error) {
		all, err := client.All(s.Context(), "/api/v1/pods", url.Values{"fieldSelector": {"spec.nodeName=" + node}})
		if err != nil {
			return nil, nil, err
		}
		for _, p := range all.Items {
			owner := ""
			for _, o := range k8s.Items(p, "metadata", "ownerReferences") {
				if k8s.True(o, "controller") {
					owner = k8s.Text(o, "kind")
				}
			}
			phase := k8s.Text(p, "status", "phase")
			switch {
			case k8s.Text(p, "spec", "nodeName") != node, owner == "DaemonSet", k8s.Text(p, "metadata", "annotations", "kubernetes.io/config.mirror") != "":
			case phase == "Succeeded" || phase == "Failed":
			case owner == "":
				lost = append(lost, p)
			default:
				leaving = append(leaving, p)
			}
		}
		return leaving, lost, nil
	}
	called := func(all []any) string {
		var names []string
		for _, p := range all {
			names = append(names, k8s.Namespace(p)+"/"+k8s.Name(p))
		}
		slices.Sort(names)
		if len(names) > 5 {
			names = append(names[:5], fmt.Sprintf("%d more", len(names)-5))
		}
		return strings.Join(names, ", ")
	}
	_, lost, err := pods()
	if err != nil {
		return err
	}
	if len(lost) > 0 {
		return fmt.Errorf("nothing would start these pods again elsewhere: %s. Delete them, then continue", called(lost))
	}
	var left []any
	last := ""
	err = s.Until(10*time.Minute, s.net.Pause, "not every pod left "+node, func() (bool, error) {
		if left, _, err = pods(); err != nil {
			return false, err
		}
		if now := called(left); now != last && now != "" {
			s.Say("Waiting for %s to leave %s.", now, node)
			last = now
		}
		for _, p := range left {
			if k8s.Text(p, "metadata", "deletionTimestamp") != "" {
				continue
			}
			body := k8s.Object{"apiVersion": "policy/v1", "kind": "Eviction", "metadata": k8s.Object{"name": k8s.Name(p), "namespace": k8s.Namespace(p)}}
			_, err := client.Send(s.Through(), http.MethodPost, k8s.Path("/api/v1/namespaces", k8s.Namespace(p), "pods", k8s.Name(p), "eviction"), body, "")
			refused, is := errors.AsType[*k8s.Error](err)
			if err != nil && !k8s.IsNotFound(err) && !(is && refused.Status == http.StatusTooManyRequests) { // a budget allows it later
				return false, err
			}
		}
		return len(left) == 0, nil
	})
	if err != nil && len(left) > 0 && s.Check() == nil {
		return fmt.Errorf("%w: %s. A disruption budget may hold them", err, called(left))
	}
	return err
}
