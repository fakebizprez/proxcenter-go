package k8sbuild

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
	"github.com/fakebizprez/proxcenter-go/backend/outside"
)

// nodeVersion is what a node runs.
type nodeVersion struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Version string `json:"version"`
	Ready   bool   `json:"ready"`
	Kept    bool   `json:"cordoned"`
}

// lagging returns the oldest version of the nodes of a cluster.
func (b *built) lagging(c *api.Call) (oldest string, nodes []nodeVersion, err error) {
	client, err := b.Client()
	if err != nil {
		return "", nil, err
	}
	all, err := client.List(c.Context(), nodesPath, map[string][]string{"limit": {"500"}})
	if err != nil {
		return "", nil, err
	}
	nodes = []nodeVersion{}
	for _, m := range b.machines {
		i := slices.IndexFunc(all.Items, func(n any) bool { return k8s.Name(n) == m.Name })
		if i < 0 {
			nodes = append(nodes, nodeVersion{Name: m.Name, Role: m.Role})
			continue
		}
		n := nodeVersion{m.Name, m.Role, k8s.Text(all.Items[i], "status", "nodeInfo", "kubeletVersion"), nodeReady(all.Items[i]), k8s.True(all.Items[i], "spec", "unschedulable")}
		nodes = append(nodes, n)
		v, ok := parseVersion(n.Version)
		if was, _ := parseVersion(oldest); ok && (oldest == "" || v.compare(was) < 0) {
			oldest = n.Version
		}
	}
	return oldest, nodes, nil
}

// refusal says why a cluster cannot go from one version to another, or "".
func refusal(from, to string) string {
	have, ok := parseVersion(from)
	if !ok {
		return "unknown_current"
	}
	want, ok := parseVersion(to)
	switch {
	case !ok:
		return "format"
	case want.compare(have) <= 0:
		return "not_newer"
	case want.minor > have.minor+1:
		return "skips_minor"
	}
	return ""
}

func showUpgrade(c *api.Call) error {
	b, err := find(c, k8s.View)
	if err == errNotBuilt {
		return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"built": false, "nodes": []nodeVersion{}, "versions": []string{}}})
	}
	if err != nil {
		return err
	}
	oldest, nodes, err := b.lagging(c)
	if err != nil {
		return k8s.Refuse(err)
	}
	run, err := Working(c, b.ID)
	if err != nil {
		return err
	}
	out := map[string]any{"built": true, "current": oldest, "nodes": nodes, "versions": []string{}, "runId": run, "canUpgrade": k8s.Can(c, k8s.Manage, b.ID) == nil && provisions(c, b.layout.Connection) == nil}
	all, err := versions(c.Context(), outside.Of(c.Kit))
	if err != nil {
		out["versionsError"] = "releases_unreachable"
	} else {
		out["stable"] = all.Stable
		out["versions"] = slices.DeleteFunc(all.All, func(v string) bool { return refusal(oldest, v) != "" })
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

type upgradePlan struct {
	From, To, Sum string
}

func upgrade(c *api.Call) error {
	b, err := find(c, k8s.Manage)
	if err != nil {
		return err
	}
	if err := provisions(c, b.layout.Connection); err != nil {
		return err
	}
	var in struct {
		Version string `json:"version"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	oldest, nodes, err := b.lagging(c)
	if err != nil {
		return k8s.Refuse(err)
	}
	if why := refusal(oldest, in.Version); why != "" {
		return refuse(http.StatusBadRequest, "version_refused", map[string]any{"reason": why, "current": oldest})
	}
	for _, n := range nodes {
		if !n.Ready {
			return refuse(http.StatusConflict, "node_not_ready", map[string]any{"node": n.Name})
		}
	}
	sum, err := checksum(c.Context(), outside.Of(c.Kit), in.Version)
	if err != nil {
		return err
	}
	steps := []k8sruns.Step{{Key: "snapshot", Title: "Take a snapshot of etcd"}}
	for _, m := range b.machines { // servers first
		steps = append(steps, k8sruns.Step{Key: "node:" + m.Name, Title: "Upgrade " + m.Name})
	}
	steps = append(steps, k8sruns.Step{Key: "note", Title: "Note the new version"})
	return b.start(c, k8sruns.New{Kind: "upgrade", Title: "Upgrade to " + in.Version, Plan: upgradePlan{oldest, in.Version, sum}, Steps: steps}, "upgrade", map[string]any{"from": oldest, "to": in.Version}, nil)
}

func doUpgrade(r *k8sruns.Run, step string) error {
	s, err := changing(r)
	if err != nil {
		return err
	}
	var p upgradePlan
	if err := r.Plan(&p); err != nil {
		return err
	}
	switch name, isNode := strings.CutPrefix(step, "node:"); {
	case isNode:
		m := s.named(name)
		if m == nil {
			return fmt.Errorf("%s is not a machine of the cluster any more", name)
		}
		return s.upgradeOne(m, p)
	case step == "snapshot":
		return s.snapshot("pxc-before-upgrade")
	case step == "note":
		s.layout.Version, s.layout.Sum = p.To, p.Sum
		if err := s.saveLayout(); err != nil {
			return err
		}
		_, err := r.DB.Exec(r.Through(), `UPDATE kubernetes_clusters SET version = $2 WHERE id = $1`, s.cluster, p.To)
		return err
	}
	return fmt.Errorf("no step %q", step)
}

func (s *site) saveLayout() error {
	raw, err := json.Marshal(s.layout)
	if err == nil {
		_, err = s.DB.Exec(s.Through(), `UPDATE k8s_builds SET layout = $2 WHERE id = $1`, s.build, raw)
	}
	return err
}

// upgradeOne brings one node to a version. When it fails, the node stays cordoned
// and the run ends, so that no other node follows.
func (s *site) upgradeOne(m *machine, p upgradePlan) error {
	client, err := s.kube()
	if err != nil {
		return err
	}
	at := k8s.Path(nodesPath, m.Name)
	n, err := client.Get(s.Context(), at)
	if err != nil {
		return err
	}
	key := "cordoned:" + m.Name
	var by string
	if !s.Kept(key, &by) { // someone may keep the node free for a reason of their own
		if by = "us"; k8s.True(n, "spec", "unschedulable") {
			by = "someone"
		}
		if err := s.Keep(key, by); err != nil {
			return err
		}
	}
	if k8s.Text(n, "status", "nodeInfo", "kubeletVersion") != p.To {
		if _, err := s.cordon(client, m.Name, true); err != nil {
			return err
		}
		if len(s.machines) > 1 { // the only node has nowhere to move its pods
			if err := s.drain(client, m.Name); err != nil {
				return err
			}
		}
		err := s.on(m, func(o *onMachine) error {
			if _, err := o.do(fetch, "", releaseAt(p.To, "k3s"), p.Sum); err != nil {
				return err
			}
			_, err := o.do(restart, "", m.service())
			return err
		})
		if err != nil {
			return err
		}
		s.Say("%s starts with %s.", m.Name, p.To)
	}
	var last string
	err = s.Until(10*time.Minute, s.net.Pause, m.Name+" did not come back with "+p.To, func() (bool, error) {
		n, err := client.Get(s.Context(), at)
		if err != nil { // the API server may be the one that restarts
			last = err.Error()
			return false, nil
		}
		now := k8s.Text(n, "status", "nodeInfo", "kubeletVersion")
		last = "it has " + now
		return now == p.To && nodeReady(n), nil
	})
	if err != nil {
		if s.Check() == nil {
			return fmt.Errorf("%w: %s. It stays cordoned, and the other nodes were left alone", err, last)
		}
		return err
	}
	if by == "us" {
		if _, err := s.cordon(client, m.Name, false); err != nil {
			return err
		}
	}
	s.Say("%s is ready with %s.", m.Name, p.To)
	return nil
}
