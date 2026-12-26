package databases

import (
	"context"
	"math"
	"net/url"
	"strconv"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sruns"
)

// seen is what a cluster says about a database.
type seen struct {
	uid, database      string
	phase              string
	serving            int
	logFails           time.Time // since when the log does not reach the bucket
	from, last, failed time.Time // the first moment one can go back to, and the last backups
	disk               int       // percent, or -1 when nobody could measure it
}

// sight is a look at all databases of a cluster.
type sight struct {
	at  time.Time
	err error
	all map[string]*seen // by namespace and name
}

// sights keeps the last look at each cluster, so that many who look ask it once.
type sights struct{ of k8s.Memo[*sight] }

const (
	lasts    = 15 * time.Second // how old a look may be
	patience = 10 * time.Second // for a cluster that does not answer
)

// look returns what a cluster says about its databases, from after the time since.
func look(ctx context.Context, k *api.Kit, cluster string, since time.Time) (*sight, error) {
	cl, err := k8s.Find(ctx, k, authz.DefaultTenant, cluster)
	if err == k8s.ErrNoCluster {
		return &sight{err: err}, nil
	}
	if err != nil {
		return nil, err
	}
	keep := lasts
	if !since.IsZero() {
		keep = min(keep, max(0, time.Since(since)-time.Millisecond)) // a column has no more digits
	}
	return api.Shared(k, func() *sights { return &sights{} }).of.Get(cl, keep, func() (*sight, error) {
		// Whoever leaves early must not spoil it for those who wait.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), patience)
		defer cancel()
		s := &sight{at: time.Now()}
		client, err := cl.Client()
		if err == nil {
			s.all, err = see(ctx, client)
		}
		if s.err = err; err != nil {
			k.Log.Warn("cannot look at the databases of a cluster", "cluster", cluster, "error", err)
		}
		return s, nil
	})
}

func see(ctx context.Context, client *k8s.Client) (map[string]*seen, error) {
	ours := url.Values{"labelSelector": {k8s.ManagedBy + "=proxcenter"}}
	clusters, err := client.All(ctx, "/apis/postgresql.cnpg.io/v1/clusters", ours)
	if err != nil {
		return nil, err
	}
	stores, err := client.All(ctx, "/apis/barmancloud.cnpg.io/v1/objectstores", ours)
	if err != nil {
		return nil, err
	}
	of := map[string]any{}
	for _, o := range stores.Items {
		of[nameOf(o)] = o
	}
	out := map[string]*seen{}
	for _, o := range clusters.Items {
		out[nameOf(o)] = seenIn(o, of[nameOf(o)])
	}
	disks(ctx, client, out)
	return out, nil
}

// seenIn reads a Cluster, and from its ObjectStore how far one can go back.
func seenIn(o, store any) *seen {
	s := &seen{uid: uidOf(o), database: k8s.Text(o, "metadata", "labels", label), phase: k8s.Text(o, "status", "phase"), serving: int(k8s.Int(o, "status", "readyInstances")), disk: -1}
	for _, c := range k8s.Items(o, "status", "conditions") {
		if k8s.Text(c, "type") == "ContinuousArchiving" && k8s.Text(c, "status") == "False" {
			if s.logFails = timeOf(c, "lastTransitionTime"); s.logFails.IsZero() {
				s.logFails = time.Now()
			}
		}
	}
	w := k8s.At(store, "status", "serverRecoveryWindow", k8s.Name(store))
	s.from, s.last, s.failed = timeOf(w, "firstRecoverabilityPoint"), timeOf(w, "lastSuccessfulBackupTime"), timeOf(w, "lastFailedBackupTime")
	return s
}

func nameOf(o any) string { return k8s.Namespace(o) + "/" + k8s.Name(o) }

func timeOf(o any, path ...string) time.Time {
	t, _ := time.Parse(time.RFC3339, k8s.Text(o, path...))
	return t.UTC()
}

// disks asks the nodes how full the disks of the databases are, and keeps the fullest
// one of each. A node that does not say leaves a gap.
func disks(ctx context.Context, client *k8s.Client, all map[string]*seen) {
	pods, err := client.All(ctx, "/api/v1/pods", url.Values{"labelSelector": {label}})
	if err != nil {
		return
	}
	of, nodes := map[string]*seen{}, map[string]bool{}
	for _, p := range pods.Items {
		if s, node := all[k8s.Namespace(p)+"/"+k8s.Text(p, "metadata", "labels", member)], k8s.Text(p, "spec", "nodeName"); s != nil && node != "" {
			of[nameOf(p)], nodes[node] = s, true
		}
	}
	for node := range nodes {
		o, err := client.Get(ctx, k8s.Path("/api/v1/nodes", node, "proxy", "stats", "summary"))
		if err != nil {
			continue
		}
		for _, p := range k8s.Items(o, "pods") {
			s := of[k8s.Text(p, "podRef", "namespace")+"/"+k8s.Text(p, "podRef", "name")]
			if s == nil {
				continue
			}
			for _, v := range k8s.Items(p, "volume") {
				if k8s.Text(v, "pvcRef", "name") == "" {
					continue
				}
				used, err := strconv.ParseFloat(k8s.String(v, "usedBytes"), 64)
				size, err2 := strconv.ParseFloat(k8s.String(v, "capacityBytes"), 64)
				if err == nil && err2 == nil && size > 0 {
					s.disk = max(s.disk, min(100, int(math.Round(used/size*100))))
				}
			}
		}
	}
}

// diskFull is the phase in which the operator does nothing more by itself.
const diskFull = "Not enough disk space"

// stateOf says how a database is. s is what its cluster says, nil when it does not
// have it, and w its last work.
func (d *database) stateOf(s *sight, w *k8sruns.View) (state, problem string, has *seen) {
	if s != nil && s.err == nil {
		has = s.all[d.Namespace+"/"+d.Object]
		if has != nil && (has.uid != d.UID || has.database != d.ID) {
			has = nil
		}
	}
	switch {
	case d.gone:
		return "deleting", "", nil
	case d.Kept != nil && w != nil && w.Status == k8sruns.Running:
		return "deleting", "", nil
	case d.Kept != nil && d.Purged != nil:
		return "failed", d.Problem, nil
	case d.Kept != nil:
		return "kept", "", nil
	case w != nil && w.Status == k8sruns.Running:
		return works[d.Work].state, "", has
	case w != nil && w.Status == k8sruns.Interrupted:
		return "failed", "The server stopped while it was at work", has
	case w != nil && w.Status != k8sruns.Done:
		return "failed", d.Problem, has
	case s == nil || s.err != nil:
		return "unknown", "It cannot be seen at the moment how the database is", nil
	case has == nil:
		return "lost", errLost.text, nil
	case d.Address == "": // it came back after another one got its address
		return "lost", errTaken.text, has
	case has.phase == diskFull:
		return "full", "The disk is full. Give the database more storage", has
	case has.serving == 0:
		return "down", "The database does not answer", has
	case has.serving < d.Instances:
		return "degraded", "The database answers, but not every instance runs", has
	}
	return "ready", "", has
}
