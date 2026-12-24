package k8sviews

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

const maxEntries = 1000

// happened is an entry of the history: an event of the cluster, a new revision of
// a workload, or something done with ProxCenter.
type happened struct {
	Source    string `json:"source"` // event, rollout or action
	UID       string `json:"uid,omitempty"`
	At        string `json:"at"`
	First     string `json:"firstAt,omitempty"`
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`

	*event
	*rollout
	*action
}

type event struct {
	Type    string `json:"type"`
	Reason  string `json:"reason"`
	Message string `json:"message"`
	Count   int64  `json:"count"`
}

type rollout struct {
	Revision int64    `json:"revision"`
	Images   []string `json:"images"`
	Before   []string `json:"previousImages"`
	Change   string   `json:"change"` // image, restart or config
}

type action struct {
	Action  string         `json:"action"`
	Status  string         `json:"status"`
	User    *string        `json:"user,omitempty"`
	Details *actionDetails `json:"details,omitempty"`
}

// actionDetails are the details people may see. The row of a refused request can
// hold all of its body, such as a kubeconfig.
type actionDetails struct {
	Replicas      *float64 `json:"replicas,omitempty"`
	Revision      *float64 `json:"revision,omitempty"`
	Unschedulable *bool    `json:"unschedulable,omitempty"`
}

var periods = map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

// history shows what happened in a cluster, the newest first. The orchestrator of
// Node also stores older events, which Go does not have yet.
func history(c *api.Call) error {
	cl, client, err := open(c, k8s.View)
	if err != nil {
		return err
	}
	q := c.R.URL.Query()
	namespace, period := q.Get("namespace"), "24h"
	if q.Has("period") {
		period = q.Get("period")
	}
	if namespace != "" && !k8s.ValidNamespace(namespace) {
		return bad("invalid namespace")
	}
	if periods[period] == 0 {
		return bad("invalid period")
	}
	until := time.Now().UTC().Truncate(time.Millisecond)
	since := until.Add(-periods[period])
	lists, failed := make([]k8s.List, 3), make([]error, 3)
	k8sfind.Each(3, 3, func(i int) {
		of := [][2]string{{"/api/v1", "events"}, {"/apis/apps/v1", "replicasets"}, {"/apis/apps/v1", "controllerrevisions"}}[i]
		path := k8s.Path(of[0], of[1])
		if namespace != "" {
			path = k8s.Path(of[0], "namespaces", namespace, of[1])
		}
		lists[i], failed[i] = client.List(c.Context(), path, first(500))
	})
	if failed[0] != nil && failed[1] != nil && failed[2] != nil {
		if k8s.Code(failed[0]) == k8s.Forbidden {
			return api.Refuse(http.StatusForbidden, k8s.Forbidden)
		}
		return api.Refuse(http.StatusBadGateway, k8s.Code(failed[0]))
	}
	actions, err := actionsOf(c, cl, since)
	if err != nil {
		return err
	}
	var all []happened
	for _, e := range lists[0].Items {
		all = append(all, eventEntry(e))
	}
	all = append(append(all, rollouts(lists[1].Items, lists[2].Items)...), actions...)
	entries, more := merge(all, namespace, since)
	const layout = "2006-01-02T15:04:05.000Z"
	return c.JSON(http.StatusOK, map[string]any{"entries": entries, "partial": errors.Join(failed...) != nil, "liveUnavailable": false, "storedUnavailable": true,
		"truncated": more || len(actions) >= maxEntries, "retentionDays": nil, "since": since.Format(layout), "until": until.Format(layout)})
}

// merge sorts the entries of a namespace, or of all, since a moment.
func merge(all []happened, namespace string, since time.Time) (entries []happened, more bool) {
	from := since.Format("2006-01-02T15:04:05Z")
	all = slices.DeleteFunc(all, func(h happened) bool { return h.At < from || namespace != "" && h.Namespace != namespace })
	slices.SortStableFunc(all, func(a, b happened) int { return strings.Compare(b.At, a.At) })
	n := min(len(all), maxEntries)
	return append([]happened{}, all[:n]...), len(all) > n
}

func eventEntry(e any) happened {
	of := k8s.At(e, "involvedObject")
	h := happened{Source: "event", UID: k8s.Text(e, "metadata", "uid"), Kind: strings.ToLower(k8s.Text(of, "kind")), Name: k8s.Text(of, "name"),
		Namespace: cmp.Or(k8s.Text(of, "namespace"), k8s.Namespace(e)),
		At:        cmp.Or(k8s.Time(k8s.At(e, "lastTimestamp")), k8s.Time(k8s.At(e, "eventTime")), k8s.Time(k8s.At(e, "metadata", "creationTimestamp"))),
		event:     &event{k8s.Text(e, "type"), k8s.Text(e, "reason"), k8s.Cut(k8s.Text(e, "message"), 2000), 1}}
	if first := cmp.Or(k8s.Time(k8s.At(e, "firstTimestamp")), k8s.Time(k8s.At(e, "eventTime"))); first < h.At {
		h.First = first
	}
	if _, ok := k8s.At(e, "count").(json.Number); ok {
		h.Count = k8s.Int(e, "count")
	}
	return h
}

// set is a revision of a workload: a ReplicaSet or a ControllerRevision.
type set struct {
	kind, uid, name, namespace string
	number                     int64
	at                         string
	template                   any
}

func setOf(o, template any, number int64, at string) set {
	owners := k8s.Items(o, "metadata", "ownerReferences")
	i := max(0, slices.IndexFunc(owners, func(r any) bool { return k8s.True(r, "controller") }))
	if len(owners) == 0 {
		return set{}
	}
	return set{strings.ToLower(k8s.Text(owners[i], "kind")), k8s.Text(owners[i], "uid"), k8s.Text(owners[i], "name"), k8s.Namespace(o), number, at, template}
}

// rollouts returns an entry for every revision of a workload but the first, which
// only says that the workload was made.
func rollouts(replicaSets, controllerRevisions []any) []happened {
	var order []string
	byOwner := map[string][]set{}
	add := func(s set) {
		if byOwner[s.uid] == nil {
			order = append(order, s.uid)
		}
		byOwner[s.uid] = append(byOwner[s.uid], s)
	}
	for _, o := range replicaSets {
		n, ok := revisionOf(o)
		if s := setOf(o, k8s.At(o, "spec", "template"), int64(n), revisionTime(o)); ok && s.kind == "deployment" {
			add(s)
		}
	}
	for _, o := range controllerRevisions {
		s := setOf(o, k8s.At(o, "data", "spec", "template"), k8s.Int(o, "revision"), k8s.Time(k8s.At(o, "metadata", "creationTimestamp")))
		if s.kind == "statefulset" || s.kind == "daemonset" {
			add(s)
		}
	}
	var out []happened
	for _, uid := range order {
		sets := byOwner[uid]
		slices.SortStableFunc(sets, func(a, b set) int { return cmp.Compare(a.number, b.number) })
		for i, s := range sets[1:] {
			before := sets[i]
			out = append(out, happened{Source: "rollout", At: s.at, Kind: s.kind, Namespace: s.namespace, Name: s.name,
				rollout: &rollout{s.number, imagesOf(s.template), imagesOf(before.template), changed(before.template, s.template)}})
		}
	}
	return out
}

// revisionTime is when a revision started. A rollback takes the old ReplicaSet
// again, so then it is when that was last written.
func revisionTime(o any) string {
	made := k8s.Time(k8s.At(o, "metadata", "creationTimestamp"))
	if k8s.Text(o, "metadata", "annotations", revisionNote+"-history") == "" {
		return made
	}
	last := ""
	for _, f := range k8s.Items(o, "metadata", "managedFields") {
		last = max(last, k8s.Time(k8s.At(f, "time")))
	}
	return cmp.Or(last, made)
}

const restartNote = "kubectl.kubernetes.io/restartedAt"

// changed says what is new in a pod template: an image, only the note of a
// restart, or something else.
func changed(before, after any) string {
	if !slices.Equal(imagesOf(before), imagesOf(after)) {
		return "image"
	}
	note := func(t any) string { return k8s.Text(t, "metadata", "annotations", restartNote) }
	if note(before) != note(after) && comparable(before) == comparable(after) {
		return "restart"
	}
	return "config"
}

// templateText is a pod template without what is new in every revision.
func comparable(template any) string {
	t := k8s.Clone(k8s.Map(template))
	delete(k8s.Map(t, "metadata", "labels"), "pod-template-hash")
	if notes := k8s.Map(t, "metadata", "annotations"); notes != nil {
		if delete(notes, restartNote); len(notes) == 0 {
			delete(k8s.Map(t, "metadata"), "annotations")
		}
	}
	raw, _ := json.Marshal(t)
	return string(raw)
}

// actionsOf returns what was changed in the cluster with ProxCenter. Who did it is
// for those who may read the audit log.
func actionsOf(c *api.Call, cl *k8s.Cluster, since time.Time) ([]happened, error) {
	var refusal *api.Refusal
	err := c.CanGlobally("admin.audit")
	if err != nil && !errors.As(err, &refusal) {
		return nil, err
	}
	names := err == nil
	rows, err := c.DB.Query(c.Context(), `SELECT timestamp, action, status, COALESCE(resource_type, ''), COALESCE(resource_id, ''), COALESCE(resource_name, ''), user_email, details
		FROM audit_logs WHERE tenant_id = $1 AND category = 'k8s' AND action = ANY ($2) AND timestamp >= $3 AND (resource_id = $4 OR starts_with(resource_id, $4 || '/'))
		ORDER BY timestamp DESC LIMIT $5`, cl.Tenant, []string{"create", "update", "delete", "cordon", "drain", "restart", "scale", "rollback"}, since, cl.ID, maxEntries)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (happened, error) {
		var (
			at             time.Time
			kind, id, name string
			a              action
			details        []byte
		)
		if err := row.Scan(&at, &a.Action, &a.Status, &kind, &id, &name, &a.User, &details); err != nil {
			return happened{}, err
		}
		if !names {
			a.User = nil
		}
		a.Details = detailsOf(details)
		h := happened{Source: "action", At: at.UTC().Format("2006-01-02T15:04:05Z"), action: &a}
		h.Kind, h.Namespace, h.Name = place(kind, id, name)
		return h, nil
	})
}

// place reads the id of a row: a cluster, <cluster>/<node>,
// <cluster>/<namespace>/<name> or <cluster>/<namespace>/<kind>/<name>.
func place(resourceType, id, name string) (kind, namespace, of string) {
	switch parts := strings.Split(id, "/"); len(parts) {
	case 4:
		return parts[2], parts[1], parts[3]
	case 3:
		kind = strings.ToLower(strings.TrimPrefix(resourceType, "kubernetes"))
		if kind == "pullsecret" {
			kind = "secret"
		}
		return kind, parts[1], parts[2]
	case 2:
		return "node", "", parts[1]
	}
	return "cluster", "", name
}

func detailsOf(raw []byte) *actionDetails {
	var given map[string]any
	if json.Unmarshal(raw, &given) != nil || given == nil {
		return nil
	}
	number := func(key string) *float64 {
		if n, ok := given[key].(float64); ok {
			return &n
		}
		return nil
	}
	out := &actionDetails{Replicas: number("replicas"), Revision: number("revision")}
	if on, ok := given["unschedulable"].(bool); ok {
		out.Unschedulable = &on
	}
	return out
}
