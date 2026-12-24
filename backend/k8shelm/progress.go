package k8shelm

import (
	"cmp"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const instanceLabel = "app.kubernetes.io/instance"

// made has the names of the objects a manifest makes in the namespace of its
// release.
type made struct {
	objects, claims, services, workloads map[string]bool
	templates                            []string // "<claim>-<StatefulSet>-", the start of the claims it makes
}

var workloadKinds = []string{"Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob"}

func madeBy(manifest, namespace string) made {
	m := made{map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, nil}
	// One document that cannot be read does not hide the others.
	for text := range strings.SplitSeq("\n"+manifest, "\n---") {
		docs, _ := k8s.ParseYAML(text)
		for _, o := range docs {
			name := k8s.Name(o)
			if name == "" || k8s.At(o, "metadata", "namespace") != nil && k8s.Namespace(o) != namespace {
				continue
			}
			m.objects[name] = true
			kind := k8s.Text(o, "kind")
			if slices.Contains(workloadKinds, kind) {
				m.workloads[name] = true
			}
			switch kind {
			case "PersistentVolumeClaim":
				m.claims[name] = true
			case "Service":
				m.services[name] = true
			case "StatefulSet":
				for _, t := range k8s.Items(o, "spec", "volumeClaimTemplates") {
					if k8s.Name(t) != "" {
						m.templates = append(m.templates, k8s.Name(t)+"-"+name+"-")
					}
				}
			}
		}
	}
	return m
}

var digits = regexp.MustCompile(`^\d+$`)

func (m made) claim(o any, release string) bool {
	name := k8s.Name(o)
	return labelled(o, release) || m.claims[name] || slices.ContainsFunc(m.templates, func(start string) bool {
		rest, ok := strings.CutPrefix(name, start)
		return ok && digits.MatchString(rest)
	})
}

func labelled(o any, release string) bool {
	return k8s.Text(o, "metadata", "labels", instanceLabel) == release
}

// pod reports whether a pod belongs to a release: its label says so, or it has
// none and is named after a workload of the release.
func (m made) pod(o any, release string) bool {
	if k8s.At(o, "metadata", "labels", instanceLabel) != nil {
		return labelled(o, release)
	}
	for name := range m.workloads {
		if strings.HasPrefix(k8s.Name(o), name+"-") {
			return true
		}
	}
	return false
}

type podRow struct {
	Name   string  `json:"name"`
	Phase  string  `json:"phase"`
	Ready  int     `json:"ready"`
	Total  int     `json:"total"`
	Reason *string `json:"reason"`
}

type volumeRow struct {
	Name  string  `json:"name"`
	Size  *string `json:"size"`
	Class *string `json:"storageClass"`
	Phase string  `json:"phase"`
}

type eventRow struct {
	Time    *string `json:"time"`
	Type    string  `json:"type"`
	Reason  string  `json:"reason"`
	Message string  `json:"message"`
}

func textOrNil(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func podOf(o any) podRow {
	statuses := k8s.Items(o, "status", "containerStatuses")
	p := podRow{Name: k8s.Name(o), Phase: cmp.Or(k8s.String(o, "status", "phase"), "Pending"), Total: max(len(statuses), len(k8s.Items(o, "spec", "containers")))}
	reason, waits := "", false
	for _, s := range statuses {
		if k8s.True(s, "ready") {
			p.Ready++
		} else if !waits {
			waits = true
			if reason = k8s.Text(s, "state", "waiting", "reason"); k8s.At(s, "state", "waiting", "reason") == nil {
				reason = k8s.Text(s, "state", "terminated", "reason")
			}
		}
	}
	if len(statuses) == 0 {
		for _, c := range k8s.Items(o, "status", "conditions") {
			if k8s.Text(c, "type") == "PodScheduled" {
				if k8s.Text(c, "status") == "False" {
					reason = k8s.Text(c, "reason")
				}
				break
			}
		}
	}
	p.Reason = textOrNil(reason)
	return p
}

func eventOf(o any) eventRow {
	e := eventRow{Type: "Normal", Reason: k8s.String(o, "reason"), Message: k8s.String(o, "message")}
	if k8s.Text(o, "type") == "Warning" {
		e.Type = "Warning"
	}
	if short := k8s.Cut(e.Message, 500); short != e.Message {
		e.Message = short + "…"
	}
	for _, v := range []string{k8s.Text(o, "lastTimestamp"), k8s.Text(o, "eventTime"), k8s.Text(o, "series", "lastObservedTime"), k8s.Text(o, "firstTimestamp"), k8s.Text(o, "metadata", "creationTimestamp")} {
		if at, err := time.Parse(time.RFC3339Nano, v); err == nil {
			text := at.UTC().Format("2006-01-02T15:04:05.000Z")
			e.Time = &text
			break
		}
	}
	return e
}

// progress shows how a release that is being deployed gets on. Each part is read
// on its own, and one the cluster refuses is empty and named in unread. A release
// that is not written yet shows nothing.
func progress(c *api.Call) error {
	t, err := open(c)
	if err != nil {
		return err
	}
	kinds := []string{"pods", "persistentvolumeclaims", "events"}
	lists, failed := make([]k8s.List, 3), make([]error, 4)
	var release k8s.Object
	k8sfind.Each(4, 4, func(i int) {
		if i == 3 {
			release, failed[3] = newest(c.Context(), t.client, t.namespace, t.name)
			return
		}
		lists[i], failed[i] = t.client.List(c.Context(), k8s.Path("/api/v1", "namespaces", t.namespace, kinds[i]), map[string][]string{"limit": {"500"}})
	})
	if failed[0] != nil && failed[1] != nil && failed[2] != nil {
		return api.Refuse(http.StatusBadGateway, k8s.Unreachable)
	}
	unread := []string{}
	for i, part := range []string{"pods", "volumes", "events", "manifest"} {
		if failed[i] != nil && (i < 3 || !k8s.IsNotFound(failed[i])) {
			unread = append(unread, part)
		}
	}
	names := madeBy(k8s.String(release, "manifest"), t.namespace)
	pods, volumes, events := []podRow{}, []volumeRow{}, []eventRow{}
	for _, o := range lists[0].Items {
		if names.pod(o, t.name) {
			pods = append(pods, podOf(o))
			names.objects[k8s.Name(o)] = true
		}
	}
	for _, o := range lists[1].Items {
		if names.claim(o, t.name) {
			size := k8s.At(o, "status", "capacity", "storage")
			if size == nil {
				size = k8s.At(o, "spec", "resources", "requests", "storage")
			}
			volumes = append(volumes, volumeRow{k8s.Name(o), textOrNil(k8s.Text(size)), textOrNil(k8s.Text(o, "spec", "storageClassName")), cmp.Or(k8s.String(o, "status", "phase"), "Pending")})
			names.objects[k8s.Name(o)] = true
		}
	}
	for _, o := range lists[2].Items {
		of := k8s.Map(o, "involvedObject")
		name := k8s.Text(of, "name")
		if ns, ok := of["namespace"]; name == "" || ok && ns != t.namespace {
			continue
		}
		if names.objects[name] || name == t.name || strings.HasPrefix(name, t.name+"-") {
			events = append(events, eventOf(o))
		}
	}
	slices.SortFunc(pods, func(a, b podRow) int { return loose.Compare(a.Name, b.Name) })
	slices.SortFunc(volumes, func(a, b volumeRow) int { return loose.Compare(a.Name, b.Name) })
	at := func(e eventRow) string {
		if e.Time == nil {
			return ""
		}
		return *e.Time
	}
	slices.SortStableFunc(events, func(a, b eventRow) int { return strings.Compare(at(b), at(a)) })
	return c.JSON(http.StatusOK, map[string]any{"pods": pods, "volumes": volumes, "events": events[:min(len(events), 8)], "unread": unread})
}

type diskRow struct {
	Claim   string `json:"claim"`
	Size    string `json:"size"`
	Storage string `json:"storage"`
	Volume  string `json:"volume"`
	Zone    string `json:"zone"`
}

type addressRow struct {
	Service string  `json:"service"`
	IP      *string `json:"ip"`
	Ports   string  `json:"ports"`
}

// onProxmox shows the disks a release has on Proxmox and the addresses of its load
// balancers.
func onProxmox(c *api.Call) error {
	t, err := open(c)
	if err != nil {
		return err
	}
	bricks, err := k8sinfra.Bricks(c.Context(), c.DB, &t.cl.Row)
	if err != nil {
		return err
	}
	var (
		claims, services k8s.List
		release          k8s.Object
		detected         *k8sinfra.Detection
		limit            = map[string][]string{"limit": {"500"}}
	)
	err = k8sfind.All(
		func() (err error) {
			claims, err = t.client.List(c.Context(), k8s.Path("/api/v1", "namespaces", t.namespace, "persistentvolumeclaims"), limit)
			return err
		},
		func() (err error) {
			services, err = t.client.List(c.Context(), k8s.Path("/api/v1", "namespaces", t.namespace, "services"), limit)
			return err
		},
		func() error { release, _ = newest(c.Context(), t.client, t.namespace, t.name); return nil }, // without it, labels decide
		func() (err error) { detected, err = k8sinfra.Detect(c.Context(), t.client, bricks); return err },
	)
	if err != nil {
		return api.Refuse(http.StatusBadGateway, k8s.Unreachable)
	}
	names := madeBy(k8s.String(release, "manifest"), t.namespace)
	disks, addresses := []diskRow{}, []addressRow{}
	for _, o := range claims.Items {
		i := slices.IndexFunc(detected.Volumes, func(v k8sinfra.Volume) bool { return v.Namespace == t.namespace && v.Claim == k8s.Name(o) })
		if i >= 0 && names.claim(o, t.name) {
			v := detected.Volumes[i]
			disks = append(disks, diskRow{v.Claim, v.Size, v.Storage, v.Volume, v.Zone})
		}
	}
	for _, o := range services.Items {
		if k8s.Text(o, "spec", "type") != "LoadBalancer" || !labelled(o, t.name) && !names.services[k8s.Name(o)] {
			continue
		}
		var ports []string
		for _, p := range k8s.Items(o, "spec", "ports") {
			ports = append(ports, k8s.String(p, "port")+"/"+cmp.Or(k8s.String(p, "protocol"), "TCP"))
		}
		row := addressRow{Service: k8s.Name(o), Ports: strings.Join(ports, ", ")}
		if given := k8s.Items(o, "status", "loadBalancer", "ingress"); len(given) > 0 {
			row.IP = textOrNil(cmp.Or(k8s.Text(given[0], "ip"), k8s.Text(given[0], "hostname")))
		}
		addresses = append(addresses, row)
	}
	return c.JSON(http.StatusOK, map[string]any{"volumes": disks, "addresses": addresses, "csi": detected.CSI, "metallb": detected.MetalLB, "defaultStorageClass": detected.DefaultClass})
}
