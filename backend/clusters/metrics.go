package clusters

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// archives are what Proxmox keeps of a graph, from the finest to the longest.
// Each one ends now, and nothing in between can be asked for.
var archives = []struct {
	name        string
	depth, step int64
}{
	{"hour", 3600, 60}, {"day", 86400, 60}, {"week", 604800, 1800}, {"month", 2592000, 1800}, {"year", 31104000, 21600},
}

// span is the part of a graph that was asked for.
type span struct {
	archive   string
	custom    bool // from and to count
	from, to  int64
	truncated bool // it began before anything Proxmox keeps
}

// readSpan reads the name of an archive, or a time from and to in seconds. For
// the latter it picks the finest archive that reaches far enough back.
func readSpan(archive string, from, to any, now int64) span {
	f, fromOK := loose.Numeric(from)
	t, toOK := loose.Numeric(to)
	f, t = math.Floor(f), math.Floor(t)
	if !fromOK || !toOK || math.IsInf(f, 0) || math.IsInf(t, 0) || f <= 0 || t <= f {
		for _, a := range archives {
			if a.name == archive {
				return span{archive: archive}
			}
		}
		return span{archive: "hour"}
	}
	longest := archives[len(archives)-1]
	s := span{archive: longest.name, custom: true, from: int64(min(f, 1e15)), to: int64(min(t, 1e15))}
	if oldest := now - longest.depth; s.from < oldest {
		s.from, s.truncated = oldest, true
	}
	s.from = min(s.from, now-1)
	s.to = max(min(s.to, now), s.from+1)
	for _, a := range archives {
		// The oldest point of an archive is one step inside it.
		if a.depth-a.step >= now-s.from {
			s.archive = a.name
			break
		}
	}
	return s
}

func pointTime(p row) (float64, bool) {
	t, ok := loose.Numeric(p["time"])
	return t, ok && t > 0 && !math.IsInf(t, 0)
}

// step returns the seconds between the points, and the usual step of the archive
// when there are too few.
func step(points []row, archive string) float64 {
	var gaps []float64
	last, seen := 0.0, false
	for _, p := range points {
		t, ok := pointTime(p)
		if !ok {
			continue
		}
		if seen && t > last {
			gaps = append(gaps, t-last)
		}
		last, seen = t, true
	}
	if len(gaps) == 0 {
		for _, a := range archives {
			if a.name == archive {
				return float64(a.step)
			}
		}
		return 60
	}
	slices.Sort(gaps)
	return gaps[len(gaps)/2]
}

// cut returns the points inside the span and what it says about them.
func (s span) cut(v any) (out any, meta row) {
	points, _ := objects(v)
	if !s.custom {
		var from, to float64
		count := 0
		for _, p := range points {
			if t, ok := pointTime(p); ok {
				if count == 0 {
					from = t
				}
				to = t
				count++
			}
		}
		return v, row{"timeframe": s.archive, "stepSeconds": step(points, s.archive), "from": from, "to": to, "points": count, "truncated": false}
	}
	inside := []row{}
	for _, p := range points {
		if t, ok := pointTime(p); ok && t >= float64(s.from) && t <= float64(s.to) {
			inside = append(inside, p)
		}
	}
	measured := inside
	if len(inside) < 2 {
		measured = points
	}
	return inside, row{"timeframe": s.archive, "stepSeconds": step(measured, s.archive), "from": s.from, "to": s.to, "points": len(inside), "truncated": s.truncated}
}

// graphPath is the address of a graph, built from checked parts only.
type graphPath struct {
	path             string
	kind, node, vmid string // of a guest
}

func readGraphPath(path string) (graphPath, bool) {
	parts := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	if len(parts) != 2 && len(parts) != 4 || parts[0] != "nodes" || tenant.CheckGuestPath("qemu", parts[1], "0") != nil {
		return graphPath{}, false
	}
	out := graphPath{path: "/nodes/" + proxmox.Escape(parts[1])}
	if len(parts) == 2 {
		return out, true
	}
	kind, name := parts[2], parts[3]
	out.path += "/" + kind + "/" + proxmox.Escape(name)
	if tenant.CheckGuestPath(kind, parts[1], name) == nil {
		out.kind, out.node, out.vmid = kind, parts[1], name
		return out, true
	}
	_, err := nodessh.StorageName(name)
	return out, kind == "storage" && err == nil
}

func (k cluster) graph(p graphPath, s span) (any, error) {
	return k.get(p.path + "/rrddata?timeframe=" + s.archive + "&cf=AVERAGE")
}

// inTenant refuses a guest outside the virtual datacenters of the caller. It may
// have moved to another of their nodes since the list was read.
func (g graphPath) inTenant(c *api.Call, infra tenant.Infra) error {
	return infra.CheckGuests(c.Context(), c.Clusters(), tenant.GuestCheck{Connection: c.Param("id"), Type: g.kind, Node: g.node, VMIDs: []string{g.vmid}, AllowMoved: true})
}

func query(q url.Values, key string) any {
	if !q.Has(key) {
		return nil
	}
	return q.Get(key)
}

func graph(c *api.Call) error {
	q := c.R.URL.Query()
	permission, on, ok := tenant.GraphAccess(c.Param("id"), q.Get("path"))
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid path (must start with /nodes/)")
	}
	if err := c.Can(permission, on); err != nil {
		return err
	}
	path, ok := readGraphPath(q.Get("path"))
	if !ok {
		return api.Refuse(http.StatusBadRequest, "Invalid path")
	}
	if path.kind == "" { // it shows the load of a whole node
		if err := c.NotIaaS(); err != nil {
			return err
		}
	}
	s := readSpan(q.Get("timeframe"), query(q, "from"), query(q, "to"), time.Now().Unix())
	k, err := load(c)
	if err != nil {
		return err
	}
	if path.kind != "" {
		infra, err := c.Infra()
		if err != nil {
			return err
		}
		if err := path.inTenant(c, infra); err != nil {
			return err
		}
	}
	v, err := k.graph(path, s)
	if err != nil {
		return err
	}
	points, meta := s.cut(v)
	return c.JSON(http.StatusOK, row{"data": points, "meta": meta})
}

// mostGraphs is how many graphs one request may ask for.
const mostGraphs = 50

// graphs reads several graphs at once. Those the caller may not see are left
// out, so that the others still show.
func graphs(c *api.Call) error {
	body, err := loose.Read(c.R.Body)
	if errors.Is(err, loose.ErrNull) || errors.Is(err, loose.ErrSyntax) {
		return api.Refuse(http.StatusInternalServerError, "The request body is not valid JSON")
	}
	if err != nil {
		return err
	}
	asked, _ := body["paths"].(list)
	none := func() error { return c.JSON(http.StatusOK, row{"data": row{}}) }
	if len(asked) == 0 {
		return none()
	}
	if len(asked) > mostGraphs {
		return api.Refuse(http.StatusBadRequest, fmt.Sprintf("Too many paths (max %d)", mostGraphs))
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	_, masked := infra.Mask()
	type wanted struct {
		name string
		graphPath
	}
	var paths []wanted
	for _, v := range asked {
		name := text(v)
		permission, on, ok := tenant.GraphAccess(c.Param("id"), name)
		path, valid := readGraphPath(name)
		if ok && valid && (path.kind != "" || !masked) && c.Can(permission, on) == nil {
			paths = append(paths, wanted{name, path})
		}
	}
	if len(paths) == 0 {
		return none()
	}
	s := readSpan(text(body["timeframe"]), body["from"], body["to"], time.Now().Unix())
	k, err := load(c)
	if err != nil {
		return err
	}
	read := make([]any, len(paths))
	each(len(paths), func(i int) {
		if p := paths[i]; p.kind == "" || p.inTenant(c, infra) == nil {
			read[i], _ = k.graph(p.graphPath, s)
		}
	})
	out, meta := row{}, any(nil)
	for i, v := range read {
		if v == nil {
			continue
		}
		points, m := s.cut(v)
		out[paths[i].name] = points
		if meta == nil {
			meta = m
		}
	}
	return c.JSON(http.StatusOK, row{"data": out, "meta": meta})
}

// formatBytes writes a size as people read it: "1.5 GiB".
func formatBytes(n float64) string {
	if n == 0 || math.IsNaN(n) {
		return "0 B"
	}
	if n < 0 {
		return "NaN undefined" // as Node shows it
	}
	i := max(0, min(int(math.Floor(math.Log(n)/math.Log(1024))), 5))
	s := strconv.FormatFloat(n/math.Pow(1024, float64(i)), 'f', 2, 64)
	return strings.TrimSuffix(strings.TrimRight(s, "0"), ".") + " " + []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}[i]
}
