package guests

import (
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/datacenter"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type samples struct {
	Count  int     `json:"count"`
	From   float64 `json:"fromTs"`
	To     float64 `json:"toTs"`
	CPU    float64 `json:"avgCpuPct"`
	Memory float64 `json:"avgMemPct"`
	Ran    float64 `json:"runningRatio"`
}

type hint struct {
	Kind       string         `json:"kind"`
	Severity   string         `json:"severity"`
	Title      string         `json:"titleKey"` // names of translated texts
	Suggestion string         `json:"suggestionKey"`
	Values     map[string]any `json:"placeholders"`
}

var wholeStart = regexp.MustCompile(`^\s*[+-]?[0-9]+`)

// green answers GET green: the energy, CO2 and cost of the guest over up to 30
// days, and at most one hint how to lower them.
func green(c *api.Call) error {
	g := fromPath(c)
	if g.kind != "lxc" {
		g.kind = "qemu"
	}
	if err := c.Can("vm.view", g.resource()); err != nil {
		return err
	}
	conn, err := g.open(c, true)
	if err != nil {
		return err
	}
	days := 30
	if n, err := strconv.Atoi(wholeStart.FindString(c.R.URL.Query().Get("days"))); err == nil && n >= 1 {
		days = min(n, 30)
	}
	rows, err := proxmox.Get[[]object](c.Context(), c.Proxmox, conn, g.path("/rrddata?timeframe=month&cf=AVERAGE"))
	if err != nil {
		c.Log.Warn("cannot read the history of a guest", "connection", g.conn, "vmid", g.vmid, "error", err)
	}
	seen, cores, memory := summarize(rows, float64(time.Now().Unix()-int64(days)*86400))

	answer := struct {
		Enough  bool                  `json:"hasEnoughData"`
		Days    int                   `json:"windowDays"`
		Samples samples               `json:"samples"`
		Metrics *datacenter.Footprint `json:"metrics"`
		Insight *hint                 `json:"insight"`
	}{Days: days, Samples: samples{Count: seen.Count}}
	const enough = 12
	if seen.Count < enough {
		return c.JSON(http.StatusOK, answer)
	}
	footprint, pue, err := datacenter.FootprintOf(c, g.conn, g.node, cores, memory/(1<<30), seen.CPU/100)
	if err != nil {
		return err
	}
	footprint.Scale(seen.Ran)
	answer.Enough, answer.Metrics, answer.Insight = true, &footprint, insight(seen, pue, cores)
	seen.CPU, seen.Memory, seen.Ran = loose.Round(seen.CPU, 1), loose.Round(seen.Memory, 1), loose.Round(seen.Ran, 3)
	answer.Samples = seen
	return c.JSON(http.StatusOK, answer)
}

// summarize averages the samples taken since a time in which the guest ran, and
// returns the most cores and memory it had.
func summarize(rows []object, since float64) (s samples, cores, memory float64) {
	var running, cpu, used float64
	s.From = math.Inf(1)
	for _, r := range rows {
		at, ok := r["time"].(float64)
		if !ok || at < since {
			continue
		}
		s.Count++
		s.From, s.To = min(s.From, at), max(s.To, at)
		if number(r["cpu"]) <= 0 && number(r["mem"]) <= 0 {
			continue
		}
		running++
		cpu += number(r["cpu"])
		if most := number(r["maxmem"]); most > 0 {
			used += number(r["mem"]) / most * 100
			memory = max(memory, most)
		}
		cores = max(cores, number(r["maxcpu"]))
	}
	if running > 0 {
		s.Ran, s.CPU, s.Memory = running/float64(s.Count), cpu/running*100, used/running
	}
	return s, cores, memory
}

// insight returns the first hint that fits.
func insight(s samples, pue, cores float64) *hint {
	of := func(kind, name, severity string, values map[string]any) *hint {
		return &hint{kind, severity, "green.insights." + name + ".title", "green.insights." + name + ".suggestion", values}
	}
	switch {
	case s.CPU < 10 && s.Ran > 0.5:
		return of("idle_cpu", "idleCpu", "warning", map[string]any{"cpu": loose.Round(s.CPU, 0), "suggestedVcpus": max(1, math.Ceil(cores*0.4))})
	case s.Memory < 30 && s.Ran > 0.5:
		return of("oversized_ram", "oversizedRam", "warning", map[string]any{"memPct": loose.Round(s.Memory, 0)})
	case s.Ran < 0.3:
		return of("mostly_stopped", "mostlyStopped", "info", map[string]any{"offPct": loose.Round((1-s.Ran)*100, 0)})
	case pue <= 1.2:
		return of("efficient_dc", "efficientDc", "success", map[string]any{"pue": strconv.FormatFloat(pue, 'f', 2, 64)})
	}
	return nil
}

// zone is the time zone of the server, in which Node writes times.
func zone(c *api.Call) *time.Location {
	if name := c.Getenv("TZ"); name != "" {
		if at, err := time.LoadLocation(name); err == nil {
			return at
		}
	}
	return time.Local
}

type point struct {
	Time      string   `json:"t"`
	CPU       float64  `json:"cpu"`
	Memory    float64  `json:"ram"`
	In        *float64 `json:"netin,omitempty"`
	Out       *float64 `json:"netout,omitempty"`
	DiskRead  *float64 `json:"diskread,omitempty"`
	DiskWrite *float64 `json:"diskwrite,omitempty"`
}

// step is a line for whoever asks for details with the header x-debug.
type step map[string]any

type trend struct {
	key    string
	points []point
	asked  map[string]any
	steps  []step
}

// trends answers POST guests/trends: recent use of many guests in one request.
func trends(c *api.Call) error {
	connection := c.Param("id")
	if err := c.Can("vm.view", authz.Connection(connection)); err != nil {
		return err
	}
	conn, err := c.PVE(connection)
	if err != nil {
		return err
	}
	in, _ := loose.ReadOr(c.R.Body)
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	visible, err := infra.VisibleGuests(c.Context(), c.Clusters(), connection)
	if err != nil {
		return err
	}
	frame := "hour"
	if v := in["timeframe"]; v != nil {
		frame = loose.Text(v)
	}
	asked, _ := in["items"].([]any)
	var items []guest
	for _, v := range asked {
		item, _ := v.(map[string]any)
		g := guest{connection, strings.ToLower(loose.Text(item["type"])), loose.Text(item["node"]), loose.Text(item["vmid"])}
		if visible.Has(g.kind, g.vmid) {
			items = append(items, g)
		}
	}
	found, _ := all(items, func(g guest) (trend, error) { return g.trend(c, conn, frame), nil })
	data, details := map[string][]point{}, []any{}
	for _, t := range found {
		data[t.key] = t.points
		details = append(details, map[string]any{"key": t.key, "asked": t.asked, "steps": t.steps})
	}
	answer := map[string]any{"data": data}
	if c.R.Header.Get("x-debug") == "1" && len(items) > 0 {
		answer["debug"] = map[string]any{"items": details}
	}
	return c.JSON(http.StatusOK, answer)
}

// trend reads the history of a guest, or the state it is in when there is none.
func (g guest) trend(c *api.Call, conn proxmox.Connection, frame string) trend {
	t := trend{key: g.kind + ":" + g.node + ":" + g.vmid, points: []point{}, asked: map[string]any{"type": g.kind, "node": g.node, "vmid": g.vmid}}
	log := func(name string, ok bool, more step) {
		s := step{"step": name, "ok": ok}
		for k, v := range more {
			s[k] = v
		}
		t.steps = append(t.steps, s)
	}
	if g.kind == "" || g.node == "" || g.vmid == "" {
		log("validate", false, nil)
		return t
	}
	// The text of an error can name a host the tenant may not know.
	why := func(err error) step {
		if c.Caller.Tenant != authz.DefaultTenant {
			return step{"err": "Proxmox did not answer the request"}
		}
		return step{"err": err.Error()}
	}
	history := func(frame string) ([]object, error) {
		return proxmox.Get[[]object](c.Context(), c.Proxmox, conn, g.path("/rrddata?timeframe="+proxmox.Escape(frame)+"&cf=AVERAGE"))
	}
	rows, err := history(frame)
	name := "rrd"
	if err == nil && frame == "hour" && len(rows) == 0 {
		name = "rrd_hour_empty_fallback_day"
		rows, err = history("day")
	}
	if err != nil {
		log("rrd_error", false, why(err))
	} else {
		log(name, true, step{"points": len(rows)})
		if t.points = points(rows, zone(c)); hasUse(rows) {
			log("use_rrd", true, step{"outPoints": len(t.points)})
			return t
		}
		t.points = []point{}
		log("rrd_not_usable", true, nil)
	}
	now, err := proxmox.Get[object](c.Context(), c.Proxmox, conn, g.path("/status/current"))
	if err != nil {
		log("status_current_error", false, why(err))
		log("fallback_skipped", false, nil)
		return t
	}
	p := point{Time: time.Now().In(zone(c)).Format("15:04"), CPU: percent(number(now["cpu"])), Memory: share(now["mem"], now["maxmem"])}
	t.points = append(t.points, p)
	log("status_current", true, step{"cpu": p.CPU, "ram": p.Memory})
	return t
}

func hasUse(rows []object) bool {
	for _, r := range rows {
		for _, name := range []string{"cpu", "mem", "memused", "maxmem"} {
			if _, ok := r[name]; ok {
				return true
			}
		}
	}
	return false
}

// percent turns a part into a whole percentage from 0 to 100.
func percent(part float64) float64 { return loose.Round(max(0, min(100, part*100)), 0) }

func share(used, most any) float64 {
	if number(most) <= 0 {
		return 0
	}
	return percent(number(used) / number(most))
}

// points shows the last three hours or so, at one sample a minute.
func points(rows []object, zone *time.Location) []point {
	const most = 180
	out := []point{}
	for _, r := range rows {
		at, ok := r["time"].(float64)
		if !ok {
			continue
		}
		used, total := r["mem"], r["maxmem"]
		if used == nil {
			used = r["memused"]
		}
		if total == nil {
			total = r["memtotal"]
		}
		value := func(name string) *float64 { n := number(r[name]); return &n }
		out = append(out, point{time.Unix(int64(at), 0).In(zone).Format("15:04"), percent(number(r["cpu"])), share(used, total),
			value("netin"), value("netout"), value("diskread"), value("diskwrite")})
	}
	return out[max(0, len(out)-most):]
}
