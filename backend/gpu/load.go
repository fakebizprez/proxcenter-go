package gpu

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/lease"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// How busy cards are. docs/cards.md has the design.
const (
	loadTick  = 5 * time.Minute
	loadLease = 12 * time.Minute
	askTime   = 20 * time.Second // for one node or guest
	keepLoad  = 30 * 24 * time.Hour
)

type meter struct {
	*api.Kit
	// shell runs nodessh.CardsCommand on a node.
	shell   func(ctx context.Context, conn proxmox.Connection, node string) (string, error)
	cleaned time.Time
}

func registerLoad(k *api.Kit) {
	m := &meter{Kit: k}
	m.shell = m.overSSH
	const path = "/api/v1/gpu/load"
	k.Path(path, map[string]api.Route{"GET": {Do: m.show}})
	k.Path(path+"/history", map[string]api.Route{"GET": {Do: m.history}})
	k.Path(path+"/places", map[string]api.Route{
		"GET": {Do: m.places},
		"PUT": {Do: m.choose, Audit: &audit.Route{Category: "settings", Action: "update", ResourceType: "gpu_load", ResourceBodyField: "name"}},
	})
	k.Background(func(ctx context.Context) {
		l := lease.New(k.DB, k.Getenv, "card-load", loadLease)
		defer l.Release()
		lease.Every(ctx, time.Minute, loadTick, func(ctx context.Context) {
			mine, err := l.Take(ctx)
			if err == nil && mine {
				err = m.pass(ctx, time.Now().UTC())
			}
			if err != nil && ctx.Err() == nil {
				k.Log.Error("cannot read the load of graphics cards", "error", err)
			}
		})
	})
}

// place is a node or guest whose cards are read.
type place struct{ Connection, Kind, Name string }

func (m *meter) pass(ctx context.Context, now time.Time) error {
	rows, err := m.DB.Query(ctx, `SELECT connection_id, kind, name FROM card_places ORDER BY connection_id, kind, name`)
	if err != nil {
		return fmt.Errorf("list the places with cards: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[place])
	if err != nil {
		return fmt.Errorf("list the places with cards: %w", err)
	}
	var failed error
	for len(all) > 0 {
		n := 1
		for n < len(all) && all[n].Connection == all[0].Connection {
			n++
		}
		failed = errors.Join(failed, m.read(ctx, all[:n], now))
		all = all[n:]
	}
	if failed == nil && now.Sub(m.cleaned) > 24*time.Hour {
		if _, err := m.DB.Exec(ctx, `DELETE FROM card_readings WHERE at < $1`, now.Add(-keepLoad)); err != nil {
			return fmt.Errorf("delete the old load of cards: %w", err)
		}
		m.cleaned = now
	}
	return failed
}

// read asks places of one cluster and stores what they say, or why they say
// nothing.
func (m *meter) read(ctx context.Context, places []place, now time.Time) error {
	conn, err := m.Loader.PVE(ctx, proxmox.System(authz.DefaultTenant), places[0].Connection)
	if err != nil {
		return fmt.Errorf("load the connection of cards: %w", err)
	}
	inv := Read(ctx, m.Kit, conn)
	said, problems := make([][]load, len(places)), make([]error, len(places))
	Each(len(places), func(i int) {
		ctx, stop := context.WithTimeout(ctx, askTime)
		defer stop()
		said[i], problems[i] = m.ask(ctx, conn, inv, places[i])
	})
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var batch pgx.Batch
	for i, p := range places {
		problem := ""
		if problems[i] != nil {
			problem = problems[i].Error()
		}
		batch.Queue(`UPDATE card_places SET at = $4, problem = $5 WHERE connection_id = $1 AND kind = $2 AND name = $3`, p.Connection, p.Kind, p.Name, now, problem)
		for _, v := range said[i] {
			batch.Queue(`INSERT INTO card_readings (connection_id, card, vmid, at, load, memory, memory_size, temperature, power, power_limit) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING`,
				p.Connection, v.Card, v.VMID, now, v.Load, v.Memory, v.MemorySize, v.Temperature, v.Power, v.PowerLimit)
		}
	}
	if err := m.DB.SendBatch(ctx, &batch).Close(); err != nil {
		return fmt.Errorf("store the load of cards: %w", err)
	}
	return nil
}

// load is what nvidia-smi says of a card. nil is what it does not know. Memory
// is in bytes, and power in watts.
type load struct {
	Card        string   `json:"card"` // Card.Key
	VMID        int      `json:"vmid"` // 0 when the node itself was asked
	At          web.Time `json:"at"`
	Load        *float64 `json:"load"`
	Memory      *float64 `json:"memory"`
	MemorySize  *float64 `json:"memorySize"`
	Temperature *float64 `json:"temperature"`
	Power       *float64 `json:"power"`
	PowerLimit  *float64 `json:"powerLimit"`
}

// parseLoad reads the lines of nodessh.CardsCommand, in the order of their
// address. Card is only the slot then.
func parseLoad(output string) ([]load, error) {
	var out []load
	for line := range strings.Lines(output) {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, ",")
		var domain, bus, device, function uint32
		if len(f) == 7 {
			if _, err := fmt.Sscanf(strings.TrimSpace(f[0]), "%x:%x:%x.%x", &domain, &bus, &device, &function); err != nil {
				f = nil
			}
		}
		if len(f) != 7 {
			return nil, errors.New("it does not list cards: " + shorten(strings.TrimSpace(line)))
		}
		number := func(i int, times float64) *float64 {
			v, err := strconv.ParseFloat(strings.TrimSpace(f[i]), 64)
			if err != nil || !(v >= 0 && v < 1e12) {
				return nil // [N/A], which is usual for a part of a card
			}
			v *= times
			return &v
		}
		out = append(out, load{Card: fmt.Sprintf("%04x:%02x:%02x", domain, bus, device), Load: number(1, 0.01), Memory: number(2, 1<<20), MemorySize: number(3, 1<<20), Temperature: number(4, 1), Power: number(5, 1), PowerLimit: number(6, 1)})
	}
	if len(out) == 0 {
		return nil, errors.New("it names no card")
	}
	slices.SortStableFunc(out, func(a, b load) int { return strings.Compare(a.Card, b.Card) })
	return out, nil
}

func shorten(s string) string {
	if r := []rune(s); len(r) > 200 {
		return string(r[:200]) + "…"
	}
	return s
}

// ask reads the cards of a node or guest.
func (m *meter) ask(ctx context.Context, conn proxmox.Connection, inv *Inventory, p place) ([]load, error) {
	if inv.Failed != nil {
		return nil, errors.New("The cluster does not answer")
	}
	if p.Kind == "node" {
		output, err := m.shell(ctx, conn, p.Name)
		if err != nil {
			return nil, fmt.Errorf("The node cannot be asked: %w", err)
		}
		all, err := parseLoad(output)
		if err != nil {
			return nil, fmt.Errorf("The answer of the node is not understood: %w", err)
		}
		for i := range all {
			all[i].Card = conn.ID + ":" + p.Name + ":" + all[i].Card
		}
		return all, nil
	}
	var held []Held
	for _, h := range inv.Held {
		if h.VMID == p.Name && h.Card.IsGPU() {
			held = append(held, h)
		}
	}
	switch {
	case len(held) == 0 && inv.Partial != nil:
		return nil, errors.New("Its configuration cannot be read")
	case len(held) == 0:
		return nil, errors.New("The guest has no graphics card any more")
	case held[0].Status != "running":
		return nil, errors.New("The guest is off")
	}
	slices.SortStableFunc(held, func(a, b Held) int { return strings.Compare(a.Card.Slot, b.Card.Slot) })
	output, err := inGuest(ctx, m.Proxmox, conn, guestPath(held[0].Card.Node, p.Name, "/agent/"), strings.Fields(nodessh.CardsCommand))
	if err != nil {
		return nil, fmt.Errorf("The guest cannot be asked: %w", err)
	}
	all, err := parseLoad(output)
	if err != nil {
		return nil, fmt.Errorf("The answer of the guest is not understood: %w", err)
	}
	if len(all) > len(held) {
		return nil, errors.New("The guest has more cards than Proxmox gave it, so which is which is not known")
	}
	vmid, err := strconv.Atoi(p.Name)
	if err != nil {
		return nil, err
	}
	for i := range all {
		all[i].Card, all[i].VMID = held[i].Card.Key, vmid
		if slices.ContainsFunc(all[:i], func(v load) bool { return v.Card == all[i].Card }) {
			return nil, errors.New("The guest has two parts of one card, so which is which is not known")
		}
	}
	return all, nil
}

// inGuest runs a program through the guest agent and returns what it prints.
func inGuest(ctx context.Context, client *proxmox.Client, conn proxmox.Connection, agent string, command []string) (string, error) {
	raw, err := client.PVE(ctx, conn, proxmox.Request{Method: http.MethodPost, Path: agent + "exec", Body: map[string]any{"command": command}})
	if err != nil {
		return "", err
	}
	var started struct{ PID *float64 }
	if json.Unmarshal(raw, &started) != nil || started.PID == nil {
		return "", errors.New("its guest agent started nothing")
	}
	for wait := 200 * time.Millisecond; ; wait = min(2*time.Second, 2*wait) {
		select {
		case <-ctx.Done():
			return "", errors.New("the program did not end in time")
		case <-time.After(wait):
		}
		state, err := proxmox.Get[map[string]any](ctx, client, conn, agent+"exec-status?pid="+loose.Text(*started.PID))
		if err != nil {
			return "", err
		}
		if !loose.Truthy(state["exited"]) {
			continue
		}
		out := loose.Text(state["out-data"])
		if code, ok := loose.Whole(state["exitcode"]); !ok || code != 0 {
			return "", errors.New(cmp.Or(shorten(strings.TrimSpace(loose.Text(state["err-data"]))), shorten(strings.TrimSpace(out)), "nvidia-smi failed"))
		}
		return out, nil
	}
}

func (m *meter) overSSH(ctx context.Context, conn proxmox.Connection, node string) (string, error) {
	at, err := m.SSHNodes.Endpoint(ctx, nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return "", errors.New("its address is not known")
	}
	r, err := m.SSH.Run(ctx, conn.ID, at.Target, nodessh.Command{Op: nodessh.OpCards, Line: nodessh.CardsCommand, AsAccount: true, Timeout: askTime})
	if err != nil {
		return "", err
	}
	if !r.Success {
		return "", errors.New(cmp.Or(shorten(r.Error), shorten(strings.TrimSpace(r.Output)), "nvidia-smi failed"))
	}
	return r.Output, nil
}

// visible reads the cards that the caller may see, as the page of cards does.
// Its result says whether the readings of a guest, or of the node for 0, may be
// shown for a card.
func visible(c *api.Call, cluster string) (report, func(card string, vmid int) bool, error) {
	infra, err := c.Infra()
	if err != nil {
		return report{}, nil, err
	}
	if infra.Kind == tenant.IaaS {
		return report{}, nil, errNotFound
	}
	if _, refused := c.Scope("vm.view"); refused != nil {
		if _, err := c.Scope("node.view"); err != nil {
			return report{}, nil, refused
		}
	}
	g, err := c.Grants()
	if err != nil {
		return report{}, nil, err
	}
	list, err := inventories(c, cluster)
	if err != nil {
		return report{}, nil, err
	}
	r := build(list, sight{grants: g})
	type use struct {
		card string
		vmid int
	}
	may := map[use]bool{}
	for _, d := range r.Cards {
		may[use{d.Key, 0}] = true
	}
	for _, u := range r.Uses {
		if !u.Hidden && u.VMID != nil {
			may[use{u.CardKey, int(number(*u.VMID))}] = true
		}
	}
	return r, func(card string, vmid int) bool { return may[use{card, vmid}] }, nil
}

// show answers with the last reading of each card.
func (m *meter) show(c *api.Call) error {
	_, may, err := visible(c, "")
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT DISTINCT ON (connection_id, card, vmid) card, vmid, at, load, memory, memory_size, temperature, power, power_limit FROM card_readings WHERE at > $1 ORDER BY connection_id, card, vmid, at DESC`, time.Now().UTC().Add(-3*loadTick))
	if err != nil {
		return fmt.Errorf("read the load of cards: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[load])
	if err != nil {
		return fmt.Errorf("read the load of cards: %w", err)
	}
	all = slices.DeleteFunc(all, func(v load) bool { return !may(v.Card, v.VMID) })
	return c.JSON(http.StatusOK, data{append([]load{}, all...)})
}

// steps are how long a point of the history is, by the hours that it goes back.
var steps = map[string]time.Duration{"1": loadTick, "24": 2 * loadTick, "168": time.Hour, "720": 6 * time.Hour}

func (m *meter) history(c *api.Call) error {
	q := c.R.URL.Query()
	card, hours := q.Get("card"), q.Get("hours")
	step, known := steps[hours]
	vmid, err := strconv.Atoi(cmp.Or(q.Get("vmid"), "0"))
	if !known || err != nil || !cardKey.MatchString(card) {
		return api.Refuse(http.StatusBadRequest, "Name a card, a guest or 0, and 1, 24, 168 or 720 hours")
	}
	cluster, _, _ := strings.Cut(card, ":")
	_, may, err := visible(c, cluster)
	if err != nil {
		return err
	}
	if !may(card, vmid) {
		return errNoDevice
	}
	back, _ := time.ParseDuration(hours + "h")
	type point struct {
		At          web.Time `json:"at"`
		Load        *float64 `json:"load"`
		Memory      *float64 `json:"memory"`
		Temperature *float64 `json:"temperature"` // the highest
	}
	rows, err := c.DB.Query(c.Context(), `SELECT date_bin($4, at, TIMESTAMP '2026-01-01') AS bin, avg(load), avg(memory / nullif(memory_size, 0)), max(temperature) FROM card_readings
		WHERE connection_id = $1 AND card = $2 AND vmid = $3 AND at > $5 GROUP BY bin ORDER BY bin`, cluster, card, vmid, step, time.Now().UTC().Add(-back))
	if err != nil {
		return fmt.Errorf("read the past load of a card: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[point])
	if err != nil {
		return fmt.Errorf("read the past load of a card: %w", err)
	}
	return c.JSON(http.StatusOK, data{append([]point{}, all...)})
}

// chosenPlace is a node or guest with cards, and whether it is read.
type chosenPlace struct {
	Connection string    `json:"connection"`
	Cluster    string    `json:"cluster"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	Title      string    `json:"title"`
	On         bool      `json:"on"`
	At         *web.Time `json:"at"`
	Problem    string    `json:"problem"`
}

// places lists the nodes and guests with cards, and those that were chosen
// before and have none any more.
func (m *meter) places(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	r, _, err := visible(c, "")
	if err != nil {
		return err
	}
	rows, err := c.DB.Query(c.Context(), `SELECT p.connection_id, c.name, p.kind, p.name, '', true, p.at, p.problem FROM card_places p JOIN "Connection" c ON c.id = p.connection_id`)
	if err != nil {
		return fmt.Errorf("list the places with cards: %w", err)
	}
	all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[chosenPlace])
	if err != nil {
		return fmt.Errorf("list the places with cards: %w", err)
	}
	add := func(v chosenPlace) {
		for i := range all {
			if o := &all[i]; o.Connection == v.Connection && o.Kind == v.Kind && o.Name == v.Name {
				o.Title = v.Title
				return
			}
		}
		all = append(all, v)
	}
	for _, d := range r.Cards {
		if d.IsGPU() {
			add(chosenPlace{Connection: d.Connection, Cluster: d.ConnectionName, Kind: "node", Name: d.Node, Title: d.Node})
		}
	}
	for _, u := range r.Uses {
		if u.Kind == "gpu" && u.VMID != nil && !u.Template {
			add(chosenPlace{Connection: u.Connection, Cluster: u.ConnectionName, Kind: "guest", Name: *u.VMID, Title: orElse(u.Name, "") + " (" + *u.VMID + ")"})
		}
	}
	for i := range all {
		all[i].Title = cmp.Or(all[i].Title, all[i].Name)
	}
	slices.SortFunc(all, func(a, b chosenPlace) int {
		return cmp.Or(loose.CompareNatural(a.Cluster, b.Cluster), strings.Compare(a.Connection, b.Connection), -strings.Compare(a.Kind, b.Kind), loose.CompareNatural(a.Name, b.Name))
	})
	return c.JSON(http.StatusOK, data{append([]chosenPlace{}, all...)})
}

// choose turns the readings of a node or guest on, and asks it at once, or off.
func (m *meter) choose(c *api.Call) error {
	if err := c.ProviderAdmin("admin.settings"); err != nil {
		return err
	}
	var in struct {
		Connection string `json:"connection"`
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		On         bool   `json:"on"`
	}
	if err := c.Decode(&in); err != nil {
		return err
	}
	if !in.On {
		if _, err := c.DB.Exec(c.Context(), `DELETE FROM card_places WHERE connection_id = $1 AND kind = $2 AND name = $3`, in.Connection, in.Kind, in.Name); err != nil {
			return fmt.Errorf("stop reading a place with cards: %w", err)
		}
		return c.JSON(http.StatusOK, map[string]any{"success": true, "problem": ""})
	}
	r, _, err := visible(c, in.Connection)
	if err != nil {
		return err
	}
	has := in.Kind == "node" && slices.ContainsFunc(r.Cards, func(d shownCard) bool { return d.IsGPU() && d.Connection == in.Connection && d.Node == in.Name }) ||
		in.Kind == "guest" && slices.ContainsFunc(r.Uses, func(u use) bool {
			return u.Kind == "gpu" && !u.Template && u.Connection == in.Connection && orElse(u.VMID, "") == in.Name
		})
	if in.Connection == "" || in.Name == "" || !has {
		return api.Refuse(http.StatusNotFound, "It has no graphics card")
	}
	if _, err := c.DB.Exec(c.Context(), `INSERT INTO card_places (connection_id, kind, name) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, in.Connection, in.Kind, in.Name); err != nil {
		return fmt.Errorf("choose a place with cards: %w", err)
	}
	if err := m.read(c.Context(), []place{{in.Connection, in.Kind, in.Name}}, time.Now().UTC()); err != nil {
		return err
	}
	var problem string
	if err := c.DB.QueryRow(c.Context(), `SELECT problem FROM card_places WHERE connection_id = $1 AND kind = $2 AND name = $3`, in.Connection, in.Kind, in.Name).Scan(&problem); err != nil {
		return fmt.Errorf("choose a place with cards: %w", err)
	}
	return c.JSON(http.StatusOK, map[string]any{"success": true, "problem": problem})
}
