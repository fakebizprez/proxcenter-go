package migrations

import (
	"math"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const testBlocks = "Stop the running test before the cutover"

// ready reports whether a warm migration can be cut over.
func (j Job) ready() bool { return j.Status == "delta_sync" || j.Status == "awaiting_cutover" }

// cutOver asks a warm migration to stop the source and switch now. The body may
// say whether to convert the guest, when the job was started with that choice.
func cutOver(c *api.Call) error {
	body, err := input(c)
	if err != nil {
		return err
	}
	err = change(c, func(j withLog) (string, []any, error) {
		const now = `cutover_requested_at = now() AT TIME ZONE 'UTC'`
		if j.tested() {
			return "", nil, api.Refuse(http.StatusConflict, testBlocks)
		}
		if !j.ready() {
			return "", nil, bad("Cannot cut over a " + j.Status + " job")
		}
		if body["convertGuest"] == nil {
			return now, nil, nil
		}
		convert, known := body["convertGuest"].(bool)
		if !known {
			return "", nil, bad("convertGuest must be a boolean")
		}
		if _, offered := j.config()["convertGuest"].(bool); !offered {
			return "", nil, bad("This migration does not offer a guest conversion at cutover")
		}
		return now + `, config = config || jsonb_build_object('convertGuest', $2::boolean)`, []any{convert}, nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "cutover_requested"})
}

// powerOff stops waiting for the source to shut down, and has it powered off.
// Only an operator decides that, because it can lose data of the guest.
func powerOff(c *api.Call) error {
	err := change(c, func(j withLog) (string, []any, error) {
		if j.Step == nil || *j.Step != "awaiting_power_off" {
			return "", nil, bad("This migration is not waiting for the source to power off")
		}
		return `force_poweroff_requested_at = now() AT TIME ZONE 'UTC'`, nil, nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "force_power_off_requested"})
}

// A root filesystem as virt-v2v names it. It becomes part of a command.
var rootForm = regexp.MustCompile(`^[A-Za-z0-9:@/._+-]{1,255}$`)

// chooseRoot tells a conversion that waits which root filesystem to convert. It
// must be one of those the conversion found.
func chooseRoot(c *api.Call) error {
	if _, err := may(c); err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	root := strings.TrimSpace(body.String("root"))
	if root == "" {
		return bad("A non-empty root device is required")
	}
	err = change(c, func(j withLog) (string, []any, error) {
		if j.Step == nil || *j.Step != "awaiting_root_choice" {
			return "", nil, bad("Cannot choose a root filesystem for a job that is not waiting for one")
		}
		found, _ := j.config()["v2vRootCandidates"].([]any)
		if !slices.ContainsFunc(found, func(v any) bool {
			o, _ := v.(object)
			device, ok := o["device"].(string)
			return ok && strings.TrimSpace(device) == root
		}) {
			return "", nil, bad("The root device must be one of the candidates listed for this job")
		}
		if !rootForm.MatchString(root) {
			return "", nil, bad("The pipeline rejected this root device")
		}
		return "root_choice = $2", []any{root}, nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "root_choice_requested", "root": root})
}

// phases of a test, and whether it goes on.
var phases = map[string]bool{"requested": true, "preparing": true, "running": true, "stopping": true, "ended": false, "failed": false}

// testState is what the test of a waiting copy reports, or nil.
func (j Job) testState() object {
	o, _ := j.TestState.(object)
	phase, _ := o["phase"].(string)
	if _, known := phases[phase]; !known {
		return nil
	}
	return o
}

// tested reports whether a test was asked for or runs. It holds the copy.
func (j Job) tested() bool {
	phase, _ := j.testState()["phase"].(string)
	return loose.Truthy(j.TestRequest) || phases[phase]
}

type storage struct {
	ID    string  `json:"id"`
	Type  string  `json:"type"`
	Avail float64 `json:"availBytes"`
}

// offer is what a node has for a test.
type offer struct {
	Storages []storage `json:"storages"`
	Bridges  []string  `json:"bridges"`
	Memory   *float64  `json:"nodeAvailableMemoryMB"`
}

// files are the types of storage that hold files, as a test needs.
var files = map[string]bool{"dir": true, "nfs": true, "cifs": true, "glusterfs": true, "btrfs": true, "cephfs": true}

// offered asks the target what a test can use there. What cannot be read is not
// offered.
func offered(c *api.Call, j Job) offer {
	o := offer{Storages: []storage{}, Bridges: []string{}}
	conn, err := c.PVE(j.Target)
	if err != nil {
		c.Log.Warn("cannot open the target of a migration", "connection", j.Target, "error", err)
		return o
	}
	node := "/nodes/" + proxmox.Escape(j.Node)
	var (
		storages, bridges []object
		status            object
		wait              sync.WaitGroup
	)
	wait.Go(func() {
		storages, _ = proxmox.Get[[]object](c.Context(), c.Proxmox, conn, node+"/storage?content=images&enabled=1")
	})
	wait.Go(func() {
		bridges, _ = proxmox.Get[[]object](c.Context(), c.Proxmox, conn, node+"/network?type=any_bridge")
	})
	wait.Go(func() { status, _ = proxmox.Get[object](c.Context(), c.Proxmox, conn, node+"/status") })
	wait.Wait()
	for _, s := range storages {
		if kind := loose.Text(s["type"]); files[kind] {
			avail, _ := loose.Numeric(s["avail"])
			o.Storages = append(o.Storages, storage{loose.Text(s["storage"]), kind, avail})
		}
	}
	for _, b := range bridges {
		if name, _ := b["iface"].(string); name != "" {
			o.Bridges = append(o.Bridges, name)
		}
	}
	sort.SliceStable(o.Bridges, func(a, b int) bool { return loose.Compare(o.Bridges[a], o.Bridges[b]) < 0 })
	memory, _ := status["memory"].(object)
	free := memory["available"]
	if free == nil {
		free = memory["free"]
	}
	if n, ok := loose.Numeric(free); ok && n > 0 {
		n = math.Floor(n / (1 << 20))
		o.Memory = &n
	}
	return o
}

// A test ends on its own after one of these numbers of seconds.
var testTimes = []int{3600, 7200, 14400, 28800, 86400}

// test shows the test of a waiting copy, and what the target has for one.
func test(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	var state any
	if s := j.testState(); s != nil {
		state = s
	}
	return ok(c, struct {
		State any `json:"state"`
		offer
		Times   []int `json:"maxSecChoices"`
		Default int   `json:"maxSecDefault"`
	}{state, offered(c, j.Job), testTimes, 14400})
}

type testRequest struct {
	Storage string  `json:"storage"`
	Bridge  *string `json:"bridge"`
	Tag     *int    `json:"vlanTag"`
	Seconds int     `json:"maxSec"`
}

// Both become part of commands on the node.
var (
	storageForm = regexp.MustCompile(`^[A-Za-z][\w.-]{0,63}$`)
	bridgeForm  = regexp.MustCompile(`^[A-Za-z][\w.-]{0,14}$`)
)

func readTestRequest(body loose.Object) (testRequest, error) {
	r := testRequest{Storage: strings.TrimSpace(body.String("storage"))}
	if r.Storage == "" {
		return r, bad("storage is required")
	}
	if !storageForm.MatchString(r.Storage) {
		return r, bad("storage is not a valid storage id")
	}
	if bridge := strings.TrimSpace(body.String("bridge")); bridge != "" {
		if !bridgeForm.MatchString(bridge) {
			return r, bad("bridge is not a valid bridge name")
		}
		r.Bridge = &bridge
	}
	if tag := body["vlanTag"]; tag != nil && tag != "" {
		n, ok := loose.Numeric(tag)
		if !ok || n != math.Trunc(n) || n < 1 || n > 4094 {
			return r, bad("vlanTag must be between 1 and 4094")
		}
		if r.Bridge == nil {
			return r, bad("vlanTag needs a bridge")
		}
		number := int(n)
		r.Tag = &number
	}
	seconds, _ := loose.Numeric(body["maxSec"])
	for _, choice := range testTimes {
		if seconds == float64(choice) {
			r.Seconds = choice
		}
	}
	if r.Seconds == 0 {
		return r, bad("maxSec must be one of 3600, 7200, 14400, 28800, 86400")
	}
	return r, nil
}

// testable says why no test can start now, or nil.
func (j withLog) testable() error {
	if j.tested() {
		return api.Refuse(http.StatusConflict, "A test is already running for this migration")
	}
	config := j.config()
	if j.Status != "delta_sync" || config["cutoverMode"] != "manual" || config["migrationType"] == "cold" || j.CutoverAsked != nil {
		return bad("A test can only start while a manual cutover migration waits")
	}
	return nil
}

// startTest asks for a machine that boots from the copy, on a layer of its own,
// while the source goes on.
func startTest(c *api.Call) error {
	j, err := find(c, c.DB, "")
	if err != nil {
		return err
	}
	body, err := input(c)
	if err != nil {
		return err
	}
	r, err := readTestRequest(body)
	if err != nil {
		return err
	}
	if err := j.testable(); err != nil {
		return err
	}
	has := offered(c, j.Job)
	if !slices.ContainsFunc(has.Storages, func(s storage) bool { return s.ID == r.Storage }) {
		return bad(`"` + r.Storage + `" is not a file storage holding VM disks on ` + j.Node)
	}
	if r.Bridge != nil {
		if !slices.Contains(has.Bridges, *r.Bridge) {
			return bad(`Bridge "` + *r.Bridge + `" does not exist on ` + j.Node)
		}
		if r.Tag != nil && c.Caller.Tenant != authz.DefaultTenant {
			if err := c.Can("vm.config.nic.vlan", authz.Connection(j.Target)); err != nil {
				return err
			}
		}
	}
	err = change(c, func(j withLog) (string, []any, error) {
		return `test_request = $2, test_stop_requested_at = NULL, test_state = jsonb_build_object('phase', 'requested', 'storage', $3::text)`, []any{r, r.Storage}, j.testable()
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "test_requested"})
}

func stopTest(c *api.Call) error {
	err := change(c, func(j withLog) (string, []any, error) {
		if !j.tested() {
			return "", nil, api.Refuse(http.StatusConflict, "No test is running for this migration")
		}
		return `test_stop_requested_at = now() AT TIME ZONE 'UTC'`, nil, nil
	})
	if err != nil {
		return err
	}
	return ok(c, object{"status": "test_stop_requested"})
}
