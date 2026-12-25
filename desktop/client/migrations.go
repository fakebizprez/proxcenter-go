package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

const migrations = "/api/v1/migrations"

// The ways a machine comes over.
const (
	Offline  = "cold"       // it is off while its disks are copied
	Live     = "live"       // it runs until its disks are copied, and loses what it wrote since
	BootOver = "sshfs_boot" // it starts at once, from disks that are still at the source
	Warm     = "warm"       // changes are copied again and again until it is cut over
)

// Migration is a machine on its way from another platform.
type Migration struct {
	ID         string     `json:"id"`
	Source     string     `json:"sourceConnectionId"`
	Machine    string     `json:"sourceVmId"`
	Name       string     `json:"sourceVmName"`
	Target     string     `json:"targetConnectionId"`
	Node       string     `json:"targetNode"`
	Storage    string     `json:"targetStorage"`
	VMID       int        `json:"targetVmid"`
	Status     string     `json:"status"`
	Step       string     `json:"currentStep"`
	Progress   int        `json:"progress"`
	Disks      int        `json:"totalDisks"`
	Disk       int        `json:"currentDisk"` // from 0
	Sent       float64    `json:"bytesTransferred"`
	Total      float64    `json:"totalBytes"`
	Speed      string     `json:"transferSpeed"`
	Downtime   int        `json:"projectedDowntimeSec"`
	CutOver    *time.Time `json:"cutoverRequestedAt"`
	PowerOff   *time.Time `json:"forcePowerOffRequestedAt"`
	Idle       *time.Time `json:"holdIdleAt"` // since when it waits for the next copy
	Error      string     `json:"error"`
	Started    *time.Time `json:"startedAt"`
	Completed  *time.Time `json:"completedAt"`
	Created    time.Time  `json:"createdAt"`
	Updated    time.Time  `json:"updatedAt"`
	Batch      string     `json:"batchId"`
	RootChoice string     `json:"rootChoice"` // the answer to Roots
	TestAsked  any        `json:"testRequest"`
	TestStop   *time.Time `json:"testStopRequestedAt"`
	Test       *Testing   `json:"testState"`
	Chosen     struct {
		Way     string `json:"migrationType"`
		Start   bool   `json:"startAfterMigration"`
		Cutover string `json:"cutoverMode"`
		Convert *bool  `json:"convertGuest"`
		// Roots are the disks that may hold the system, when several do.
		Roots []Root `json:"v2vRootCandidates"`
	} `json:"config"`
	Log   []LogLine `json:"logs"`
	First int       `json:"logOffset"` // how many lines come before Log
	Lines int       `json:"logCount"`  // of the whole log
	// These two are only in a batch, where Chosen has only the way.
	Cutover  string `json:"cutoverMode"`
	Interval int    `json:"syncIntervalSec"`
}

// Root is a disk that may hold the system of a machine.
type Root struct {
	Device string `json:"device"`
	About  string `json:"description"`
}

// LogLine is a line of the log of a migration.
type LogLine struct {
	At    string `json:"ts"`
	Level string `json:"level"` // "info", "success", "warn", "error" or "step"
	Text  string `json:"msg"`
}

// Testing is the test machine of a migration.
type Testing struct {
	Phase   string     `json:"phase"` // requested, preparing, running, stopping, ended or failed
	VMID    int        `json:"testVmid"`
	Ends    *time.Time `json:"endsAt"`
	Written float64    `json:"overlayBytes"`
	Reason  string     `json:"reason"` // why it ended or failed
}

// On reports whether there is a test machine, or will be.
func (t *Testing) On() bool {
	return t != nil && slices.Contains([]string{"requested", "preparing", "running", "stopping"}, t.Phase)
}

// Over reports whether a migration has come to its end.
func (m Migration) Over() bool {
	return m.Status == "completed" || m.Status == "failed" || m.Status == "cancelled"
}

// Ready reports whether a warm migration can be cut over.
func (m Migration) Ready() bool {
	return (m.Status == "delta_sync" || m.Status == "awaiting_cutover") && m.CutOver == nil && !m.Test.On()
}

// Migrations lists the newest migrations, of one source or of all.
func (c *Client) Migrations(ctx context.Context, source, machine string) ([]Migration, error) {
	q := url.Values{}
	if source != "" {
		q.Set("sourceConnectionId", source)
	}
	if machine != "" {
		q.Set("sourceVmId", machine)
	}
	return read[[]Migration](ctx, c, migrations+"?"+q.Encode())
}

func migration(id string) string { return migrations + "/" + url.PathEscape(id) }

// Migration reads a migration, with the lines of its log after the first ones.
func (c *Client) Migration(ctx context.Context, id string, after int) (Migration, error) {
	return read[Migration](ctx, c, migration(id)+"?after="+strconv.Itoa(after))
}

// CancelMigration ends a migration. The source stays as it is. remove also
// deletes the new machine when it holds a whole copy already.
func (c *Client) CancelMigration(ctx context.Context, id string, remove bool) error {
	return c.tell(ctx, http.MethodPost, migration(id)+"/cancel", map[string]bool{"removeTarget": remove})
}

// CutOver ends the copying: the source is shut down and the new machine takes
// its place.
func (c *Client) CutOver(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodPost, migration(id)+"/cutover", map[string]any{})
}

// ForceOff turns the source off as if it lost its power.
func (c *Client) ForceOff(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodPost, migration(id)+"/force-poweroff", nil)
}

// ChooseRoot says which disk holds the system.
func (c *Client) ChooseRoot(ctx context.Context, id, device string) error {
	return c.tell(ctx, http.MethodPost, migration(id)+"/root-choice", map[string]string{"root": device})
}

// TryAgain starts a migration that failed or was cancelled once more, and
// returns the new one.
func (c *Client) TryAgain(ctx context.Context, id string) (string, error) {
	return c.begin(ctx, migration(id)+"/retry", nil)
}

func (c *Client) begin(ctx context.Context, path string, body any) (string, error) {
	a, err := Send[data[struct {
		ID string `json:"jobId"`
	}]](ctx, c, http.MethodPost, path, body)
	return a.Data.ID, err
}

// TestOffer is what a test machine can use.
type TestOffer struct {
	Storages []struct {
		Name string  `json:"id"`
		Free float64 `json:"availBytes"`
	} `json:"storages"`
	Bridges []string `json:"bridges"`
	Memory  *float64 `json:"nodeAvailableMemoryMB"` // nil when not known
	Times   []int    `json:"maxSecChoices"`
	Usual   int      `json:"maxSecDefault"`
}

// TestOffer asks what a test machine can use.
func (c *Client) TestOffer(ctx context.Context, id string) (TestOffer, error) {
	return read[TestOffer](ctx, c, migration(id)+"/test")
}

// StartTest starts a machine from the copy so far. What it writes goes to a
// storage of its own and is gone when it ends. bridge "" gives it no network.
func (c *Client) StartTest(ctx context.Context, id, storage, bridge string, vlan, seconds int) error {
	body := map[string]any{"storage": storage, "bridge": nil, "maxSec": seconds}
	if bridge != "" {
		body["bridge"] = bridge
		if vlan != 0 {
			body["vlanTag"] = vlan
		}
	}
	return c.tell(ctx, http.MethodPost, migration(id)+"/test", body)
}

// EndTest removes the test machine, and the copying goes on.
func (c *Client) EndTest(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodDelete, migration(id)+"/test", nil)
}

// CopyLimit is how fast disks may be copied, in MB a second. 0 is no limit.
type CopyLimit struct {
	Rate     int       `json:"mbps"`
	Schedule *Schedule `json:"schedule,omitempty"`
}

// Schedule gives a limit other hours. Rest holds outside of them.
type Schedule struct {
	From string `json:"from"` // like 08:00
	To   string `json:"to"`
	Zone string `json:"tz"`
	Rest int    `json:"offHoursMbps"`
}

// CopyRate is the limit of a migration or a batch.
type CopyRate struct {
	Limit    *CopyLimit `json:"copyRateLimit"`
	Scope    string     `json:"scope"`       // "job", or "batch" when its batch has the limit
	PerHost  *int       `json:"perHostMbps"` // of each host of the source
	Now      *int       `json:"effectiveMbps"`
	Editable bool       `json:"editable"`
}

// CopyRate reads how fast a migration may copy.
func (c *Client) CopyRate(ctx context.Context, id string) (CopyRate, error) {
	return read[CopyRate](ctx, c, migration(id)+"/copy-rate")
}

// SetCopyRate changes how fast a migration may copy. nil is no limit.
func (c *Client) SetCopyRate(ctx context.Context, id string, limit *CopyLimit) error {
	return c.tell(ctx, http.MethodPatch, migration(id)+"/copy-rate", map[string]any{"copyRateLimit": limit})
}

// SyncInterval is how often changes are copied while a migration waits for its
// cutover, in seconds.
type SyncInterval struct {
	Seconds   int  `json:"syncIntervalSec"`
	Own       bool `json:"overridden"` // it differs from that of the source
	Usual     int  `json:"defaultSyncIntervalSec"`
	Suggested *int `json:"suggestedSyncIntervalSec"`
	Editable  bool `json:"editable"`
}

// SyncInterval reads how often a migration copies changes.
func (c *Client) SyncInterval(ctx context.Context, id string) (SyncInterval, error) {
	return read[SyncInterval](ctx, c, migration(id)+"/sync-interval")
}

// SetSyncInterval changes how often a migration copies changes. 0 is as usual
// for the source.
func (c *Client) SetSyncInterval(ctx context.Context, id string, seconds int) error {
	return c.tell(ctx, http.MethodPatch, migration(id)+"/sync-interval", map[string]any{"syncIntervalSec": orNull(seconds)})
}

func orNull(n int) any {
	if n == 0 {
		return nil
	}
	return n
}

// Tally counts migrations.
type Tally struct {
	Completed  int     `json:"completed"`
	Failed     int     `json:"failed"`
	Cancelled  int     `json:"cancelled"`
	Queued     int     `json:"queued"`
	InProgress int     `json:"inProgress"`
	Running    int     `json:"running"` // in a batch
	Sent       float64 `json:"bytesTransferred"`
}

// MigrationTally counts all migrations, by the id of the source and by its kind.
func (c *Client) MigrationTally(ctx context.Context) (bySource, byKind map[string]Tally, err error) {
	a, err := read[struct {
		Source map[string]Tally `json:"bySource"`
		Kind   map[string]Tally `json:"byType"`
	}](ctx, c, migrations+"/stats")
	return a.Source, a.Kind, err
}

// NetworkMap says where the cards on a network of VMware go.
type NetworkMap struct {
	Source string `json:"source"`
	Bridge string `json:"bridge"`
	VLAN   int    `json:"vlanTag,omitempty"`
}

func mapPath(source, target string) string {
	return migrations + "/network-maps?" + url.Values{"sourceConnectionId": {source}, "targetConnectionId": {target}}.Encode()
}

type networkMaps struct {
	All []NetworkMap `json:"networkMap"`
}

// NetworkMaps reads the networks that were stored for a VMware source and a
// cluster.
func (c *Client) NetworkMaps(ctx context.Context, source, target string) ([]NetworkMap, error) {
	a, err := read[networkMaps](ctx, c, mapPath(source, target))
	return a.All, err
}

// SetNetworkMaps stores all networks for a source and a cluster. None forgets
// them.
func (c *Client) SetNetworkMaps(ctx context.Context, source, target string, all []NetworkMap) error {
	return c.tell(ctx, http.MethodPut, migrations+"/network-maps", map[string]any{"sourceConnectionId": source, "targetConnectionId": target, "networkMap": append([]NetworkMap{}, all...)})
}

// DiskWish says what happens to a disk. An empty part is as for the others.
type DiskWish struct {
	Index    int    `json:"index"`
	Exclude  bool   `json:"exclude,omitempty"` // never the first
	Storage  string `json:"targetStorage,omitempty"`
	Bus      string `json:"bus,omitempty"` // "scsi" or "sata", for a warm migration
	Discard  *bool  `json:"discard,omitempty"`
	IOThread *bool  `json:"iothread,omitempty"`
	SSD      *bool  `json:"ssd,omitempty"`
}

// CardWish says where a network card goes.
type CardWish struct {
	Index   int    `json:"index"`
	Bridge  string `json:"bridge"`
	VLAN    int    `json:"vlanTag,omitempty"`
	Model   string `json:"model,omitempty"`
	Address string `json:"macMode,omitempty"` // "keep", "regenerate" or "custom"
	MAC     string `json:"mac,omitempty"`
}

// SizeWish changes the size of the new machine. 0 is as at the source.
type SizeWish struct {
	Cores    int   `json:"cores,omitempty"`
	Sockets  int   `json:"sockets,omitempty"`
	MemoryMB int   `json:"memoryMB,omitempty"`
	Keys     *bool `json:"efiPreEnrolledKeys,omitempty"` // Secure Boot can start
}

// MigrationPlan is how machines come over. What is empty is up to the server.
type MigrationPlan struct {
	Source   string `json:"sourceConnectionId"`
	Target   string `json:"targetConnectionId"`
	Storage  string `json:"targetStorage"`
	Way      string `json:"migrationType"`
	Transfer string `json:"transferMode,omitempty"` // "auto", "https", "sshfs" or "v2v"
	Start    bool   `json:"startAfterMigration"`
	CPU      string `json:"cpuType,omitempty"`
	Bridge   string `json:"networkBridge,omitempty"`
	VLAN     int    `json:"vlanTag,omitempty"`
	MACs     string `json:"macPolicy,omitempty"` // "keep" or "regenerate"

	Size     *SizeWish    `json:"hardware,omitempty"`
	Cards    []CardWish   `json:"nics,omitempty"`
	Networks []NetworkMap `json:"networkMap,omitempty"`

	Convert  *bool      `json:"convertGuest,omitempty"` // give the guest the drivers of Proxmox
	Cutover  string     `json:"cutoverMode,omitempty"`  // "auto" or "manual"
	Downtime int        `json:"downtimeBudgetSec,omitempty"`
	Interval int        `json:"syncIntervalSec,omitempty"`
	Limit    *CopyLimit `json:"copyRateLimit,omitempty"`
	Adapter  string     `json:"copyVmk,omitempty"` // of the ESXi host, to copy through
	Work     string     `json:"tempStorage,omitempty"`
	QCOW2    bool       `json:"convertDisksToQcow2,omitempty"` // rewrite the disks at the end, for snapshots
}

// Migrate is a machine to bring over.
type Migrate struct {
	MigrationPlan
	Machine    string     `json:"sourceVmId"`
	Name       string     `json:"sourceVmName,omitempty"`
	Node       string     `json:"targetNode"`
	VMID       int        `json:"targetVmid,omitempty"`
	Disks      []DiskWish `json:"disks,omitempty"`
	Files      []string   `json:"diskPaths,omitempty"` // of Hyper-V, as the node sees them
	Datacenter string     `json:"vcenterDatacenter,omitempty"`
	Cluster    string     `json:"vcenterCluster,omitempty"`
	Host       string     `json:"vcenterHost,omitempty"`
}

// Migrate starts to bring a machine over, and returns the id of the migration.
func (c *Client) Migrate(ctx context.Context, m Migrate) (string, error) {
	return c.begin(ctx, migrations, m)
}

// BatchMachine is one machine of a batch.
type BatchMachine struct {
	Machine    string  `json:"sourceVmId"`
	Name       string  `json:"sourceVmName,omitempty"`
	Node       string  `json:"targetNode"`
	Size       float64 `json:"diskBytes,omitempty"`
	Datacenter string  `json:"vcenterDatacenter,omitempty"`
	Cluster    string  `json:"vcenterCluster,omitempty"`
	Host       string  `json:"vcenterHost,omitempty"`
}

// NewBatch is several machines that come over with the same choices.
type NewBatch struct {
	MigrationPlan
	AtOnce   int            `json:"concurrency"`
	Machines []BatchMachine `json:"vms"`
}

// MigrateBatch starts to bring machines over, and returns the id of the batch.
func (c *Client) MigrateBatch(ctx context.Context, b NewBatch) (string, error) {
	a, err := Send[data[struct {
		ID string `json:"batchId"`
	}]](ctx, c, http.MethodPost, migrations+"/batches", b)
	return a.Data.ID, problemsIn(err)
}

// problemsIn adds what is wrong with each machine or node to a refusal.
func problemsIn(err error) error {
	var e *Error
	if !errors.As(err, &e) {
		return err
	}
	var said struct {
		Problems []struct {
			Message string `json:"message"`
		} `json:"problems"`
	}
	if json.Unmarshal(e.Body, &said) == nil {
		for _, p := range said.Problems {
			if p.Message != "" && !strings.Contains(e.Message, p.Message) {
				e.Message += "\n" + p.Message
			}
		}
	}
	return e
}

// MigrationBatch is several machines on their way.
type MigrationBatch struct {
	ID      string      `json:"id"`
	Source  string      `json:"sourceConnectionId"`
	Kind    string      `json:"sourceType"`
	Target  string      `json:"targetConnectionId"`
	AtOnce  int         `json:"concurrency"`
	Limit   *CopyLimit  `json:"copyRateLimit"`
	Status  string      `json:"status"` // running, paused, cancelled or completed
	Created time.Time   `json:"createdAt"`
	Total   int         `json:"total"`
	Counts  Tally       `json:"counts"`
	Jobs    []Migration `json:"jobs"`
	Way     string      `json:"-"` // of all its migrations
}

// Open reports whether a batch still starts machines, or can.
func (b MigrationBatch) Open() bool { return b.Status == "running" || b.Status == "paused" }

// Batches lists the batches.
func (c *Client) Batches(ctx context.Context) ([]MigrationBatch, error) {
	return read[[]MigrationBatch](ctx, c, migrations+"/batches")
}

func batch(id string) string { return migrations + "/batches/" + url.PathEscape(id) }

// Batch reads a batch with its migrations, without their logs. last is the
// batch as it was before, so that the server need not send the logs, or nil.
func (c *Client) Batch(ctx context.Context, id string, last *MigrationBatch) (MigrationBatch, error) {
	path := batch(id)
	if last != nil {
		seen := make([]string, len(last.Jobs))
		for i, j := range last.Jobs {
			seen[i] = strconv.Itoa(j.Lines)
		}
		path += "?logsAfter=" + strings.Join(seen, ",")
	}
	b, err := read[MigrationBatch](ctx, c, path)
	if err != nil {
		return b, err
	}
	// The server tells the way only with a single migration.
	if last != nil {
		b.Way = last.Way
	}
	if b.Way == "" && len(b.Jobs) > 0 {
		one, err := c.Migration(ctx, b.Jobs[0].ID, b.Jobs[0].Lines)
		if err != nil {
			return b, err
		}
		b.Way = one.Chosen.Way
	}
	for i := range b.Jobs {
		b.Jobs[i].Log, b.Jobs[i].Chosen.Way = nil, b.Way
	}
	b.Total = len(b.Jobs)
	return b, nil
}

// PauseBatch starts no more machines. Those on their way go on.
func (c *Client) PauseBatch(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodPost, batch(id)+"/pause", nil)
}

// ResumeBatch starts machines again.
func (c *Client) ResumeBatch(ctx context.Context, id string) error {
	return c.tell(ctx, http.MethodPost, batch(id)+"/resume", nil)
}

// CancelWaiting cancels the machines of a batch that have not begun, and tells
// how many there were.
func (c *Client) CancelWaiting(ctx context.Context, id string) (int, error) {
	a, err := Send[data[struct {
		N int `json:"cancelled"`
	}]](ctx, c, http.MethodPost, batch(id)+"/cancel-queued", nil)
	return a.Data.N, err
}

// Unreached is a migration of a batch that a change did not reach.
type Unreached struct {
	ID     string `json:"jobId"`
	Name   string `json:"sourceVmName"`
	Status string `json:"status"`
	Error  string `json:"error"`
}

// CutBatchOver cuts over some migrations of a batch, or all without ids, and
// tells how many it reached.
func (c *Client) CutBatchOver(ctx context.Context, id string, jobs []string) (int, []Unreached, error) {
	return c.some(ctx, http.MethodPost, batch(id)+"/cutover", jobs, map[string]any{})
}

// SetBatchInterval changes how often some migrations of a batch copy changes,
// or all without ids. 0 is as usual for the source.
func (c *Client) SetBatchInterval(ctx context.Context, id string, jobs []string, seconds int) (int, []Unreached, error) {
	return c.some(ctx, http.MethodPost, batch(id)+"/sync-interval", jobs, map[string]any{"syncIntervalSec": orNull(seconds)})
}

func (c *Client) some(ctx context.Context, method, path string, jobs []string, body map[string]any) (int, []Unreached, error) {
	if len(jobs) > 0 {
		body["jobIds"] = jobs
	}
	a, err := Send[data[struct {
		Requested []string    `json:"requested"`
		Updated   []string    `json:"updated"`
		Skipped   []Unreached `json:"skipped"`
	}]](ctx, c, method, path, body)
	return len(a.Data.Requested) + len(a.Data.Updated), a.Data.Skipped, err
}

// SetBatchRate changes how fast a batch may copy. nil is no limit.
func (c *Client) SetBatchRate(ctx context.Context, id string, limit *CopyLimit) error {
	return c.tell(ctx, http.MethodPost, batch(id)+"/copy-rate", map[string]any{"copyRateLimit": limit})
}
