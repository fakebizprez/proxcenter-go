package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// DrillPlace is where a backup is tried out.
type DrillPlace struct {
	Cluster string `json:"connection"`
	Storage string `json:"storage"` // that has the backups
	Node    string `json:"node"`
	Target  string `json:"targetStorage"`
	First   int    `json:"firstNumber,omitempty"`
	Settle  int    `json:"settleSeconds,omitempty"`
}

// Drill is one restore of a backup into a temporary machine.
type Drill struct {
	ID       string     `json:"id"`
	Cluster  string     `json:"connection"`
	VMID     int        `json:"vmid"`
	Name     string     `json:"name"`
	Storage  string     `json:"storage"`
	Node     string     `json:"node"`
	Target   string     `json:"targetStorage"`
	Status   string     `json:"status"` // queued, running, done, failed, interrupted or stopped
	BackupAt *time.Time `json:"backupAt"`
	Machine  *int       `json:"machine"`
	Left     *string    `json:"left"` // why the machine is still there
	Missing  []string   `json:"missing"`
	Proof    *string    `json:"proof"` // agent or ran
	Note     *string    `json:"note"`
	Picture  bool       `json:"picture"`
	Error    *string    `json:"error"`
	By       *string    `json:"by"`
	Created  time.Time  `json:"createdAt"`
	Finished *time.Time `json:"finishedAt"`
}

// Proven is a guest with what its drills showed.
type Proven struct {
	Cluster     string     `json:"connection"`
	ClusterName string     `json:"connectionName"`
	VMID        int        `json:"vmid"`
	Kind        string     `json:"type"`
	Name        string     `json:"name"`
	Gone        bool       `json:"gone"`
	At          *time.Time `json:"provenAt"`
	Backup      *time.Time `json:"provenBackupAt"`
	Last        *Drill     `json:"last"`
}

// DrillPlan does drills by a schedule.
type DrillPlan struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	ClusterName string `json:"connectionName"`
	DrillPlace
	Guests   []int      `json:"guests"` // nil for all with a backup
	AtOnce   int        `json:"atOnce"` // how many each time, 0 for all
	Schedule Timetable  `json:"schedule"`
	Enabled  bool       `json:"enabled"`
	Next     *time.Time `json:"nextAt"`
	Problem  *string    `json:"problem"`
}

const (
	drills     = "/api/v1/drills"
	drillPlans = "/api/v1/drill-plans"
)

// Drills lists the last drills.
func (c *Client) Drills(ctx context.Context) ([]Drill, error) { return read[[]Drill](ctx, c, drills) }

// Proofs lists the guests with their proven backups, and the clusters that did
// not answer.
func (c *Client) Proofs(ctx context.Context) (all []Proven, silent []string, err error) {
	a, err := read[struct {
		Guests []Proven `json:"guests"`
		Silent []struct {
			Name string `json:"name"`
		} `json:"silent"`
	}](ctx, c, drills+"/guests")
	for _, s := range a.Silent {
		silent = append(silent, s.Name)
	}
	return a.Guests, silent, err
}

// StartDrill tries out the newest backup of a guest.
func (c *Client) StartDrill(ctx context.Context, at DrillPlace, vmid int) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, drills, struct {
		DrillPlace
		VMID int `json:"vmid"`
	}{at, vmid})
	return err
}

// StopDrill stops a drill. Its machine is deleted.
func (c *Client) StopDrill(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, drills+"/"+url.PathEscape(id)+"/stop", nil)
	return err
}

// CleanDrill tries again to delete the machine that a drill left.
func (c *Client) CleanDrill(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, drills+"/"+url.PathEscape(id)+"/remove", nil)
	return err
}

// DrillPicture reads the picture of the screen of a drill.
func (c *Client) DrillPicture(ctx context.Context, id string) ([]byte, error) {
	return c.file(ctx, drills+"/"+url.PathEscape(id)+"/screenshot")
}

// DrillPlans lists the plans.
func (c *Client) DrillPlans(ctx context.Context) ([]DrillPlan, error) {
	return read[[]DrillPlan](ctx, c, drillPlans)
}

// SaveDrillPlan makes or changes a plan.
func (c *Client) SaveDrillPlan(ctx context.Context, p DrillPlan) error {
	method, path := http.MethodPost, drillPlans
	if p.ID != "" {
		method, path = http.MethodPut, drillPlans+"/"+url.PathEscape(p.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, struct {
		Name string `json:"name"`
		DrillPlace
		Guests   []int     `json:"guests"`
		AtOnce   int       `json:"atOnce"`
		Schedule Timetable `json:"schedule"`
		Enabled  bool      `json:"enabled"`
	}{p.Name, p.DrillPlace, p.Guests, p.AtOnce, p.Schedule, p.Enabled})
	return err
}

// DeleteDrillPlan deletes a plan. The results of its drills stay.
func (c *Client) DeleteDrillPlan(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, drillPlans+"/"+url.PathEscape(id), nil)
	return err
}

// RunDrillPlan does the drills of a plan now.
func (c *Client) RunDrillPlan(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, drillPlans+"/"+url.PathEscape(id)+"/run", nil)
	return err
}
