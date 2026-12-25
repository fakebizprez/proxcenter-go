package client

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// RecoveryPlan says how copied guests start on the other cluster.
type RecoveryPlan struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Source     string          `json:"source"`
	SourceName string          `json:"sourceName"`
	Target     string          `json:"target"`
	TargetName string          `json:"targetName"`
	Groups     []RecoveryGroup `json:"groups"`
	Networks   []RecoveryNet   `json:"networks"`
	Isolated   string          `json:"isolated"` // the bridge of a rehearsal, "" for no network
	Settle     int             `json:"settleSeconds"`
	Shutdown   int             `json:"shutdownSeconds"`
	Runs       []RecoveryRun   `json:"runs"`
}

// RecoveryGroup is some guests that start together.
type RecoveryGroup struct {
	Name   string `json:"name"`
	Wait   int    `json:"wait"` // seconds before the next group
	Guests []int  `json:"guests"`
}

// RecoveryNet says which bridge takes the place of one of the source.
type RecoveryNet struct {
	From string `json:"from"`
	To   string `json:"to"`
	Tag  int    `json:"tag,omitempty"` // the VLAN there, 0 for the same
}

// The kinds of a run.
const (
	Rehearsal = "rehearsal"
	Relocate  = "move"
	Emergency = "emergency"
)

// RecoveryRun is one run of a plan. Steps are only there when it is read alone.
type RecoveryRun struct {
	ID       string         `json:"id"`
	Kind     string         `json:"kind"`
	Status   string         `json:"status"` // running, waiting, interrupted, done, failed or ended
	By       *string        `json:"by"`
	Created  time.Time      `json:"createdAt"`
	Finished *time.Time     `json:"finishedAt"`
	Error    *string        `json:"error"`
	Ending   bool           `json:"ending"`
	Steps    []RecoveryStep `json:"steps"`
}

// Open reports whether the run is not over.
func (r RecoveryRun) Open() bool {
	return r.Status == "running" || r.Status == "waiting" || r.Status == "interrupted"
}

// Current is the step that a person has to decide about, or nil.
func (r RecoveryRun) Current() *RecoveryStep {
	for i := range r.Steps {
		if s := &r.Steps[i]; s.Status != "done" && s.Status != "skipped" && (r.Kind != Rehearsal || s.Status != "failed" || s.Kind == "remove") {
			return s
		}
	}
	return nil
}

// RecoveryStep is one thing that a run does.
type RecoveryStep struct {
	Position int    `json:"position"`
	Kind     string `json:"kind"`
	VMID     *int   `json:"vmid"`
	Title    string `json:"title"`
	Status   string `json:"status"`
	Detail   struct {
		Machine int    `json:"machine"`
		Node    string `json:"node"`
		Note    string `json:"note"`
		Proof   string `json:"proof"` // agent or ran
	} `json:"detail"`
	Error *string `json:"error"`
}

// Readiness is what a person has to know before a run.
type Readiness struct {
	Source string `json:"source"` // answers or silent
	Guests []struct {
		VMID     int        `json:"vmid"`
		Name     string     `json:"name"`
		Taken    *time.Time `json:"taken"`
		Late     bool       `json:"late"`
		Runs     bool       `json:"runs"` // on the source
		Problems []string   `json:"problems"`
	} `json:"guests"`
}

const (
	recovery     = "/api/v1/recovery/plans"
	recoveryRuns = "/api/v1/recovery/runs"
)

// RecoveryPlans lists the plans with their last runs.
func (c *Client) RecoveryPlans(ctx context.Context) ([]RecoveryPlan, error) {
	return read[[]RecoveryPlan](ctx, c, recovery)
}

// SaveRecovery makes or changes a plan.
func (c *Client) SaveRecovery(ctx context.Context, p RecoveryPlan) error {
	method, path := http.MethodPost, recovery
	if p.ID != "" {
		method, path = http.MethodPut, recovery+"/"+url.PathEscape(p.ID)
	}
	_, err := Send[struct{}](ctx, c, method, path, map[string]any{"name": p.Name, "source": p.Source, "target": p.Target, "groups": p.Groups, "networks": append([]RecoveryNet{}, p.Networks...), "isolated": p.Isolated, "settleSeconds": p.Settle, "shutdownSeconds": p.Shutdown})
	return err
}

// DeleteRecovery deletes a plan. No machine changes.
func (c *Client) DeleteRecovery(ctx context.Context, plan string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, recovery+"/"+url.PathEscape(plan), nil)
	return err
}

// CheckRecovery looks at the copies and the source of a plan.
func (c *Client) CheckRecovery(ctx context.Context, plan string) (Readiness, error) {
	return read[Readiness](ctx, c, recovery+"/"+url.PathEscape(plan)+"/check")
}

// Recover starts a run and returns its id. confirm is the name of the plan as a
// person typed it, for an emergency. pause lets people look at a rehearsal
// before it cleans up.
func (c *Client) Recover(ctx context.Context, plan, kind, confirm string, pause bool) (string, error) {
	a, err := Send[data[struct {
		ID string `json:"id"`
	}]](ctx, c, http.MethodPost, recovery+"/"+url.PathEscape(plan)+"/runs", map[string]any{"kind": kind, "confirm": confirm, "pause": pause})
	return a.Data.ID, err
}

// Recovery reads a run with its steps.
func (c *Client) Recovery(ctx context.Context, run string) (RecoveryRun, error) {
	return read[RecoveryRun](ctx, c, recoveryRuns+"/"+url.PathEscape(run))
}

// GoOn continues a run at a step. do is go, leave or anyway. once does only this
// step.
func (c *Client) GoOn(ctx context.Context, run string, step int, do string, once bool) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, recoveryRuns+"/"+url.PathEscape(run)+"/continue", map[string]any{"do": do, "once": once, "step": step})
	return err
}

// PauseRecovery stops a run where it is.
func (c *Client) PauseRecovery(ctx context.Context, run string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, recoveryRuns+"/"+url.PathEscape(run)+"/pause", nil)
	return err
}

// EndRecovery gives up a run.
func (c *Client) EndRecovery(ctx context.Context, run string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, recoveryRuns+"/"+url.PathEscape(run)+"/end", nil)
	return err
}
