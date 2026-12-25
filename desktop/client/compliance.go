package client

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"time"
)

const compliance = "/api/v1/compliance"

// Audited is a Proxmox or a Kubernetes cluster the server can check.
type Audited struct {
	ID, Name   string
	Kubernetes bool
}

func (t Audited) path(rest string) string {
	kind := "/hardening/"
	if t.Kubernetes {
		kind = "/kubernetes/"
	}
	return compliance + kind + url.PathEscape(t.ID) + rest
}

// Audited lists them. It fails only when neither kind can be read.
func (c *Client) Audited(ctx context.Context) (out []Audited, err error) {
	all, err := c.Connections(ctx)
	for _, v := range all {
		if v.Kind == "pve" {
			out = append(out, Audited{ID: v.ID, Name: v.Name})
		}
	}
	more, second := Get[struct {
		Clusters []Named `json:"clusters"`
	}](ctx, c, compliance+"/kubernetes")
	for _, v := range more.Clusters {
		out = append(out, Audited{v.ID, v.Name, true})
	}
	if err == nil || second == nil && len(out) > 0 {
		return out, nil
	}
	return nil, err
}

// Results of a check.
const (
	Passed   = "pass"
	Failed   = "fail"
	Warned   = "warning"
	Skipped  = "skip"
	Accepted = "accepted" // it fails, and someone took the risk
)

// Check is what a check found.
type Check struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Group    string `json:"category"`
	Severity string `json:"severity"` // critical, high, medium or low
	Status   string `json:"status"`
	About    string `json:"entity"`
	Details  string `json:"details"`
	Accepted *struct {
		Why   string     `json:"justification"`
		By    string     `json:"acceptedBy"`
		At    time.Time  `json:"acceptedAt"`
		Until *time.Time `json:"expiresAt"`
	} `json:"acceptance"`

	// Of a Kubernetes cluster: how many objects were looked at, how many fail,
	// and the first of these.
	Total    int `json:"total"`
	Affected int `json:"affected"`
	Findings []struct {
		Kind      string `json:"kind"`
		Namespace string `json:"namespace"`
		Name      string `json:"name"`
		Container string `json:"container"`
		Detail    string `json:"detail"`
	} `json:"findings"`

	Advice string `json:"-"`
}

// Hardening is how well a cluster or one of its nodes is protected.
type Hardening struct {
	Checks    []Check   `json:"checks"`
	At        time.Time `json:"scannedAt"`
	Collected time.Time `json:"collectedAt"` // At of a Kubernetes cluster
	Selection string    `json:"profileId"`   // the checks that count, or "" for all
	Summary   struct {
		Score    int `json:"score"` // of 100
		Passed   int `json:"passed"`
		Failed   int `json:"failed"`
		Warnings int `json:"warnings"`
		Skipped  int `json:"skipped"`
		Accepted int `json:"accepted"`
	} `json:"summary"`
	SSH struct {
		Answered int  `json:"available"`
		Nodes    int  `json:"total"`
		On       bool `json:"enabled"`
	} `json:"sshStatus"`
	Cut []string `json:"truncated"` // lists that were too long to read
}

// Hardening checks a cluster, or one node of it when node is not "". again reads
// the cluster now, and not what the server read a few minutes ago.
func (c *Client) Hardening(ctx context.Context, t Audited, node string, again bool) (Hardening, error) {
	q := url.Values{}
	if node != "" {
		q.Set("node", node)
	}
	if again {
		q.Set("refresh", "1")
	}
	a, err := Get[Hardening](ctx, c, t.path("?"+q.Encode()))
	if t.Kubernetes {
		a.At = a.Collected
	}
	for i := range a.Checks {
		a.Checks[i].Name, a.Checks[i].Advice = describe(a.Checks[i].ID, a.Checks[i].Name)
	}
	return a, unreadable(err)
}

func describe(id, name string) (called, advice string) {
	for _, all := range [][]Known{KnownChecks, KnownClusterChecks} {
		if i := slices.IndexFunc(all, func(k Known) bool { return k.ID == id }); i >= 0 {
			return all[i].Name, all[i].Advice
		}
	}
	return name, ""
}

// unreadable says in words why a Kubernetes cluster was not checked. The server
// answers with a code.
func unreadable(err error) error {
	var no *Error
	if errors.As(err, &no) && unreadWords[no.Message] != "" {
		no.Message = unreadWords[no.Message]
	}
	return err
}

var unreadWords = map[string]string{
	"forbidden":   "The account of this server may not read everything that the checks need.",
	"auth_failed": "The cluster refused the account of this server.",
	"unreachable": "The cluster could not be reached.",
	"config":      "The settings of the cluster are not valid.",
	"generic":     "The cluster could not be read.",
}

// Accept takes the risk of a check that fails, until a day or for good.
func (c *Client) Accept(ctx context.Context, t Audited, check, why string, until *time.Time) error {
	return c.tell(ctx, http.MethodPost, t.path("/acceptances"), struct {
		Check string     `json:"check_id"`
		Why   string     `json:"justification"`
		Until *time.Time `json:"expires_at"`
	}{check, why, until})
}

// Withdraw makes a check count again.
func (c *Client) Withdraw(ctx context.Context, t Audited, check string) error {
	return c.tell(ctx, http.MethodDelete, t.path("/acceptances?checkId="+url.QueryEscape(check)), nil)
}

// Frameworks are the security standards the server knows, by id.
var Frameworks = []Named{{"nist-800-53-r5", "NIST SP 800-53, revision 5"}, {"nist-800-171-r3", "NIST SP 800-171, revision 3"}, {"cmmc-l2", "CMMC, level 2"},
	{"iso-27001-2022", "ISO/IEC 27001, 2022"}, {"cis-controls-v8-1", "CIS Controls, version 8.1"}, {"cis-kubernetes", "CIS Kubernetes Benchmark, version 1.9"}}

// Control is one demand of a framework.
type Control struct {
	ID     string  `json:"id"`
	Title  string  `json:"title"`
	Family string  `json:"family"`
	Status string  `json:"status"` // satisfied, partial, failed or not_assessed
	Checks []Check `json:"checks"`
}

// Standing is how a cluster does by one framework.
type Standing struct {
	Framework string    `json:"frameworkId"`
	Score     *int      `json:"score"` // nil when no check is about it
	Satisfied int       `json:"satisfied"`
	Partial   int       `json:"partial"`
	Failed    int       `json:"failed"`
	Assessed  int       `json:"assessedControls"` // the others need a person to look
	Total     int       `json:"totalControls"`
	Controls  []Control `json:"controls"`
}

// Name is the name of the framework.
func (s Standing) Name() string {
	if i := slices.IndexFunc(Frameworks, func(n Named) bool { return n.ID == s.Framework }); i >= 0 {
		return Frameworks[i].Name
	}
	return s.Framework
}

// Standings sets a cluster against every framework.
func (c *Client) Standings(ctx context.Context, t Audited) ([]Standing, error) {
	path := t.path("/frameworks")
	if !t.Kubernetes {
		path = compliance + "/frameworks?connectionId=" + url.QueryEscape(t.ID)
	}
	all, err := read[[]Standing](ctx, c, path)
	for _, s := range all {
		for _, v := range s.Controls {
			for i := range v.Checks {
				v.Checks[i].Name, _ = describe(v.Checks[i].ID, v.Checks[i].Name)
			}
		}
	}
	return all, unreadable(err)
}

var errNoPrinter = &Error{Message: "This server cannot make PDF files. Its administrator must run the report service and set PROXCENTER_REPORTING_URL."}

// Report makes a report of a cluster by a framework, as a PDF file. The server
// makes it in the background, which can take minutes.
func (c *Client) Report(ctx context.Context, t Audited, framework string) (name string, pdf []byte, err error) {
	ctx, cancel := context.WithTimeout(ctx, 16*time.Minute) // the server gives up after 15
	defer cancel()
	type report struct {
		ID     string `json:"id"`
		Status string `json:"status"`
		Error  string `json:"error"`
		File   string `json:"filename"`
	}
	target := map[string]string{"frameworkId": framework, "connectionId": t.ID}
	if t.Kubernetes {
		target = map[string]string{"frameworkId": framework, "clusterId": t.ID}
	}
	started, err := Send[data[report]](ctx, c, http.MethodPost, compliance+"/report-jobs", target)
	if err != nil {
		return "", nil, err
	}
	r := started.Data
	path := compliance + "/report-jobs/" + url.PathEscape(r.ID)
	for wait := 100 * time.Millisecond; r.Status == "running"; wait = min(2*wait, 3*time.Second) {
		select {
		case <-ctx.Done():
			return "", nil, &Error{Message: "The report takes too long."}
		case <-time.After(wait):
		}
		if r, err = read[report](ctx, c, path); err != nil {
			return "", nil, err
		}
	}
	switch {
	case r.Status != "done" && r.Error == "PDF renderer not configured (PROXCENTER_REPORTING_URL unset)":
		return "", nil, errNoPrinter
	case r.Status != "done":
		return "", nil, unreadable(&Error{Message: r.Error})
	}
	pdf, err = c.file(ctx, path+"/download")
	return r.File, pdf, err
}

// SignInRules are the security policies of the server.
type SignInRules struct {
	PasswordLength int  `json:"password_min_length"`
	Uppercase      bool `json:"password_require_uppercase"`
	Lowercase      bool `json:"password_require_lowercase"`
	Digits         bool `json:"password_require_numbers"`
	Special        bool `json:"password_require_special"`
	SessionMinutes int  `json:"session_timeout_minutes"`   // 0 for never
	Sessions       int  `json:"session_max_concurrent"`    // of one user, 0 for any number
	Attempts       int  `json:"login_max_failed_attempts"` // on an account, 0 for any number
	LockMinutes    int  `json:"login_lockout_duration_minutes"`
	AddressTries   int  `json:"login_ip_max_failed_attempts"` // from an address, 0 for any number
	Proxies        int  `json:"login_trusted_proxies"`        // between users and the server
	AuditDays      int  `json:"audit_retention_days"`
	AuditCleanup   bool `json:"audit_auto_cleanup"`
	SecondFactor   bool `json:"require_2fa_for_super_admin"`
	KeepMinutes    int  `json:"compliance_cache_minutes"`     // what the checks read
	AtOnce         int  `json:"compliance_guest_concurrency"` // guests the checks read
}

// SignInRules reads them.
func (c *Client) SignInRules(ctx context.Context) (SignInRules, error) {
	return read[SignInRules](ctx, c, compliance+"/policies")
}

// SetSignInRules saves them.
func (c *Client) SetSignInRules(ctx context.Context, r SignInRules) error {
	return c.tell(ctx, http.MethodPut, compliance+"/policies", r)
}

// Weighed is a check of a selection.
type Weighed struct {
	ID      string  `json:"check_id"`
	On      flag    `json:"enabled"` // only those that are on leave this package
	Weight  float64 `json:"weight"`
	Control *string `json:"control_ref"`
	Group   *string `json:"category"`
}

// Selection is a compliance profile: the checks that count, and how much.
type Selection struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Used        flag      `json:"is_active"`
	Cluster     string    `json:"connection_id"` // or "" for every cluster
	Checks      []Weighed `json:"checks"`
}

const selections = compliance + "/profiles"

// Selections lists them, without their checks.
func (c *Client) Selections(ctx context.Context) ([]Selection, error) {
	return read[[]Selection](ctx, c, selections)
}

// Selection reads one with its checks.
func (c *Client) Selection(ctx context.Context, id string) (Selection, error) {
	v, err := read[Selection](ctx, c, selections+"/"+url.PathEscape(id))
	v.Checks = slices.DeleteFunc(v.Checks, func(w Weighed) bool { return !bool(w.On) })
	return v, err
}

// SaveSelection makes a selection, or changes the one with its id. The cluster
// of one that exists stays.
func (c *Client) SaveSelection(ctx context.Context, v Selection) error {
	if v.ID == "" {
		made, err := Send[data[Selection]](ctx, c, http.MethodPost, selections, map[string]string{"name": v.Name, "description": v.Description, "connection_id": v.Cluster})
		if err != nil {
			return err
		}
		v.ID = made.Data.ID
	}
	checks := append([]Weighed{}, v.Checks...)
	for i := range checks {
		checks[i].On = true
	}
	return c.tell(ctx, http.MethodPut, selections+"/"+url.PathEscape(v.ID), map[string]any{"name": v.Name, "description": v.Description, "checks": checks})
}

// DeleteSelection deletes one.
func (c *Client) DeleteSelection(ctx context.Context, v Selection) error {
	return c.tell(ctx, http.MethodDelete, selections+"/"+url.PathEscape(v.ID), nil)
}

// UseSelection makes one count for its cluster, or for all. use is false to
// count every check again.
func (c *Client) UseSelection(ctx context.Context, v Selection, use bool) error {
	id := v.ID
	if !use {
		id = "none"
	}
	return c.tell(ctx, http.MethodPost, selections+"/"+url.PathEscape(id)+"/activate", map[string]string{"connection_id": v.Cluster})
}

// Lock keeps an account or an address from signing in, after too many wrong
// passwords.
type Lock struct {
	Kind   string    `json:"kind"` // account, ip or totp
	Key    string    `json:"key"`
	Name   string    `json:"label"`
	Failed int       `json:"failedCount"`
	Until  time.Time `json:"lockedUntil"`
}

// Locks lists those that hold now.
func (c *Client) Locks(ctx context.Context) ([]Lock, error) {
	return read[[]Lock](ctx, c, compliance+"/login-lockouts")
}

// Unlock ends one.
func (c *Client) Unlock(ctx context.Context, l Lock) error {
	return c.tell(ctx, http.MethodDelete, compliance+"/login-lockouts?"+url.Values{"kind": {l.Kind}, "key": {l.Key}}.Encode(), nil)
}
