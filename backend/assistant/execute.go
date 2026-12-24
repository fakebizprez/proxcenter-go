package assistant

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/principal"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

const (
	longestConversationID = 200
	longestRun            = 10 * time.Minute // of the route behind an action
)

// denial is why an action does not run.
type denial struct {
	status  int
	code    string
	message string
	checks  []check
}

func (d *denial) Error() string { return d.message }

func (d *denial) body() object {
	return o("ok", false, "code", d.code, "message", d.message, "checks", when(d.checks != nil, d.checks))
}

func deny(status int, code, format string, a ...any) *denial {
	return &denial{status: status, code: code, message: fmt.Sprintf(format, a...)}
}

var errInternal = deny(http.StatusInternalServerError, "internal-error", "The action could not be run. Try again.")

// approved is a card this server signed for the caller, who now confirms it.
type approved struct {
	card
	conversation string
	confirmed    bool
}

// execute does what a card says. It is the only way anything the assistant
// proposed ever happens: every check is made again, and then the route behind
// the usual button does it, with the rights of the caller.
func (a *assistant) execute(c *api.Call) error {
	if err := c.NotIaaS(); err != nil {
		return err
	}
	v, no := a.read(c)
	if no != nil {
		if no == errInternal {
			return c.JSON(no.status, no.body())
		}
		// Nothing the card says is recorded: it may be made up.
		if _, err := c.Audit.Record(c.Context(), audit.Entry{Action: "ai.action", Category: "automation", ResourceType: "ai_action", Status: audit.Failure, Error: no.message,
			Details: map[string]any{"via": "assistant", "outcome": "refused", "code": no.code, "httpStatus": no.status}}); err != nil {
			c.Log.Error("cannot record a refused action", "error", err)
		}
		return c.JSON(no.status, no.body())
	}
	if v.expired() {
		v.record(c, "refused", http.StatusBadRequest, "expired", "This card expired.")
		return c.JSON(http.StatusBadRequest, deny(http.StatusBadRequest, "expired", "This card expired: ask the assistant again.").body())
	}
	status, answer, err := v.run(c, a)
	if err == nil {
		return c.JSON(status, answer)
	}
	if !errors.As(err, &no) {
		c.Log.Error("cannot run an action of the assistant", "error", err)
		no = errInternal
	}
	v.record(c, "refused", no.status, no.code, no.message)
	return c.JSON(no.status, no.body())
}

// read returns the card of a request, once it is known to be one of ours for
// this user in this conversation.
func (a *assistant) read(c *api.Call) (approved, *denial) {
	if _, err := c.Scope("connection.view"); err != nil {
		var refusal *api.Refusal
		if errors.As(err, &refusal) {
			return approved{}, deny(refusal.Status, "forbidden", "%s", refusal.Error())
		}
		c.Log.Error("cannot check who runs an action", "error", err)
		return approved{}, errInternal
	}
	if c.Caller.Kind != principal.Session || c.Caller.UserID == "" {
		return approved{}, deny(http.StatusForbidden, "session-required", "Approved actions can only be executed from a signed-in session.")
	}
	var body struct {
		Card         any `json:"card"`
		Conversation any `json:"conversationId"`
		Confirmed    any `json:"confirmed"`
	}
	d := json.NewDecoder(c.R.Body)
	err := d.Decode(&body)
	sent, _ := body.Card.(row)
	conversation, _ := body.Conversation.(string)
	if err != nil || d.More() || sent == nil || conversation == "" || units(conversation) > longestConversationID {
		return approved{}, deny(http.StatusBadRequest, "bad-request", "Send { card, conversationId, confirmed? }.")
	}
	s, err := newSigner(c.Keys.Pepper())
	if err != nil {
		c.Log.Error("cannot check the card of an action", "error", err)
		return approved{}, errInternal
	}
	signed, ok := s.verify(sent, binding{c.Caller.UserID, c.Caller.Tenant, conversation})
	if !ok {
		return approved{}, deny(http.StatusBadRequest, "bad-signature", "This card was not issued to you in this conversation, or it was altered.")
	}
	return approved{signed, conversation, body.Confirmed == true}, nil
}

// record writes the row of a card. It must not turn the answer about an action
// that ran into an error.
func (v approved) record(c *api.Call, outcome string, status int, code, problem string) bool {
	e := audit.Entry{Action: "ai.action", UserID: c.Caller.UserID, ResourceType: v.Target.GuestKind, ResourceName: v.Target.Name, Status: audit.Failure, Error: head(problem, 500)}
	switch v.Kind {
	case hostKind:
		e.Category = "nodes"
	case "backup_add":
		e.Category = "backups"
	case "drs_apply":
		e.Category = "automation"
	default:
		e.Category = map[bool]string{true: "containers", false: "vms"}[v.Target.GuestKind == "lxc"]
	}
	if v.Kind == hostKind {
		e.ResourceType, e.ResourceID = "node", v.Target.Node
	} else if v.Target.VMID != nil {
		e.ResourceID = fmt.Sprint(*v.Target.VMID)
	}
	if outcome == "dispatched" && status >= 200 && status < 300 {
		e.Status, e.Error = audit.Success, ""
	}
	e.Details = map[string]any{"via": "assistant", "conversationId": v.conversation, "actionId": v.ID, "kind": v.Kind, "outcome": outcome, "httpStatus": status, "target": v.String()}
	if v.Plan != "" {
		e.Details["planId"], e.Details["step"] = v.Plan, v.Step
	}
	if code != "" {
		e.Details["code"] = code
	}
	_, err := c.Audit.Record(c.Context(), e)
	if err != nil {
		c.Log.Error("cannot record an action of the assistant", "action", v.ID, "outcome", outcome, "error", err)
	}
	return err == nil
}

// count counts the actions this user ran that a condition on the details picks.
// The conversation is named by the browser, so it says nothing without the user.
func (v approved) count(c *api.Call, where string, args ...any) (n int, err error) {
	err = c.DB.QueryRow(c.Context(), `SELECT count(*) FROM audit_logs WHERE tenant_id = $1 AND user_id = $2 AND action = 'ai.action' AND status = 'success' AND details->>'outcome' = 'dispatched' AND `+where,
		append([]any{c.Caller.Tenant, c.Caller.UserID}, args...)...).Scan(&n)
	return n, err
}

// run makes every check again, and then does it.
func (v approved) run(c *api.Call, a *assistant) (int, object, error) {
	// One action of a conversation at a time, over all servers: a second click
	// waits, and then finds that it was done.
	leave, err := v.enter(c)
	if err != nil {
		return 0, nil, err
	}
	defer leave()
	allowed, err := actionsOf(c)
	if err != nil {
		return 0, nil, err
	}
	if !slices.Contains(allowed.Kinds(), v.Kind) {
		return 0, nil, deny(http.StatusForbidden, "action-disabled", `The "%s" action is not enabled in the assistant settings.`, v.Kind)
	}
	if !v.confirmed && (v.Tier == "disruptive" || tierOf(v.Kind, v.Target) == "disruptive") {
		return 0, nil, deny(http.StatusBadRequest, "confirmation-required", "Confirm first: %s.", v)
	}
	errDone := deny(http.StatusConflict, "already-executed", "This action was already executed.")
	if n, err := v.count(c, `details->>'actionId' = $3`, v.ID); err != nil || n > 0 {
		return 0, nil, cmp.Or[error](err, errDone)
	}
	n, err := v.count(c, `details->>'conversationId' = $3`, v.conversation)
	if err != nil {
		return 0, nil, err
	}
	if n >= int(allowed.MaxPerConversation) {
		return 0, nil, deny(http.StatusTooManyRequests, "cap-reached", "At most %d actions can be executed per conversation: start a new conversation.", int(allowed.MaxPerConversation))
	}
	if v.After != 0 {
		n := 0
		if v.Plan != "" {
			if n, err = v.count(c, `details->>'planId' = $3 AND details->'step' = to_jsonb($4::int)`, v.Plan, v.After); err != nil {
				return 0, nil, err
			}
		}
		if n == 0 {
			return 0, nil, deny(http.StatusConflict, "previous-step-pending", "Step %d of this plan has not succeeded yet.", v.After)
		}
	}
	q := &question{Call: c, a: a, locale: "en"}
	if q.seen, err = look(c, true); err != nil {
		return 0, nil, err
	}
	now, err := v.current(q.seen)
	if err != nil {
		return 0, nil, err
	}
	if p := q.inspect(v.Kind, now, v.Params, false); !p.OK {
		no := deny(http.StatusConflict, "preflight-failed", "%s", p.block().Text)
		no.checks = p.Checks
		return 0, nil, no
	}
	claimed, err := v.claim(c)
	if err != nil {
		return 0, nil, err
	}
	if !claimed {
		return 0, nil, errDone
	}
	status, answer := v.dispatch(c)
	recorded := false
	defer func() {
		// Once its row says so, or nothing happened, nothing else has to. After
		// an error of the server it may have happened, so it never runs again.
		if recorded && status < http.StatusInternalServerError {
			v.free(c)
		}
	}()
	if status < 200 || status > 299 {
		message := said(fmt.Sprintf("The route answered HTTP %d", status), answer["error"], answer["message"])
		recorded = v.record(c, "dispatched", status, "", message)
		return status, o("ok", false, "code", "route-refused", "message", message, "httpStatus", status), nil
	}
	recorded = v.record(c, "dispatched", status, "", "")
	inside, _ := answer["data"].(row)
	task := ""
	for _, id := range []any{answer["data"], inside["upid"], answer["upid"]} {
		if s, _ := id.(string); task == "" && strings.HasPrefix(s, "UPID:") {
			task = s
		}
	}
	how := "Done: "
	if task != "" {
		how = "Started: "
	}
	return http.StatusOK, o("ok", true, "result", o("upid", unless(task), "node", v.Target.Node, "connId", v.Target.Conn, "message", said(how+v.String(), answer["message"], inside["message"]))), nil
}

// said returns the first text there is, or the first argument.
func said(otherwise string, of ...any) string {
	for _, v := range of {
		if s, _ := v.(string); s != "" {
			return s
		}
	}
	return otherwise
}

// current finds the target again. It may have moved, or its number may have gone
// to another guest.
func (v approved) current(s snapshot) (target, error) {
	was := v.Target
	if v.Kind == hostKind {
		h := s.host(was.Conn, was.Node)
		if h == nil {
			return was, deny(http.StatusNotFound, "out-of-scope", "Host %s is not visible to you.", was.Node)
		}
		return h.target(), nil
	}
	g := s.guest(was)
	if g == nil {
		id := ""
		if was.VMID != nil {
			id = fmt.Sprint(*was.VMID)
		}
		return was, deny(http.StatusNotFound, "out-of-scope", "No VM or container %s is visible to you.", id)
	}
	now := g.target()
	if now.Node != was.Node {
		return now, deny(http.StatusConflict, "target-changed", "%s is now on %s, not %s: ask the assistant again.", was.Name, now.Node, was.Node)
	}
	if now.GuestKind != was.GuestKind || now.Name != was.Name {
		return now, deny(http.StatusConflict, "target-changed", "VM or container %s is now %s, not %s: ask the assistant again.", g.vmid, now.Name, was.Name)
	}
	return now, nil
}

// The table of leases holds what must be known to every server: which
// conversation runs something, and which actions were started.

func (v approved) claimName() string { return "ai-action:" + v.ID }

// claim takes the action, for good: no other request can, on any server.
func (v approved) claim(c *api.Call) (bool, error) {
	if _, err := c.DB.Exec(c.Context(), `DELETE FROM scheduler_leases WHERE name LIKE 'ai-action:%' AND expires_at < $1`, time.Now().UTC()); err != nil {
		return false, err
	}
	// When the claim ends, the card has long expired.
	tag, err := c.DB.Exec(c.Context(), `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ($1, 'assistant', $2) ON CONFLICT DO NOTHING`,
		v.claimName(), time.UnixMilli(v.Expires).Add(time.Hour).UTC())
	return tag.RowsAffected() == 1, err
}

func (v approved) free(c *api.Call) { release(c, v.claimName(), "assistant") }

func release(c *api.Call, name, holder string) {
	ctx, stop := context.WithTimeout(context.WithoutCancel(c.Context()), 5*time.Second)
	defer stop()
	if _, err := c.DB.Exec(ctx, `DELETE FROM scheduler_leases WHERE name = $1 AND holder = $2`, name, holder); err != nil {
		c.Log.Warn("cannot free an action of the assistant", "name", name, "error", err)
	}
}

// enter waits until no other action of the conversation runs.
func (v approved) enter(c *api.Call) (leave func(), err error) {
	sum := sha256.Sum256([]byte(strings.Join([]string{c.Caller.Tenant, c.Caller.UserID, v.conversation}, "\x00")))
	name, holder := "ai-conversation:"+hex.EncodeToString(sum[:20]), ids.UUID()
	for until := time.Now().Add(time.Minute); ; {
		tag, err := c.DB.Exec(c.Context(), `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ($1, $2, $3)
			ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at WHERE scheduler_leases.expires_at < $4`,
			name, holder, time.Now().Add(longestRun+time.Minute).UTC(), time.Now().UTC())
		if err != nil {
			return nil, err
		}
		if tag.RowsAffected() == 1 {
			return func() { release(c, name, holder) }, nil
		}
		if time.Now().After(until) {
			return nil, deny(http.StatusConflict, "previous-step-pending", "Another action of this conversation is still running.")
		}
		select {
		case <-time.After(100 * time.Millisecond):
		case <-c.Context().Done():
			return nil, c.Context().Err()
		}
	}
}

// heard keeps the answer of a route.
type heard struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (h *heard) Header() http.Header { return h.header }
func (h *heard) WriteHeader(status int) {
	if h.status == 0 && status >= 200 {
		h.status = status
	}
}

func (h *heard) Write(b []byte) (int, error) {
	h.WriteHeader(http.StatusOK)
	return h.body.Write(b)
}

// request is what the button of the interface sends for the same action.
func (v approved) request() (method, path string, body row) {
	t := v.Target
	id := ""
	if t.VMID != nil {
		id = fmt.Sprint(*t.VMID)
	}
	connection := "/api/v1/connections/" + proxmox.Escape(t.Conn)
	guest := connection + "/guests/" + t.GuestKind + "/" + proxmox.Escape(t.Node) + "/" + id
	switch v.Kind {
	case "start", "shutdown", "reboot":
		return http.MethodPost, guest + "/" + v.Kind, nil
	case "snapshot":
		return http.MethodPost, "/api/v1/guests/" + proxmox.Escape(t.Conn+":"+t.GuestKind+":"+t.Node+":"+id) + "/snapshots", row{"name": v.param("name")}
	case "migrate":
		return http.MethodPost, guest + "/migrate", row{"target": v.param("target"), "online": true}
	case "backup_add":
		return http.MethodPost, connection + "/backup-jobs/" + proxmox.Escape(v.param("jobId")) + "/guests", row{"vmid": *t.VMID}
	case hostKind:
		method = http.MethodPost
		if v.param("mode") == "exit" {
			method = http.MethodDelete
		}
		return method, connection + "/nodes/" + proxmox.Escape(t.Node) + "/maintenance", nil
	}
	return "", "", nil
}

// dispatch sends the action through its own route, as the caller: with the
// session, the checks and the audit row it always has.
func (v approved) dispatch(c *api.Call) (int, row) {
	method, path, body := v.request()
	if method == "" {
		return http.StatusInternalServerError, row{"error": fmt.Sprintf(`Unknown action "%s"`, v.Kind)}
	}
	// Not the context of this request: it knows of a row for this route, and it
	// ends when the browser leaves.
	ctx, stop := context.WithTimeout(context.Background(), longestRun)
	defer stop()
	ctx, done := audit.WithAssistant(ctx, v.conversation, v.ID)
	defer done()
	var sent []byte
	if body != nil {
		sent, _ = json.Marshal(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, path, bytes.NewReader(sent))
	if err != nil {
		c.Log.Error("cannot run an action of the assistant", "error", err)
		return http.StatusInternalServerError, nil
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Host, r.RemoteAddr, r.RequestURI = c.R.Host, c.R.RemoteAddr, path
	for _, name := range []string{"Cookie", "User-Agent", "X-Forwarded-For"} {
		if sent := c.R.Header[name]; sent != nil {
			r.Header[name] = slices.Clone(sent)
		}
	}
	h := &heard{header: http.Header{}}
	c.Answer(h, r)
	var answer any
	if json.Unmarshal(h.body.Bytes(), &answer) != nil && h.body.Len() > 0 {
		answer = row{"error": head(h.body.String(), 500)}
	}
	found, _ := answer.(row)
	return cmp.Or(h.status, http.StatusOK), found
}
