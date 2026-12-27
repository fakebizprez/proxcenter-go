package mcp

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/once"
	"github.com/fakebizprez/proxcenter-go/harness/lab"
)

// Whatever becomes of an answer, MCP sends nothing again and undoes nothing.
func TestALostAnswerIsNotRepeated(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:delete")
	w.open(id, askDangerous)
	a := w.agent(secret)
	w.one.Trouble = func(method, _ string, _ url.Values) *lab.Trouble {
		if method == "DELETE" {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	args := map[string]any{"guest": "c1:qemu:a:101"}
	args["confirm"] = question(t, w.use(a, "delete_guest", args)).Confirm
	r := w.use(a, "delete_guest", args)
	if text := textOf(r); !r.IsError || !strings.HasPrefix(text, "HTTP 500: ") || !strings.HasSuffix(text, unsure) {
		t.Errorf("a deletion whose answer is lost: %s", text)
	}
	if calls := w.one.Changes(); !slices.Equal(calls, []string{"DELETE /nodes/a/qemu/101"}) || w.one.Guest(101) != nil {
		t.Errorf("Proxmox was told %v", calls)
	}
	if n := w.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.write' AND status = 'failure' AND details->>'tool' = 'delete_guest'`); n != 1 {
		t.Errorf("%d rows of it", n)
	}
	// Its confirmation is used up, so the next call looks first and finds nothing.
	if r := w.use(a, "delete_guest", args); !r.IsError || w.one.Changes() != nil {
		t.Errorf("the same call again: %s", textOf(r))
	}
}

// A client that leaves does not cut a change in half.
func TestAChangeGoesOn(t *testing.T) {
	inside, goOn := make(chan struct{}), make(chan struct{})
	ended := make(chan error, 1)
	s := newStand(t, func(k *api.Kit) {
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/{action}", map[string]api.Route{"POST": {Token: "vm-power", Audit: &audit.Route{Category: "vms"}, Do: func(c *api.Call) error {
			close(inside)
			<-goOn
			ended <- c.Context().Err()
			return c.JSON(http.StatusOK, map[string]any{})
		}}})
	})
	apitest.Connect(t, s.Kit, "c1", "https://c1.example.test:8006", "x")
	id, secret := s.token("default", "root", nil, "vms:power")
	s.open(id, askDangerous)
	a := s.agent(secret)
	ctx, leave := context.WithCancel(t.Context())
	go func() { <-inside; leave() }()
	if _, err := a.CallTool(ctx, call("start_guest", map[string]any{"guest": box})); err == nil {
		t.Error("the client got an answer after it had left")
	}
	close(goOn)
	if err := <-ended; err != nil {
		t.Errorf("the change was stopped: %v", err)
	}
	for range 500 {
		if s.count(`SELECT count(*) FROM audit_logs WHERE action = 'apitoken.write' AND status = 'success' AND details->>'tool' = 'start_guest'`) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("no row says that it was made")
}

// deaf loses the answers to its requests while lose is set.
type deaf struct {
	signed
	lose atomic.Bool
}

func (d *deaf) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := d.signed.RoundTrip(r)
	if err == nil && d.lose.Load() {
		_ = res.Body.Close()
		return nil, errors.New("the connection broke")
	}
	return res, err
}

// lost makes a call whose answer never arrives.
func (s *stand) lost(secret string, tool string, args map[string]any) {
	s.Helper()
	d := &deaf{signed: signed{secret}}
	a, err := sdk.NewClient(&sdk.Implementation{Name: "test", Version: "1"}, nil).Connect(s.Context(),
		&sdk.StreamableClientTransport{Endpoint: s.http.URL + "/mcp", HTTPClient: &http.Client{Transport: d}, MaxRetries: -1}, nil)
	if err != nil {
		s.Fatal(err)
	}
	d.lose.Store(true)
	if r, err := a.CallTool(s.Context(), call(tool, args)); err == nil {
		s.Fatalf("%s: the answer was not lost: %+v", tool, r)
	}
	d.lose.Store(false)
	_ = a.Close()
}

func TestTheSameRequestMakesOneGuest(t *testing.T) {
	w := newWorld(t)
	id, secret := w.token("default", "root", nil, "vms:read", "vms:write")
	w.open(id, askDangerous)
	copyOf := func(number int, key string) map[string]any {
		return map[string]any{"guest": "c1:qemu:a:101", "number": number, "name": "copy", "request_id": key}
	}
	copies := func() (n int) {
		for _, call := range w.one.Changes() {
			if strings.HasPrefix(call, "POST /nodes/a/qemu/101/clone") {
				n++
			}
		}
		return n
	}
	w.lost(secret, "clone_guest", copyOf(300, "k1"))
	a := w.agent(secret)
	r := w.use(a, "clone_guest", copyOf(300, "k1"))
	if r.IsError || !strings.Contains(textOf(r), "UPID:a:") || copies() != 1 || !slices.Equal(w.one.Numbers(), []int{100, 101, 102, 300}) {
		t.Errorf("the same call again: %s, guests %v", textOf(r), w.one.Numbers())
	}
	// The next free number is another one now, because the copy has the first.
	r = w.use(a, "clone_guest", copyOf(301, "k1"))
	if text := textOf(r); !r.IsError || !strings.HasPrefix(text, "HTTP 422: ") || !strings.Contains(text, `"id":"300"`) || copies() != 0 {
		t.Errorf("a fresh number: %s", text)
	}
	if r := w.use(a, "clone_guest", map[string]any{"guest": "c1:qemu:a:101", "number": 302}); !r.IsError || !strings.Contains(textOf(r), `"request_id" is missing`) || copies() != 0 {
		t.Errorf("without a key: %s", textOf(r))
	}

	// With "every change", the confirmation is used up by the lost call.
	w.open(id, askEvery)
	args := copyOf(303, "k2")
	first := question(t, w.use(a, "clone_guest", args)).Confirm
	args["confirm"] = first
	w.lost(secret, "clone_guest", args)
	if r := w.use(a, "clone_guest", args); !r.IsError || !strings.Contains(textOf(r), "used before") {
		t.Errorf("the used confirmation: %s", textOf(r))
	}
	delete(args, "confirm")
	args["confirm"] = question(t, w.use(a, "clone_guest", args)).Confirm
	if r := w.use(a, "clone_guest", args); r.IsError || !strings.Contains(textOf(r), "UPID:a:") || copies() != 1 {
		t.Errorf("asked again: %s", textOf(r))
	}

	// When Proxmox gave no answer, nobody knows, and it is not tried again.
	w.open(id, askDangerous)
	w.one.Trouble = func(method, path string, _ url.Values) *lab.Trouble {
		if method == "POST" && strings.HasSuffix(path, "/clone") {
			return &lab.Trouble{Lost: true}
		}
		return nil
	}
	if r := w.use(a, "clone_guest", copyOf(304, "k3")); !r.IsError || !strings.Contains(textOf(r), "ONCE_UNKNOWN") || !strings.HasSuffix(textOf(r), unsure) {
		t.Errorf("Proxmox gave no answer: %s", textOf(r))
	}
	if r := w.use(a, "clone_guest", copyOf(304, "k3")); !r.IsError || !strings.HasPrefix(textOf(r), "HTTP 409: Nobody knows whether guest") || copies() != 1 {
		t.Errorf("and again: %s", textOf(r))
	}
}

// sample is a value that an argument takes.
func (a arg) sample() any {
	switch a.is {
	case guest:
		return "c1:qemu:a:101"
	case size:
		return "50G"
	case number:
		return 443
	case yesNo, flag:
		return true
	case texts:
		return []any{"c1"}
	case object:
		return samples(a.of)
	case objects:
		return []any{samples(a.of)}
	}
	return append(slices.Clone(a.only), "c1")[0]
}

func samples(args []arg) map[string]any {
	out := map[string]any{}
	for _, a := range args {
		out[a.name] = a.sample()
	}
	return out
}

// TestMakersTakeTheKey calls every tool that makes something twice, so that one
// of a feature is tried without a word here. The routes are stand-ins that count.
func TestMakersTakeTheKey(t *testing.T) {
	for _, r := range slices.Clone(tools) {
		if !r.keyed() {
			continue
		}
		t.Run(r.name, func(t *testing.T) {
			var made atomic.Int32
			s := newStand(t, func(k *api.Kit) {
				routes := map[string]map[string]api.Route{r.Path: {r.Method: {Token: r.entry, NoAudit: "a test", Do: func(c *api.Call) error {
					return c.JSON(http.StatusCreated, map[string]any{"data": map[string]any{"made": made.Add(1)}})
				}, Once: &once.Route{Right: "vm.view", Makes: func(*http.Request, loose.Object) once.Thing { return once.Thing{Kind: "thing"} }}}}}
				if look, ok := apitoken.EntryOf(r.question(given{}).look); ok {
					if routes[look.Path] == nil { // it can be another method of the same path
						routes[look.Path] = map[string]api.Route{}
					}
					routes[look.Path]["GET"] = api.Route{Token: look.ID, Do: func(c *api.Call) error { return c.JSON(http.StatusOK, map[string]any{}) }}
				}
				for path, methods := range routes {
					k.Path(path, methods)
				}
			})
			apitest.Connect(t, s.Kit, "c1", "https://c1.example.test:8006", "x")
			id, secret := s.token("default", "root", nil, append([]string{"vms:read"}, r.Scopes...)...)
			s.open(id, askEvery)
			a := s.agent(secret)
			args := samples(r.args)
			args[argOnce] = "one"
			var answers []string
			for range 2 {
				delete(args, argConfirm)
				args[argConfirm] = question(t, s.use(a, r.name, args)).Confirm
				answer := s.use(a, r.name, args)
				if answer.IsError {
					t.Fatalf("%s", textOf(answer))
				}
				answers = append(answers, textOf(answer))
			}
			if made.Load() != 1 || answers[0] != answers[1] {
				t.Errorf("made %d, answers %q", made.Load(), answers)
			}
		})
	}

	// A tool whose route does not take the key is not there.
	s := newStand(t, func(k *api.Kit) {
		k.Path(find("clone_guest").Path, map[string]api.Route{"POST": {Token: "vm-clone", NoAudit: "a test", Do: func(c *api.Call) error { return c.JSON(200, nil) }}})
	})
	id, secret := s.token("default", "root", nil, "vms:write")
	s.open(id, askDangerous)
	if got := names(t, s.agent(secret)); slices.Contains(got, "clone_guest") || !slices.Contains(got, "change_guest") {
		t.Errorf("without keys: %v", got)
	}
}
