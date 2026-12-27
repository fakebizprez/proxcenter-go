package mcp

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

const noRoom = "Try again in a moment"

// slow is a server whose tool start_guest goes on until goOn is closed. inside
// gets a value for each that has begun.
func slow(t *testing.T) (s *stand, a *sdk.ClientSession, inside, goOn chan struct{}) {
	inside, goOn = make(chan struct{}, 100), make(chan struct{})
	s = newStand(t, func(k *api.Kit) {
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/{action}", map[string]api.Route{"POST": {Token: "vm-power", Audit: &audit.Route{Category: "vms"}, Do: func(c *api.Call) error {
			inside <- struct{}{}
			<-goOn
			if err := c.Context().Err(); err != nil {
				t.Errorf("a change was stopped: %v", err)
			}
			return c.JSON(http.StatusOK, map[string]any{})
		}}})
	})
	apitest.Connect(t, s.Kit, "c1", "https://c1.example.test:8006", "x")
	id, secret := s.token("default", "root", nil, "vms:power")
	s.open(id, askDangerous)
	return s, s.agent(secret), inside, goOn
}

// full checks that a tool gets no place. One that gets it goes on.
func (s *stand) full(a *sdk.ClientSession, tool string, args map[string]any) {
	s.Helper()
	ctx, stop := context.WithTimeout(s.Context(), 5*time.Second)
	defer stop()
	if r, err := a.CallTool(ctx, call(tool, args)); err != nil || !strings.Contains(textOf(r), noRoom) {
		s.Errorf("one more than there may be got a place: %+v, %v", r, err)
	}
}

// free waits until a tool has room again.
func (s *stand) free(a *sdk.ClientSession, tool string, args map[string]any) {
	s.Helper()
	text := ""
	for range 500 {
		if text = textOf(s.use(a, tool, args)); !strings.Contains(text, noRoom) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	s.Errorf("the places are never given back: %s", text)
}

// A change goes on when nobody waits for it any more. So it still counts.
func TestAChangeKeepsItsPlace(t *testing.T) {
	args := map[string]any{"guest": box}
	t.Run("when the client leaves", func(t *testing.T) {
		s, a, inside, goOn := slow(t)
		for range perToken {
			ctx, leave := context.WithCancel(t.Context())
			go func() { <-inside; leave() }()
			if _, err := a.CallTool(ctx, call("start_guest", args)); err == nil {
				t.Error("the client got an answer after it had left")
			}
		}
		time.Sleep(50 * time.Millisecond) // the server hears a little later that a client has left
		s.full(a, "start_guest", args)
		close(goOn)
		s.free(a, "start_guest", args)
	})
	t.Run("when it takes too long", func(t *testing.T) {
		s, a, inside, goOn := slow(t)
		limit(t, &longestChange, 50*time.Millisecond)
		for range perToken {
			if r := s.use(a, "start_guest", args); !r.IsError || textOf(r) != "HTTP 504: No answer in time"+unsure {
				t.Errorf("a change that takes too long: %s", textOf(r))
			}
			<-inside
		}
		s.full(a, "start_guest", args)
		close(goOn)
		s.free(a, "start_guest", args)
	})
}

func limit(t *testing.T, which *time.Duration, to time.Duration) {
	before := *which
	*which = to
	t.Cleanup(func() { *which = before })
}

// A reading ends when it takes too long, also the one before a question.
func TestAReadingEnds(t *testing.T) {
	ended := make(chan error, 2)
	until := func(c *api.Call) error {
		<-c.Context().Done()
		ended <- c.Context().Err()
		return c.Context().Err()
	}
	s := newStand(t, func(k *api.Kit) {
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}/config", map[string]api.Route{"GET": {Token: guestEntry, Do: until}})
		k.Path("/api/v1/connections/{id}/guests/{type}/{node}/{vmid}", map[string]api.Route{"DELETE": {Token: "vm-delete", NoAudit: "a test", Do: func(c *api.Call) error {
			t.Error("a guest that could not be read was deleted")
			return c.JSON(http.StatusOK, nil)
		}}})
	})
	apitest.Connect(t, s.Kit, "c1", "https://c1.example.test:8006", "x")
	id, secret := s.token("default", "root", nil, "vms:read", "vms:delete")
	s.open(id, askDangerous)
	a := s.agent(secret)
	limit(t, &longestRead, 50*time.Millisecond)
	for _, tool := range []string{"get_guest", "delete_guest"} {
		if r := s.use(a, tool, map[string]any{"guest": box}); !r.IsError || textOf(r) != "HTTP 504: No answer in time" {
			t.Errorf("%s: %s", tool, textOf(r))
		}
		select {
		case <-ended:
		case <-time.After(10 * time.Second):
			t.Errorf("%s: the reading goes on", tool)
		}
	}
}

// One tenant cannot take the room of all others.
func TestATenantLeavesRoom(t *testing.T) {
	s, _, route := tester(t, tool{foreign: true})
	inside, goOn := make(chan struct{}, 100), make(chan struct{})
	route(func(c *api.Call) error {
		inside <- struct{}{}
		<-goOn
		return c.JSON(http.StatusOK, map[string]any{})
	})
	apitest.Exec(t, s.Kit, `INSERT INTO tenants (id, slug, name, operating_model, created_at, updated_at) VALUES ('acme', 'acme', 'Acme', 'iaas', now(), now())`)
	s.member("ann", "acme", "role_super_admin")
	agent := func(tenant, user string) *sdk.ClientSession {
		_, secret := s.token(tenant, user, nil, "alerts:read")
		return s.agent(secret)
	}
	done := make(chan *sdk.CallToolResult, 100)
	begin := func(a *sdk.ClientSession) {
		go func() {
			r, _ := a.CallTool(context.Background(), call("test_answer", nil))
			done <- r
		}()
		<-inside
	}
	for range perTenant / perToken {
		a := agent("acme", "ann")
		for range perToken {
			begin(a)
		}
	}
	s.full(agent("acme", "ann"), "test_answer", nil)
	begin(agent("default", "root"))
	close(goOn)
	for range perTenant + 1 {
		if r := <-done; r == nil || r.IsError {
			t.Errorf("one of those with a place: %+v", r)
		}
	}

	// All together have a limit too.
	var r room
	var places []*place
	for i := range forAll {
		p := r.enter(fmt.Sprint("token", i), fmt.Sprint("tenant", i))
		if p == nil {
			t.Fatalf("no room for tool %d", i)
		}
		places = append(places, p)
	}
	if r.enter("more", "more") != nil {
		t.Error("room for more than the server has")
	}
	places[0].stay()
	places[0].leave()
	if r.enter("more", "more") != nil {
		t.Error("a place is given to somebody else while its route is at work")
	}
	places[0].leave()
	if r.enter("more", "more") == nil || len(r.of) != 2*forAll {
		t.Errorf("no room after one has left, or it keeps those that left: %d", len(r.of))
	}
}
