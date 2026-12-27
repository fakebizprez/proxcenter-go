package client

import (
	"bytes"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
)

func TestAgents(t *testing.T) {
	c, _, _ := signedIn(t)
	ctx := t.Context()
	if err := c.AddProgram(ctx, "Helper", ""); err != nil {
		t.Fatal(err)
	}
	all, err := c.Programs(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("%+v %v", all, err)
	}
	program := all[0].ID
	if err := c.GiveRole(ctx, program, "role_vm_admin", Everywhere, ""); err != nil {
		t.Fatal(err)
	}
	secret, err := c.AddToken(ctx, program, "night", []string{"vms:read", "vms:power"}, 30)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := c.Tokens(ctx, program)
	if err != nil || len(tokens) != 1 {
		t.Fatalf("%+v %v", tokens, err)
	}
	token := tokens[0].ID

	// Without a change it only reads, and shows what the switch would open.
	v, err := c.Agents(ctx, token)
	tool := func(name string) AgentTool {
		if i := slices.IndexFunc(v.Tools, func(t AgentTool) bool { return t.Name == name }); i >= 0 {
			return v.Tools[i]
		}
		return AgentTool{}
	}
	if err != nil || v.Changes || v.Ask != AskDangerous || tool("list_guests").Changes || tool("list_guests").About == "" || !tool("start_guest").Changes || tool("start_guest").Asks || !tool("stop_guest").Asks {
		t.Fatalf("a new token %+v %v", v, err)
	}
	if err := c.SetAgents(ctx, token, true, AskEvery); err != nil {
		t.Fatal(err)
	}
	if v, err = c.Agents(ctx, token); err != nil || !v.Changes || v.Ask != AskEvery || !tool("start_guest").Asks {
		t.Errorf("after the switch %+v %v", v, err)
	}
	refusedWith(t, c.SetAgents(ctx, token, true, "never"), http.StatusBadRequest, "ask")
	_, err = c.Agents(ctx, "none")
	refusedWith(t, err, http.StatusNotFound, "not found")

	// The address is one where an agent with this token gets an answer.
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.AgentAddress(), bytes.NewReader([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)))
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"Authorization": "Bearer " + secret, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"} {
		r.Header.Set(name, v)
	}
	res, err := (&http.Client{Transport: c.http.Transport}).Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if raw, _ := io.ReadAll(res.Body); res.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"start_guest"`) {
		t.Errorf("an agent gets %d %.300s", res.StatusCode, raw)
	}

	// Whoever may not look after tokens may not open one for agents either.
	if err := c.SaveTenant(ctx, Tenant{Name: "Acme", Slug: "acme", Kind: Datacenters, Tokens: true}); err != nil {
		t.Fatal(err)
	}
	bob := memberOf(t, c, theTenant(ctx, t, c, "acme"), "bob@example.test", "role_tenant_operator")
	if _, err := bob.Agents(ctx, token); !Forbidden(err) {
		t.Errorf("a member reads it: %v", err)
	}
	if err := bob.SetAgents(ctx, token, true, AskDangerous); !Forbidden(err) {
		t.Errorf("a member changes it: %v", err)
	}
}
