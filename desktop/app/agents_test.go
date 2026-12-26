package app

import (
	"testing"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
)

func TestAgentsPage(t *testing.T) {
	w, c, _, _ := ada(t)
	ctx := t.Context()
	if err := c.AddProgram(ctx, "Helper", ""); err != nil {
		t.Fatal(err)
	}
	all, err := c.Programs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.GiveRole(ctx, all[0].ID, "role_vm_admin", client.Everywhere, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.AddToken(ctx, all[0].ID, "night", []string{"vms:read", "vms:power"}, 30); err != nil {
		t.Fatal(err)
	}
	tokens, err := c.Tokens(ctx, all[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	stored := func() client.Agents {
		t.Helper()
		v, err := c.Agents(ctx, tokens[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}

	w.click("Programs")
	w.until("Helper", true)
	w.click("Helper")
	w.click("Tokens")
	w.until("night", true)
	w.click("night")
	w.click("AI agents")
	w.until("AI agents with “night”", true)
	w.exactly(c.Server() + "/mcp")
	w.click("Copy the address")
	w.until("The address is copied", true)
	if got := w.Clipboard(); got != c.Server()+"/mcp" {
		t.Errorf("copied %q", got)
	}
	w.until("list_guests", true)
	w.until("start_guest", true)
	w.until("changes, now off", true)
	w.picture("agents")

	// Changes are a question first.
	w.click("May make changes")
	w.click("Save")
	w.until("Let agents make changes?", true)
	w.picture("agents-question")
	w.click("Cancel")
	if v := stored(); v.Changes {
		t.Error("changed without an answer")
	}
	w.click("Save")
	w.click("Go on")
	w.until("Agents may make changes with “night”", true)
	w.until("changes, now off", false)
	w.until("changes, and asks first", true)
	if v := stored(); !v.Changes || v.Ask != client.AskDangerous {
		t.Errorf("stored %+v", v)
	}
	w.click("Every change")
	w.click("Save")
	w.exactly("changes, and asks first")
	for v := stored(); v.Ask != client.AskEvery; v = stored() {
		w.Frame()
	}
	w.click("May make changes")
	w.click("Save")
	w.until("Agents can only read with “night”", true)
	if v := stored(); v.Changes {
		t.Errorf("stored %+v", v)
	}
	w.click("Back")
	w.until("Make a token", true)
	w.tracked()
}
