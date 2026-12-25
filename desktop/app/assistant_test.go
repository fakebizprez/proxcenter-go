package app

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/desktop/client"
	"github.com/fakebizprez/proxcenter-go/desktop/servertest"
	"github.com/fakebizprez/proxcenter-go/harness"
)

func TestAssistant(t *testing.T) {
	w, c, pve, _ := ada(t)
	ctx := t.Context()
	model := servertest.NewModel(t)

	// It is off until an administrator says which model answers.
	w.click("Assistant")
	w.until("The assistant is off.", true)
	w.click("Settings")
	w.until("Who answers", true)
	w.click("Users can ask the assistant")
	w.overwrite("Address of Ollama", model.URL)
	w.click("Show its models")
	w.until("gemma2:2b", true)
	w.click("gemma2:2b")
	w.click("qwen3.5:9b")
	w.click("Try it")
	w.until("It says: Done.", true)
	w.click("It may propose actions")
	w.tickBox("Make a snapshot. The guest keeps running.")
	w.tickBox("Restart a guest. Its services are away for a moment. The user is asked twice.")
	w.picture("assistant-settings")
	w.click("Save")
	w.until("Ask about your clusters", true)
	w.Advance(20 * time.Second) // until the notice about the settings is gone
	w.picture("assistant-empty")

	// A question with a look at the clusters.
	model.Says(servertest.Turn{Tool: "list_hosts", Args: map[string]any{}}, servertest.Turn{Text: "Both nodes are **fine**.\n\n| Node | State |\n|---|---|\n| pve1 | online |\n\n![x](http://127.0.0.1:1/leak)"})
	w.fill("Question", "How are my nodes?")
	w.click("Ask")
	w.until("It looked at hosts.", true)
	w.until("Use of the nodes", true)
	w.picture("assistant-answer")

	// Stop puts the question back.
	goOn := model.Hold()
	w.fill("Question", "Too long")
	w.click("Ask")
	w.until("Thinks", true)
	w.click("Stop")
	w.until("Thinks", false)
	goOn()
	if got := w.app.talk.draft.Peek(); got != "Too long" {
		t.Errorf("the question is %q after the stop", got)
	}

	// A snapshot, which one click makes.
	const task = "UPID:pve1:0001A2B3:0C4D5E6F:6BCD1234:qmsnapshot:100:root@pam!harness:"
	pve.Answer("POST /nodes/pve1/qemu/100/snapshot", task)
	pve.Answer("GET /nodes/pve1/tasks/"+task+"/status", map[string]any{"status": "stopped", "exitstatus": "OK", "upid": task, "node": "pve1", "type": "qmsnapshot", "starttime": 1700000000})
	pve.Answer("GET /nodes/pve1/tasks/"+task+"/log", []any{map[string]any{"n": 1, "t": "TASK OK"}})
	model.Says(servertest.Turn{Tool: "propose_action", Args: map[string]any{"action": "snapshot", "guest": "web", "snapshot_name": "before"}}, servertest.Turn{Text: "Here is the card."})
	w.overwrite("Question", "Take a snapshot of web")
	w.click("Ask")
	w.until("Make the snapshot “before” of web (100)", true)
	pve.Calls()
	w.picture("assistant-card")
	w.click("Do it Make the snapshot “before” of web (100)")
	w.until("Done.", true)
	if n := strings.Count(strings.Join(pve.Calls(), "\n"), `"method":"POST"`); n != 1 {
		t.Errorf("%d changes in Proxmox for one click", n)
	}
	w.click("Its task")
	w.until("TASK OK", true)
	w.click("Close")

	// A restart is asked about first. Proxmox refuses this one.
	pve.Answer("POST /nodes/pve1/qemu/100/status/reboot", harness.PVERefusal{Status: 500, Message: "VM 100 is locked"})
	model.Says(servertest.Turn{Tool: "propose_action", Args: map[string]any{"action": "reboot", "guest": "web"}}, servertest.Turn{Text: "Here is the next card."})
	w.fill("Question", "Restart web")
	w.click("Ask")
	w.until("Restart web (100)", true)
	pve.Calls()
	w.click("Do it… Restart web (100)")
	w.until("Its services are away while it starts again.", true)
	if calls := strings.Join(pve.Calls(), "\n"); strings.Contains(calls, `"method":"POST"`) {
		t.Fatalf("it ran before the user agreed: %s", calls)
	}
	w.picture("assistant-ask")
	w.click("Go on")
	w.until("VM 100 is locked", true)
	w.picture("assistant-refused")

	// The model learns what came of its cards.
	w.fill("Question", "Did it work?")
	w.click("Ask")
	w.until("Did it work?", true)
	w.until("Thinks", false)
	requests, _ := model.Asked()
	last := fmt.Sprint(requests[len(requests)-1])
	for _, want := range []string{"Action make the snapshot “before” of web (100): done", "Action restart web (100): failed (", "VM 100 is locked"} {
		if !strings.Contains(last, want) {
			t.Errorf("the model was not told %q", want)
		}
	}
	w.click("Start over")
	w.until("Ask about your clusters", true)

	// A key is never shown again, and stays when the field is empty.
	w.click("Settings")
	w.until("Who answers", true)
	w.choose("Who answers", "OpenAI, or a server that speaks like it")
	w.until("sends the names of your nodes", true)
	w.fill("Address, for another server than OpenAI's", model.URL+"/v1")
	w.fill("Key", "sk-secret")
	w.click("Show its models")
	w.until("alpha-chat", true)
	w.click("alpha-chat")
	w.picture("assistant-openai")
	w.click("Save")
	w.until("Ask about your clusters", true)
	w.until("alpha-chat", true)
	m, err := c.Model(ctx)
	if err != nil || m.OpenAIKey != client.SameKey || !m.HasOpenAI || m.OpenAIModel != "alpha-chat" {
		t.Errorf("%+v %v", m, err)
	}
	w.click("Settings")
	w.until("The server has one.", true)
	w.click("Show its models")
	w.until("Asking…", false)
	if _, keys := model.Asked(); len(keys) != 2 || keys[1] != "Bearer sk-secret" {
		t.Errorf("the service got the keys %q", keys)
	}
	w.click("Forget the key it has")
	w.click("Save")
	w.until("Ask about your clusters", true)
	if m, err := c.Model(ctx); err != nil || m.HasOpenAI {
		t.Errorf("the key is still there: %v %v", m.HasOpenAI, err)
	}
	if p, err := c.Proposals(ctx); err != nil || !p.On || !p.Kind["snapshot"] || !p.Kind["reboot"] || p.Kind["shutdown"] || p.Most != 5 {
		t.Errorf("%+v %v", p, err)
	}
	w.tracked()
}
