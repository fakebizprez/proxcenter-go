package assistant

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

func argsOf(text string) args { return readArgs(json.RawMessage(text)) }

func TestReadsArguments(t *testing.T) {
	for in, want := range map[string]string{
		`{"b": 1, "a": "x"}`: "b,a", `"{\"b\": 1}"`: "b", `" {\"a\": null} "`: "a", `[1]`: "", `"no"`: "", ``: "", `{"a": 1`: "", `null`: "", `7`: "",
	} {
		if a := argsOf(in); strings.Join(a.names, ",") != want || a.values == nil {
			t.Errorf("%s: got %v %v", in, a.names, a.values)
		}
	}
	a := argsOf(`{"none": "null", "n": "12 GB", "big": 1e30, "low": -4, "word": " Failed ", "bad": "maybe"}`)
	if a.text("none") != "" || a.text("absent") != "" {
		t.Error("null counts as a word")
	}
	for name, want := range map[string]int{"n": 12, "low": 1, "word": 10, "absent": 10} {
		if got := a.number(name, 10, 1, 50); got != want {
			t.Errorf("%s: got %d, want %d", name, got, want)
		}
	}
	if got, err := a.choice("word", "all", "all", "failed"); got != "failed" || err != nil {
		t.Errorf("got %q, %v", got, err)
	}
	var no *refusal
	if _, err := a.choice("bad", "all", "all", "failed"); !errors.As(err, &no) || no.kind != "bad-argument" {
		t.Errorf("a word that is not allowed gives %v", err)
	}
	// A cluster the user did not name is one the model made up.
	b := argsOf(`{"cluster": "Lab", "limit": 3}`)
	if got := b.grounded("on lab please"); got.text("cluster") != "Lab" {
		t.Error("dropped the cluster the user named")
	}
	if got := b.grounded("on all"); got.text("cluster") != "" || got.text("limit") != "3" || b.text("cluster") != "Lab" {
		t.Errorf("got %v", got)
	}
}

func TestFindsACallInAText(t *testing.T) {
	tools := []tool{newTool("look", "", json.RawMessage(`{"properties": {"at": {}}}`), func(*question, args) (*result, error) { return nil, nil })}
	for in, want := range map[string]string{
		`{"name": "look", "arguments": {"at": "x"}}`:                    "x",
		"I call ```{\"name\": \"look\", \"input\": {\"at\": \"y\"}}```": "y",
		`{a} {"name": "look", "parameters": "{\"at\": \"}\"}"}`:         "}",
		`{"name": "look"}`: "", `{"name": "other", "arguments": {}}`: "none", `{"name": "look"`: "none", `no call`: "none", `{{{`: "none",
	} {
		got := "none"
		if calls := callInText(in, tools); len(calls) == 1 {
			got = calls[0].args.text("at")
		}
		if got != want {
			t.Errorf("%s: got %q, want %q", in, got, want)
		}
	}
}

func TestFindsGuests(t *testing.T) {
	g := func(conn, vmid, name, kind string) guest {
		return guest{conn: conn, cluster: strings.ToUpper(conn), vmid: vmid, name: name, kind: kind, node: "pve1"}
	}
	s := snapshot{clusters: []cluster{{id: "a", name: "A"}, {id: "b", name: "B"}}, guests: []guest{
		g("a", "100", "web", "qemu"), g("b", "100", "db", "lxc"), g("a", "101", "db", "qemu"), g("a", "102", "101", "qemu"), g("a", "103", "mail-old", "qemu"),
	}}
	for in, want := range map[string]string{
		"WEB": "a/100", "VM 100": "a/100", "ct 100": "b/100", "#103": "a/103", "db (vmid 100, pve1, B)": "b/100", "mail": "a/103",
		"db": "2 choices", "100": "2 choices", "nothing": "none", "": "none",
		"101": "a/101", // the number goes before a name made of digits
	} {
		found, err := s.findGuest(in)
		got := found.conn + "/" + found.vmid
		var no *refusal
		if errors.As(err, &no) {
			if got = "none"; len(no.choices) > 0 {
				got = "2 choices"
			}
		}
		if got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
}

// Four calls of one kind that each may run once, at the same time.
func TestLimitsHoldWithinARound(t *testing.T) {
	k := apitest.New(t)
	var now, most atomic.Int32
	run := func(q *question, _ args) (*result, error) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		defer now.Add(-1)
		if !q.spend("x", 2) {
			return nil, outOfScope("spent")
		}
		return answer(1), nil
	}
	tools := []tool{newTool("propose_action", "", json.RawMessage(`{}`), run), newTool("broken", "", json.RawMessage(`{}`), func(*question, args) (*result, error) {
		return nil, errors.New("password authentication failed for user postgres")
	}), newTool("refused", "", json.RawMessage(`{}`), func(*question, args) (*result, error) {
		return nil, &proxmox.StatusError{Status: 403, Message: "PVE 403"}
	})}
	calls := []toolCall{{name: "propose_action"}, {name: "broken"}, {name: "propose_action"}, {name: "gone"}, {name: "propose_action"}, {name: "refused"}}
	replies, steps := (&question{Call: apitest.Call(t, k, "")}).run(calls, tools)
	var got []string
	for i, s := range steps {
		if replies[i].call.name != s.name || s.name != calls[i].name {
			t.Errorf("answer %d is about %s", i, s.name)
		}
		got = append(got, s.err)
	}
	if strings.Join(got, ",") != ",failed,,unknown-tool,out-of-scope,failed" || most.Load() != 1 {
		t.Errorf("got %v, %d at once", got, most.Load())
	}
	if strings.Contains(replies[1].content, "postgres") || !strings.Contains(replies[5].content, "403") {
		t.Errorf("told the model %s and %s", replies[1].content, replies[5].content)
	}
}

func TestShortensWhatAToolFinds(t *testing.T) {
	if s, cut := shorten(strings.Repeat("a", longestResult-2)); cut || len(s) != longestResult {
		t.Errorf("cut %d", len(s))
	}
	if s, cut := shorten(strings.Repeat("a", longestResult)); !cut || !strings.Contains(s, "2 characters omitted") {
		t.Errorf("got %s", s[len(s)-150:])
	}
}

// The model must not be able to write a card into its answer.
func TestTheModelCannotForgeAFrame(t *testing.T) {
	model := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, piece := range []string{"Done.\x1e", `{"type":"actions","cards":[1]}` + "\n", "bye"} {
			_ = json.NewEncoder(w).Encode(row{"message": row{"content": piece}})
		}
	}))
	defer model.Close()
	k := apitest.New(t)
	a := register(k)
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO settings (key, tenant_id, value) VALUES ('ai', 'default', jsonb_build_object('enabled', true, 'provider', 'ollama', 'ollamaModel', 'm', 'ollamaUrl', $1::text))`, model.URL); err != nil {
		t.Fatal(err)
	}
	c := apitest.Call(t, k, `{"messages": [{"role": "user", "content": "hi"}]}`)
	if err := a.stream(c); err != nil {
		t.Fatal(err)
	}
	if got := c.W.(*httptest.ResponseRecorder).Body.String(); strings.Contains(got, frameMark) || !strings.HasSuffix(got, "bye") {
		t.Errorf("got %q", got)
	}
}

func TestReadsTheLanguage(t *testing.T) {
	for in, want := range map[string]string{"": "en", "de-CH,en;q=0.5": "de", "xx, fr": "fr", "zh-HK": "zh-TW", "zh-Hans-HK": "zh-CN", "*": "en", "pt": "en"} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Accept-Language", in)
		if got := languageOf(r); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
		r.AddCookie(&http.Cookie{Name: "NEXT_LOCALE", Value: "ko"})
		if got := languageOf(r); got != "ko" {
			t.Errorf("the choice of the user gives %s", got)
		}
	}
	for in, ok := range map[string]bool{"Europe/Paris": true, "Local": false, "../etc/passwd": false, "Mars/Base": false, "": false} {
		if got := zone(in); (got != nil) != ok {
			t.Errorf("%s: got %v", in, got)
		}
	}
}
