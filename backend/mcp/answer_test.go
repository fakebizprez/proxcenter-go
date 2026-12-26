package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

// with adds tools for one test.
func with(t *testing.T, rows ...tool) {
	before := slices.Clone(tools)
	t.Cleanup(func() { tools = before })
	add(rows...)
}

// tester is a server with the tool test_answer, whose route does what the test
// says.
func tester(t *testing.T, row tool) (*stand, *sdk.ClientSession, func(func(*api.Call) error)) {
	row.name, row.entry, row.about = "test_answer", "public-health", "Test the answers."
	with(t, row)
	var do func(*api.Call) error
	s := newStand(t, func(k *api.Kit) {
		k.Path("/api/v1/public/health", map[string]api.Route{"GET": {Token: "public-health", Do: func(c *api.Call) error { return do(c) }}})
	})
	_, secret := s.token("default", "root", nil, "alerts:read")
	return s, s.agent(secret), func(f func(*api.Call) error) { do = f }
}

func TestAnswers(t *testing.T) {
	s, a, route := tester(t, tool{list: "data.items", drop: []string{"data.items.boring", "data.gone"}, foreign: true, args: []arg{{name: "q", optional: true, about: "A question."}}})
	gives := func(status int, body string) {
		route(func(c *api.Call) error {
			c.W.Header().Set("Content-Type", "application/json")
			c.W.WriteHeader(status)
			_, _ = io.WriteString(c.W, body)
			return nil
		})
	}
	items := func(n, size int) string {
		out := make([]string, n)
		for i := range out {
			out[i] = fmt.Sprintf(`{"n":%d,"boring":"x","text":%q}`, i, strings.Repeat("a", size))
		}
		return `{"data":{"items":[` + strings.Join(out, ",") + `],"gone":1,"kept":2}}`
	}
	// part returns the numbers of the entries, and what is beside them.
	part := func(args map[string]any) (first, count int, answer map[string]any) {
		t.Helper()
		answer = jsonOf(t, s.use(a, "test_answer", args))
		data := answer["data"].(map[string]any)
		list := data["items"].([]any)
		if data["gone"] != nil || data["kept"] != 2.0 {
			t.Errorf("beside the list: %v", data)
		}
		for _, v := range list {
			if v.(map[string]any)["boring"] != nil {
				t.Errorf("a field that nobody needs: %v", v)
			}
		}
		if len(list) == 0 {
			return 0, 0, answer
		}
		return int(list[0].(map[string]any)["n"].(float64)), len(list), answer
	}

	gives(200, items(120, 1))
	for _, tt := range []struct {
		args         map[string]any
		first, count int
		next         any
	}{
		{nil, 0, 50, 50.0}, {map[string]any{"start": 50}, 50, 50, 100.0}, {map[string]any{"start": 100}, 100, 20, nil}, {map[string]any{"start": 500}, 0, 0, nil},
		{map[string]any{"limit": 7, "start": 3}, 3, 7, 10.0}, {map[string]any{"limit": 100000}, 0, 120, nil}, {map[string]any{"limit": 0, "start": -5}, 0, 1, 1.0},
	} {
		if first, count, answer := part(tt.args); first != tt.first || count != tt.count || answer["next"] != tt.next || answer["total"] != 120.0 {
			t.Errorf("%v: %d entries from %d, next %v of %v", tt.args, count, first, answer["next"], answer["total"])
		}
	}
	gives(200, items(300, 1))
	if _, count, _ := part(map[string]any{"limit": 100000}); count != 200 {
		t.Errorf("%d entries at once", count)
	}

	// What does not fit goes into the next part, and nothing is cut in the middle.
	gives(200, items(40, 4000))
	seen := 0
	for start := any(0.0); start != nil; {
		first, count, answer := part(map[string]any{"start": start})
		if first != seen || count == 0 {
			t.Fatalf("%d entries from %d, want them from %d", count, first, seen)
		}
		seen, start = seen+count, answer["next"]
	}
	if seen != 40 {
		t.Errorf("%d entries in all", seen)
	}
	// Nor does an entry that never fits end the list: it is left out, and said so.
	gives(200, `{"data":{"kept":2,"items":[{"n":0},{"n":1},{"n":2,"text":"`+strings.Repeat("a", 70_000)+`"},{"n":3},{"n":4,"text":"`+strings.Repeat("a", 70_000)+`"}]}}`)
	seenNumbers, left := []float64{}, []any{}
	for start, calls := any(0.0), 0; start != nil; calls++ {
		if calls > 5 {
			t.Fatalf("the list does not go on: %v", start)
		}
		answer := jsonOf(t, s.use(a, "test_answer", map[string]any{"start": start}))
		for _, v := range answer["data"].(map[string]any)["items"].([]any) {
			seenNumbers = append(seenNumbers, v.(map[string]any)["n"].(float64))
		}
		if answer["left_out"] != nil {
			left = append(left, answer["left_out"])
		}
		if answer["total"] != 5.0 {
			t.Errorf("%v entries in all", answer["total"])
		}
		start = answer["next"]
	}
	if !slices.Equal(seenNumbers, []float64{0, 1, 3}) || !slices.Equal(left, []any{"Entry 2 does not fit into 64 KB and is not shown.", "Entry 4 does not fit into 64 KB and is not shown."}) {
		t.Errorf("shows %v, and says %v", seenNumbers, left)
	}
	for name, body := range map[string]string{"much beside a list": `{"data":{"items":[1],"more":"` + strings.Repeat("a", 70_000) + `"}}`, "no list": `{"data":"` + strings.Repeat("a", 70_000) + `"}`} {
		gives(200, body)
		if r := s.use(a, "test_answer", nil); !r.IsError || !strings.Contains(textOf(r), "Ask for less") || len(textOf(r)) > 200 {
			t.Errorf("%s: %.300s", name, textOf(r))
		}
	}

	// Text of others, secrets, and characters that nobody sees.
	gives(200, `{"data":{"items":[{"name":"web\u200b\u202e","note":"a\ud83d\ude00\udb40\udc41","password":"hunter2","apiTokenEnc":"zzz","from":"https://u:hunter3@h/x","tokenPrefix":"pxc_1"}]}}`)
	text := textOf(s.use(a, "test_answer", nil))
	line, rest, _ := strings.Cut(text, "\n")
	if line != ofOthers || !strings.HasPrefix(rest, "{") {
		t.Errorf("starts with %q", line)
	}
	for _, want := range []string{`web\u200b\u202e`, "a\U0001F600" + `\udb40\udc41`, `"password":"[redacted]"`, `"apiTokenEnc":"[redacted]"`, `https://u:[redacted]@h/x`, `"tokenPrefix":"pxc_1"`} {
		if !strings.Contains(rest, want) {
			t.Errorf("%s is not in %s", want, rest)
		}
	}
	if strings.Contains(rest, "hunter") || strings.Contains(rest, "zzz") || strings.ContainsFunc(rest, invisible) {
		t.Errorf("shows %q", rest)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(rest), &decoded); err != nil {
		t.Errorf("no JSON any more: %v", err)
	}

	// Refusals.
	for body, want := range map[string]string{
		`{"error":"Permission denied: vm.delete"}`:                                     "HTTP 403: Permission denied: vm.delete",
		`{"error":"VM is locked","code":"vm_locked","details":{"password":"hunter2"}}`: `HTTP 403: VM is locked {"code":"vm_locked","details":{"password":"[redacted]"}}`,
		`{"error":"a\u200bb\nc"}`:                                                      `HTTP 403: a\u200bb c`,
		`{"message":"no"}`:                                                             `HTTP 403: Forbidden {"message":"no"}`,
		`<html>`:                                                                       "HTTP 403: Forbidden",
		`{"error":"` + strings.Repeat("long ", 5000) + `"}`:                            "HTTP 403: long long",
	} {
		gives(403, body)
		if r := s.use(a, "test_answer", nil); !r.IsError || !strings.HasPrefix(textOf(r), want) || len(textOf(r)) > 2200 {
			t.Errorf("%.100s\nwant %s", textOf(r), want)
		}
	}
	gives(204, "")
	if r := s.use(a, "test_answer", nil); r.IsError || !strings.Contains(textOf(r), "Done.") {
		t.Errorf("without an answer: %s", textOf(r))
	}

	// Arguments: the model hears what is wrong, and never its own values again.
	gives(200, `{"data":{"items":[]}}`)
	for want, args := range map[string]map[string]any{
		`There is no argument "nope". There are: q, start, limit.`: {"nope": "hunter2"},
		`The argument "q" must be a text.`:                         {"q": 5},
		`The argument "q" is longer than 4,000 characters.`:        {"q": strings.Repeat("ä", 4001)},
		`The argument "limit" must be a whole number.`:             {"limit": 1.5},
	} {
		if r := s.use(a, "test_answer", args); !r.IsError || textOf(r) != want {
			t.Errorf("%s\nwant %s", textOf(r), want)
		}
	}
	if r := s.use(a, "test_answer", map[string]any{"q": strings.Repeat("ä", 4000)}); r.IsError {
		t.Errorf("4,000 characters: %s", textOf(r))
	}
	if log := s.log.String(); strings.Contains(log, "hunter2") {
		t.Errorf("the log has an argument: %s", log)
	}
}

// TestPagesOfTheRoute has a route that cuts its list itself. It must never be
// asked for all entries to show a few of them.
func TestPagesOfTheRoute(t *testing.T) {
	s, a, route := tester(t, tool{list: "data.items", pages: "data.pagination.totalItems", drop: []string{"data.pagination"}, foreign: true})
	total, width, most := 1234, 1, 0
	route(func(c *api.Call) error {
		page, err1 := strconv.Atoi(c.R.URL.Query().Get("page"))
		size, err2 := strconv.Atoi(c.R.URL.Query().Get("pageSize"))
		if err1 != nil || err2 != nil || page < 1 || size < 1 {
			t.Errorf("asked with %s", c.R.URL.RawQuery)
		}
		most = max(most, size)
		items := []any{}
		for n := (page - 1) * size; n < min(page*size, total); n++ {
			items = append(items, map[string]any{"n": n, "text": strings.Repeat("a", width)})
		}
		return c.JSON(http.StatusOK, map[string]any{"data": map[string]any{"items": items, "pagination": map[string]any{"page": page, "totalItems": total}}})
	})
	// walk reads the whole list from a place on, and returns how many calls it took.
	walk := func(start, limit int) (calls int) {
		t.Helper()
		for next := any(float64(start)); next != nil; calls++ {
			answer := jsonOf(t, s.use(a, "test_answer", map[string]any{"start": next, "limit": limit}))
			data := answer["data"].(map[string]any)
			if answer["total"] != float64(total) || data["pagination"] != nil {
				t.Fatalf("total %v, and beside the list %v", answer["total"], data["pagination"])
			}
			for _, item := range data["items"].([]any) {
				if n := item.(map[string]any)["n"]; n != float64(start) {
					t.Fatalf("entry %v, want %d", n, start)
				}
				start++
			}
			next = answer["next"]
		}
		if start != total {
			t.Errorf("the list ends at %d", start)
		}
		return calls
	}
	if calls := walk(0, 200); calls != 7 || most != 200 {
		t.Errorf("%d calls, and at most %d entries at once", calls, most)
	}
	walk(777, 50)
	walk(1233, 7)
	// Entries that do not fit move the start of the next part to any number.
	width = 700
	walk(0, 199)
	if most > 2*mostLimit {
		t.Errorf("asked for %d entries at once", most)
	}
	for _, start := range []int{total, total + 1, 1 << 62} {
		answer := jsonOf(t, s.use(a, "test_answer", map[string]any{"start": start}))
		if items := answer["data"].(map[string]any)["items"].([]any); len(items) != 0 || answer["next"] != nil || answer["total"] != float64(total) {
			t.Errorf("from %d: %d entries, next %v", start, len(items), answer["next"])
		}
	}
	total = 0
	if answer := jsonOf(t, s.use(a, "test_answer", nil)); answer["total"] != 0.0 || answer["next"] != nil {
		t.Errorf("an empty list: %v", answer)
	}
}

// TestArguments checks how values reach their route, and what is refused before.
func TestArguments(t *testing.T) {
	row := tool{Entry: apitoken.Entry{Method: "POST", Path: "/api/v1/things/{id}"}, fixed: map[string]any{"mode": "x"}, args: []arg{
		{name: "thing", at: "id"}, {name: "count", is: number, optional: true}, {name: "on", is: flag, optional: true}, {name: "open", is: objects, optional: true, of: []arg{{name: "port", at: "ports", is: number}, {name: "note", optional: true}}},
		{name: "cidr", at: "subnet.cidr", optional: true}, {name: "names", at: "subnet.names", is: texts, optional: true}, {name: "kind", only: []string{"a", "b"}, optional: true},
	}}
	request := func(raw string) (string, error) {
		g, err := row.read(json.RawMessage(raw))
		if err != nil {
			return "", err
		}
		r, err := row.request(g)
		if err != nil {
			return "", err
		}
		q := r.question()
		return q.Method + " " + q.Path + " " + string(q.Body), nil
	}
	got, err := request(`{"thing":"a b?c","count":9007199254740993,"on":true,"open":[{"port":443},{"port":80,"note":"n"}],"cidr":"10.0.0.0/8","names":["x"],"kind":null}`)
	if want := `POST /api/v1/things/a%20b%3Fc {"count":9007199254740993,"mode":"x","on":1,"open":[{"ports":443},{"note":"n","ports":80}],"subnet":{"cidr":"10.0.0.0/8","names":["x"]}}`; got != want || err != nil {
		t.Errorf("got  %s, %v\nwant %s", got, err, want)
	}
	for raw, want := range map[string]string{
		`{}`:                                  `The argument "thing" is missing.`,
		`{"thing":null}`:                      `The argument "thing" is missing.`,
		`[]`:                                  `The arguments must be an object.`,
		`{"thing":"x","open":[{"port":"a"}]}`: `The argument "open" is not right: The argument "port" in open must be a whole number.`,
		`{"thing":"x","open":[{"port":1,"to":2}]}`:                    `The argument "open" is not right: There is no argument "to" in open. There are: port, note.`,
		`{"thing":"x","open":{"port":1}}`:                             `The argument "open" must be a list of objects.`,
		`{"thing":"x","names":["a",1]}`:                               `The argument "names" must be a list of texts.`,
		`{"thing":"x","cidr":"a\u0000b"}`:                             `The argument "cidr" has a character that no text can have.`,
		`{"thing":"x","names":["a","b\u0000"]}`:                       `The argument "names" has a character that no text can have.`,
		`{"thing":"x","open":[{"port":1,"note":"\u0000"}]}`:           `The argument "open" is not right: The argument "note" in open has a character that no text can have.`,
		`{"thing":"x","kind":"c"}`:                                    `The argument "kind" must be one of a, b.`,
		`{"thing":"x","on":"yes"}`:                                    `The argument "on" must be true or false.`,
		`{"thing":"x","names":["` + strings.Repeat("a", 4000) + `"]}`: `The argument "names" is longer than 4,000 characters.`,
	} {
		if got, err := request(raw); err == nil || err.Error() != want {
			t.Errorf("%.80s: %s, %v\nwant %s", raw, got, err, want)
		}
	}
	for _, thing := range []string{"", ".", "..", "a/b", `a\b`, "a%2fb", "a\u200bb", "a\nb"} {
		raw, _ := json.Marshal(map[string]string{"thing": thing})
		if got, err := request(string(raw)); err == nil {
			t.Errorf("%q is taken as a part of a path: %s", thing, got)
		}
	}

	guest := tool{Entry: find("get_guest").Entry, args: []arg{aGuest}}
	for _, key := range []string{"c1:qemu:a", "c1:qemu:a:100:1", "c1:vm:a:100", "c1:qemu:a:100,101", "c1:qemu:a:0100", ":qemu:a:100", "c1:qemu::100", "c1:qemu:a/b:100", "c1:qemu:..:100"} {
		g, err := guest.read(json.RawMessage(`{"guest":"` + key + `"}`))
		if err == nil {
			_, err = guest.request(g)
		}
		if err == nil {
			t.Errorf("%s names a guest", key)
		}
	}
	for name, want := range map[string]string{
		"get_guest": "/api/v1/connections/c1/guests/lxc/a/100/config", "get_guest_notes": "/api/v1/guests/c1:lxc:a:100/notes",
		"get_guest_firewall": "/api/v1/firewall/vms/c1/a/lxc/100", "back_up_guest": `/api/v1/connections/c1/nodes/a/vzdump {"mode":"snapshot","storage":"vault","vmid":"100"}`,
	} {
		r, err := find(name).request(given{args: map[string]any{"guest": "c1:lxc:a:100", "storage": "vault"}})
		if err != nil {
			t.Fatal(err)
		}
		if q := r.question(); strings.TrimSpace(q.Path+" "+string(q.Body)) != want {
			t.Errorf("%s: %s %s, want %s", name, q.Path, q.Body, want)
		}
	}
}

// TestAtOnce fills the room for tools, and lets a client leave.
func TestAtOnce(t *testing.T) {
	s, a, route := tester(t, tool{foreign: true})
	inside, goOn := make(chan struct{}, 10), make(chan struct{})
	ended := make(chan error, 10)
	route(func(c *api.Call) error {
		inside <- struct{}{}
		select {
		case <-goOn:
			return c.JSON(http.StatusOK, map[string]any{})
		case <-c.Context().Done():
			ended <- c.Context().Err()
			return c.Context().Err()
		}
	})
	done := make(chan *sdk.CallToolResult, 10)
	for range perToken {
		go func() {
			r, _ := a.CallTool(context.Background(), &sdk.CallToolParams{Name: "test_answer"})
			done <- r
		}()
		<-inside
	}
	if r := s.use(a, "test_answer", nil); !r.IsError || !strings.Contains(textOf(r), noRoom) {
		t.Errorf("one more: %s", textOf(r))
	}
	// Another token has room of its own.
	_, secret := s.token("default", "root", nil, "alerts:read")
	other := s.agent(secret)
	ctx, leave := context.WithCancel(t.Context())
	go func() { <-inside; leave() }()
	if _, err := other.CallTool(ctx, &sdk.CallToolParams{Name: "test_answer"}); err == nil {
		t.Error("the client got an answer after it had left")
	}
	select {
	case <-ended: // reading ends when nobody waits for it
	case <-time.After(10 * time.Second):
		t.Error("the reading goes on")
	}
	close(goOn)
	for range perToken {
		if r := <-done; r == nil || r.IsError {
			t.Errorf("one of the first: %+v", r)
		}
	}
	if r := s.use(a, "test_answer", nil); r.IsError {
		t.Errorf("after them: %s", textOf(r))
	}
}
