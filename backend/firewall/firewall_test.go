package firewall

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// cluster stands in for Proxmox. It keeps one list of rules, and all calls in
// the order it gets them.
type cluster struct {
	*api.Kit
	mu      sync.Mutex
	rules   []object
	edits   int
	answers map[string]string // the data, by path
	refuse  map[string]string // the message, by method and path
	after   func()            // runs after each change of the rules
	calls   []string
}

func newCluster(t *testing.T, comments ...string) *cluster {
	c := &cluster{Kit: apitest.New(t), answers: map[string]string{}, refuse: map[string]string{}}
	for _, comment := range comments {
		c.rules = append(c.rules, object{"type": "in", "action": "ACCEPT", "enable": 1, "comment": comment})
	}
	pve := httptest.NewServer(http.HandlerFunc(c.answer))
	t.Cleanup(pve.Close)
	if err := c.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	sealed, err := c.Keys.Encrypt("root@pam!t=x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DB.Exec(t.Context(), `WITH c AS (INSERT INTO "Connection" (id, name, type, "baseUrl", "apiTokenEnc", "updatedAt")
		VALUES ('c1', 'c1', 'pve', $1, $2, now()) RETURNING id) INSERT INTO provider_connections (connection_id) SELECT id FROM c`, pve.URL, sealed); err != nil {
		t.Fatal(err)
	}
	return c
}

func (c *cluster) digest() string { return "d" + strconv.Itoa(c.edits) }

func (c *cluster) answer(w http.ResponseWriter, r *http.Request) {
	const list = "/cluster/firewall/rules"
	c.mu.Lock()
	defer c.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	_ = r.ParseForm()
	raw, _ := io.ReadAll(r.Body)
	c.calls = append(c.calls, strings.TrimSpace(r.Method+" "+path+" "+r.PostForm.Encode()+r.URL.RawQuery+string(raw)))
	if message := c.refuse[r.Method+" "+path]; message != "" {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(object{"data": nil, "message": message})
		return
	}
	var data any
	_ = json.Unmarshal([]byte(c.answers[path]), &data)
	if rest, ok := strings.CutPrefix(path, list); ok {
		pos, _ := strconv.Atoi(strings.TrimPrefix(rest, "/"))
		switch r.Method {
		case "GET":
			rows := []object{}
			for i, rule := range c.rules {
				row := object{"pos": i, "digest": c.digest()}
				for k, v := range rule {
					row[k] = v
				}
				rows = append(rows, row)
			}
			data = rows
		case "POST":
			c.rules = slices.Insert(c.rules, 0, object{"type": r.Form.Get("type"), "action": r.Form.Get("action"), "comment": r.Form.Get("comment")})
		case "DELETE":
			c.rules = slices.Delete(c.rules, pos, pos+1)
		case "PUT":
			rule := c.rules[pos]
			if to := r.Form.Get("moveto"); to != "" {
				at, _ := strconv.Atoi(to)
				c.rules = slices.Insert(c.rules, at, rule)
				if at <= pos {
					pos++
				}
				c.rules = slices.Delete(c.rules, pos, pos+1)
			} else {
				rule["comment"] = r.Form.Get("comment")
			}
		}
		if r.Method != "GET" {
			c.edits++
			if c.after != nil {
				c.after()
			}
		}
	}
	_ = json.NewEncoder(w).Encode(object{"data": data})
}

func (c *cluster) order() string {
	var out []string
	for _, rule := range c.rules {
		out = append(out, field(rule, "comment"))
	}
	return strings.Join(out, " ")
}

// call runs a handler as root and returns its answer and the calls it made.
func (c *cluster) call(t *testing.T, do func(*api.Call) error, body string, params ...string) (int, object, []string) {
	t.Helper()
	call := apitest.Call(t, c.Kit, body, append([]string{"connectionId", "c1"}, params...)...)
	c.mu.Lock()
	c.calls = nil
	c.mu.Unlock()
	err := do(call)
	c.mu.Lock()
	defer c.mu.Unlock()
	var refusal *api.Refusal
	if errors.As(err, &refusal) {
		text, _ := json.Marshal(refusal.Body)
		var out object
		_ = json.Unmarshal(text, &out)
		return refusal.Status, out, c.calls
	}
	if err != nil {
		return 0, object{"error": err.Error()}, c.calls
	}
	w := call.W.(*httptest.ResponseRecorder)
	var out object
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, c.calls
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	a, _ := json.Marshal(got)
	b, _ := json.Marshal(want)
	if string(a) != string(b) {
		t.Errorf("%s:\n got  %s\n want %s", what, a, b)
	}
}

func TestCardWith(t *testing.T) {
	for line, want := range map[string]string{
		"virtio=AA:BB,bridge=vmbr0":                         "virtio=AA:BB,bridge=vmbr0,firewall=1",
		"bridge=vmbr0,firewall=0,virtio=AA:BB,tag=5":        "virtio=AA:BB,bridge=vmbr0,firewall=1,tag=5",
		"name=eth0,bridge=vmbr0,hwaddr=AA:BB,ip=dhcp,noval": "name=eth0,hwaddr=AA:BB,bridge=vmbr0,ip=dhcp,firewall=1",
	} {
		same(t, line, cardWith(line, true), want)
	}
	same(t, "off", cardWith("virtio=A,firewall=1", false), "virtio=A,firewall=0")
	same(t, "filtered", filteredCard("virtio=A,flag,firewall=0,tag=5"), "virtio=A,flag,firewall=1,tag=5")
	same(t, "filtered, new", filteredCard("virtio=A,flag"), "virtio=A,flag,firewall=1")
}

// The cards are written in one change, after the configuration is read.
func TestSetCards(t *testing.T) {
	c := newCluster(t)
	c.answers["/cluster/resources"] = `[{"type":"qemu","vmid":100,"node":"pve1"}]`
	c.answers["/nodes/pve1/qemu/100/config"] = `{"net0":"virtio=A,bridge=b","net3":"virtio=B,bridge=b","name":"x"}`
	w := newWatch(c.Kit)
	status, _, calls := c.call(t, ofOwnGuest(manage, w.setCards), `{"enable":true}`, "node", "pve1", "vmType", "qemu", "vmid", "100")
	calls = slices.DeleteFunc(calls, func(s string) bool { return strings.HasPrefix(s, "GET /cluster/") })
	same(t, "status", status, 200)
	same(t, "calls", calls, []string{"GET /nodes/pve1/qemu/100/config", "PUT /nodes/pve1/qemu/100/config net0=virtio%3DA%2Cbridge%3Db%2Cfirewall%3D1&net3=virtio%3DB%2Cbridge%3Db%2Cfirewall%3D1"})
}

func TestForms(t *testing.T) {
	read := func(s string) loose.Object {
		in, err := loose.Read(strings.NewReader(s))
		if err != nil {
			t.Fatal(err)
		}
		return in
	}
	same(t, "change", ruleForm(read(`{"type":"in","source":"","comment":"x","dport":0,"enable":0,"moveto":0}`)),
		[][2]string{{"type", "in"}, {"enable", "0"}, {"comment", "x"}, {"delete", "source"}, {"moveto", "0"}})
	same(t, "new", newRuleForm(read(`{"type":"in","action":"DROP","pos":3,"log":"info"}`)),
		[][2]string{{"type", "in"}, {"action", "DROP"}, {"enable", "1"}, {"log", "info"}, {"pos", "3"}})
	same(t, "options", optionsForm(read(`{"policy_in":"DROP","enable":0,"other":1}`)), [][2]string{{"enable", "0"}, {"policy_in", "DROP"}})
	for address, want := range map[string]bool{"10.0.0.0/8": true, "dc/office": true, "::1": true, "a/../b": false, "a//b": false, "a b": false, "": false} {
		same(t, address, isAddress(address), want)
	}
}
