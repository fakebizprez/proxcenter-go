package lab

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
)

const secret = "/etc/haproxy/pxc"

// tell is ask with a JSON body, as a command with several words needs it.
func tell(t *testing.T, c *Cluster, path string, body obj) (int, obj) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	r, err := http.NewRequestWithContext(t.Context(), "POST", c.URL+"/api2/json"+path, bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "PVEAPIToken="+Token)
	r.Header.Set("Content-Type", "application/json")
	client := http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // its own server
	res, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out obj
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, out
}

func proxyFile(sum, more string) string {
	return "global\n    description pxc-" + sum + "\n" + more
}

// The guest agent runs commands and writes files, and one machine plays HAProxy and
// keepalived as far as the scripts of backend/balancers see them.
func TestAgent(t *testing.T) {
	c := New(t, "pve1", nil)
	put := func(vmid int, mac string) {
		c.Put(vmid, Guest{Kind: "qemu", Status: "running", Inside: &Inside{}, Config: obj{"agent": "enabled=1", "net0": "virtio=" + mac + ",bridge=front", "net1": "virtio=BC:24:11:00:00:0" + mac[16:] + ",bridge=vmbr1"}})
	}
	put(9001, "BC:24:11:00:00:01")
	put(9002, "BC:24:11:00:00:02")
	at := "/nodes/pve1/qemu/9001/agent"
	exec := func(command ...string) (out, why string, code int) {
		t.Helper()
		status, answer := tell(t, c, at+"/exec", obj{"command": command})
		started, _ := answer["data"].(obj)
		if status != 200 || started["pid"] == nil {
			t.Fatalf("%q: %d %v", command, status, answer)
		}
		_, answer = ask(t, c, "GET", at+"/exec-status?pid="+number(started["pid"]), nil)
		ended, _ := answer["data"].(obj)
		if ended["exited"] != 1.0 {
			t.Fatalf("%q did not end: %v", command, answer)
		}
		out, _ = ended["out-data"].(string)
		why, _ = ended["err-data"].(string)
		return out, why, int(ended["exitcode"].(float64))
	}
	script := func(name string, args ...string) (string, string, int) {
		t.Helper()
		return exec(append([]string{"sh", "-c", "…", name}, args...)...)
	}
	write := func(path, text string) {
		t.Helper()
		if status, answer := tell(t, c, at+"/file-write", obj{"file": path, "content": base64.StdEncoding.EncodeToString([]byte(text)), "encode": 0}); status != 200 {
			t.Fatalf("%s: %d %v", path, status, answer)
		}
	}
	place := func(path, text string) {
		t.Helper()
		folder, _, code := exec("sh", "-c", `mkdir -p "$r"; mktemp -d -- "$r/$2"`, "sh", "/var/lib/.pxc-restore", "job-XXXXXXXX")
		folder = strings.TrimSpace(folder)
		if code != 0 || !strings.HasPrefix(folder, "/var/lib/.pxc-restore/job-") {
			t.Fatalf("the folder on the way: %q, %d", folder, code)
		}
		write(folder+"/1.file", text)
		if _, why, code := exec("sh", "-c", `mv -fT -- "$s" "$t"`, "sh", folder+"/1.file", path, "600", "0:0", "", "1"); code != 0 {
			t.Fatalf("%s: %s", path, why)
		}
		exec("sh", "-c", `rm -rf -- "$1"`, "sh", folder)
	}
	look := func() []string {
		t.Helper()
		out, _, code := script("pxc-look", "203.0.113.20")
		if code != 0 {
			t.Fatal(code)
		}
		return strings.Split(strings.TrimSpace(out), "\n")
	}
	has := func(when string, lines ...string) {
		t.Helper()
		got := look()
		for _, l := range lines {
			if !slices.Contains(got, l) {
				t.Errorf("%s: no %q in %q", when, l, got)
			}
		}
	}

	if _, _, code := script("pxc-prepare"); code != 0 {
		t.Errorf("prepare: %d", code)
	}
	has("at first", "file -", "alive - inactive", "runs ", "holds no")
	if out, _, _ := script("pxc-cards"); out != "lo 00:00:00:00:00:00\nens18 bc:24:11:00:00:01\nens19 bc:24:11:00:00:01\n" {
		t.Errorf("the cards: %q", out)
	}
	if _, why, code := script("nobody knows this"); code != 127 || why == "" {
		t.Errorf("a script nobody knows: %d %s", code, why)
	}

	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	first := proxyFile(a, "backend to-x\n    server t1 10.0.0.11:80 id 1\n    server t4 10.0.0.12:80 id 4\n")
	place(secret+"/new.cfg", first)
	if _, why, code := script("pxc-apply", a); code != 0 {
		t.Fatalf("the first file: %d %s", code, why)
	}
	c.Open(9001, func(in *Inside) {
		if in.Files["/etc/haproxy/haproxy.cfg"] != first || in.Modes["/etc/haproxy/haproxy.cfg"] != "600" || in.Files[secret+"/new.cfg"] != "" {
			t.Errorf("the files: %v %v", in.Files, in.Modes)
		}
		in.Checks = map[string]string{"10.0.0.12:80": "L4CON"}
	})
	has("with the first file", "file "+sum(first), "runs pxc-"+a, "stat to-x,t1,UP,L4OK,", "stat to-x,t4,DOWN,L4CON,")

	c.Open(9001, func(in *Inside) { in.Refuses = "[ALERT] no" })
	place(secret+"/new.cfg", proxyFile(b, ""))
	if _, why, code := script("pxc-apply", b); code != 10 || why != "[ALERT] no" {
		t.Errorf("a refusal: %d %s", code, why)
	}
	has("after a refusal", "file "+sum(first), "runs pxc-"+a)
	c.Open(9001, func(in *Inside) { in.Refuses, in.Keeps = "", true })
	place(secret+"/new.cfg", proxyFile(b, ""))
	if _, _, code := script("pxc-apply", b); code != 11 {
		t.Errorf("a reload that HAProxy gives up: %d", code)
	}
	has("after a reload that HAProxy gave up", "file "+sum(first), "runs pxc-"+a)
	c.Open(9001, func(in *Inside) { in.Keeps = false })
	place(secret+"/new.cfg", proxyFile(b, "    bind 203.0.113.20:443 ssl crt "+a+".pem\n"))
	if _, why, code := script("pxc-apply", b); code != 10 || !strings.Contains(why, a+".pem") {
		t.Errorf("a certificate that is not there: %d %s", code, why)
	}
	place(secret+"/"+a+".pem", "x")
	place(secret+"/"+sum("y")+".pem", "y")
	has("with certificates", "pem "+a+" "+sum("x"), "pem "+sum("y")+" "+sum("y"))
	script("pxc-tidy", a)
	if got := look(); !slices.Contains(got, "pem "+a+" "+sum("x")) || slices.Contains(got, "pem "+sum("y")+" "+sum("y")) {
		t.Errorf("after tidying: %q", got)
	}

	// The address goes to one of two machines, and stays there until that one fails.
	alive := "vrrp_instance balancer {\n    virtual_ipaddress {\n        203.0.113.20/24 dev ens19\n    }\n}\n"
	start := func(vmid int) {
		t.Helper()
		at = "/nodes/pve1/qemu/" + number(float64(vmid)) + "/agent"
		place(secret+"/new.cfg", first)
		script("pxc-apply", a)
		place(secret+"/new.conf", alive)
		if _, why, code := script("pxc-alive"); code != 0 {
			t.Fatalf("keepalived: %d %s", code, why)
		}
	}
	start(9002)
	has("alone", "alive "+sum(alive)+" active", "holds yes")
	start(9001)
	has("the second one", "holds no")
	if got := c.Holders("203.0.113.20"); !slices.Equal(got, []int{9002}) {
		t.Errorf("held by %v", got)
	}
	c.Open(9002, func(in *Inside) { in.Loaded = "" }) // HAProxy is off
	has("the other one lost HAProxy", "holds yes")
	c.Restart(9002)
	has("the other one is back", "holds yes")
	if status, _ := ask(t, c, "POST", "/nodes/pve1/qemu/9001/status/stop", nil); status != 200 {
		t.Error(status)
	}
	if got := c.Holders("203.0.113.20"); !slices.Equal(got, []int{9002}) {
		t.Errorf("held by %v", got)
	}
	if status, _ := tell(t, c, at+"/exec", obj{"command": []string{"true"}}); status != 500 {
		t.Errorf("a machine that is off runs a command: %d", status)
	}

	// A copy has the files of its source, and changes only its own.
	ask(t, c, "POST", "/nodes/pve1/qemu/9001/clone", map[string][]string{"newid": {"9003"}, "full": {"1"}, "name": {"copy"}})
	c.Open(9003, func(in *Inside) { in.Files["/etc/haproxy/haproxy.cfg"] = "mine" })
	c.Open(9001, func(in *Inside) {
		if in.Files["/etc/haproxy/haproxy.cfg"] != first {
			t.Error("a copy shares its files")
		}
	})
	if commands := c.Commands(9001); !slices.ContainsFunc(commands, func(s string) bool { return strings.HasSuffix(s, "pxc-apply "+a) }) {
		t.Errorf("the commands: %q", commands)
	}
	c.Change(9002, func(g *Guest) { g.Silent = true })
	if status, _ := tell(t, c, "/nodes/pve1/qemu/9002/agent/exec", obj{"command": []string{"true"}}); status != 500 {
		t.Errorf("a silent agent runs a command: %d", status)
	}
}

func number(v any) string { raw, _ := json.Marshal(v); return string(raw) }
