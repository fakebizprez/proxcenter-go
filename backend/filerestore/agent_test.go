package filerestore

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// A file with a secret is written where only root can look, and gets its rights before
// it gets its name. Nothing of it is ever in a command.
func TestAgentPut(t *testing.T) {
	k := apitest.New(t)
	const staging = stagingRoot + "/job-12345678"
	var did []string
	written := map[string][]byte{}
	refuse := ""
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var sent struct {
			Command []string `json:"command"`
			Input   *string  `json:"input-data"`
			File    string   `json:"file"`
			Content string   `json:"content"`
		}
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&sent); err != nil && err != io.EOF {
				t.Error(err)
			}
		}
		answer := row{}
		switch _, call, _ := strings.Cut(r.URL.Path, "/qemu/9001/agent/"); call {
		case "ping":
			did = append(did, "ping")
		case "exec":
			if strings.Contains(strings.Join(sent.Command, " "), "SECRET") {
				t.Errorf("the secret is in a command: %q", sent.Command)
			}
			kind := "?"
			for name, script := range map[string]script{"stage": stagingScript, "join": joinScript, "place": placeScript, "remove": removeScript} {
				if len(sent.Command) > 3 && sent.Command[2] == script.sh {
					kind = name + " " + strings.Join(sent.Command[4:], " ")
				}
			}
			if sent.Command[0] == "pxc" {
				kind = strings.Join(sent.Command, " ") + " < " + *sent.Input
			}
			did = append(did, kind)
			answer = row{"pid": 1}
		case "exec-status":
			answer = row{"exited": 1, "exitcode": 0, "out-data": staging, "err-data": ""}
			if refuse != "" && strings.HasPrefix(did[len(did)-1], refuse) {
				answer = row{"exited": 1, "exitcode": 5, "err-data": "is a directory"}
			}
		case "file-write":
			raw, err := base64.StdEncoding.DecodeString(sent.Content)
			if err != nil {
				t.Error(err)
			}
			did = append(did, "write "+sent.File)
			written[sent.File] = raw
		default:
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(data{answer})
	}))
	defer s.Close()
	a := NewAgent(k.Proxmox, proxmox.Connection{BaseURL: s.URL, Token: "t", InsecureTLS: true}, "pve1", 9001)
	is := func(when string, want ...string) {
		t.Helper()
		if !slices.Equal(did, want) {
			t.Errorf("%s: %q", when, did)
		}
		did = nil
	}
	if err := a.Ping(t.Context()); err != nil {
		t.Fatal(err)
	}
	is("asked", "ping")
	if err := a.Put(t.Context(), "/etc/x/key.pem", []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	is("a short file", "stage "+stagingRoot+" job-XXXXXXXX", "write "+staging+"/1.file", "place "+staging+"/1.file /etc/x/key.pem 600 0:0  1")
	if string(written[staging+"/1.file"]) != "SECRET" {
		t.Errorf("wrote %q", written)
	}
	long := []byte(strings.Repeat("SECRET ", agentChunk/6))
	if err := a.Put(t.Context(), "/etc/x/long", long, 0o644); err != nil {
		t.Fatal(err)
	}
	is("a long file", "write "+staging+"/2.00000000", "write "+staging+"/2.00000001", "join "+staging+"/2.file "+staging+"/2.00000000 "+staging+"/2.00000001", "place "+staging+"/2.file /etc/x/long 644 0:0  1")
	refuse = "place"
	if err := a.Put(t.Context(), "/etc/x", []byte("SECRET"), 0o600); err == nil || !strings.Contains(err.Error(), "is a directory") || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("a folder is in the way: %v", err)
	}
	refuse, did = "", nil
	out, err := a.Run(t.Context(), []string{"pxc", "x"}, "in \"put\" <&>", time.Second)
	if err != nil || out.Code != 0 || out.Out != staging {
		t.Errorf("run: %+v, %v", out, err)
	}
	is("a program", `pxc x < in "put" <&>`)
	if err := a.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	is("closed", "remove "+staging)
	if err := a.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	is("closed twice")
}
