package harness

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// kbGo starts Go alone with the stage of a scenario.
func kbGo(t *testing.T, scenario string, users ...string) (s *Side, do func(step Step, says string) obj) {
	s = NewLab(t).For(t, scenario).Start(t, "go", goServer)
	do = func(step Step, says string) obj {
		t.Helper()
		got := s.Run(t, step)
		if step.Status != 0 && got["status"] != step.Status || !strings.Contains(encode(got["body"]), says) {
			t.Errorf("%s: status %v, want %d with %s: %s", step.Name, got["status"], step.Status, says, encode(got["body"]))
		}
		return got
	}
	Observe(t, s, kbStage(users...))
	return s, do
}

// Node hands the calls of the kubectl relay to the closed orchestrator, so no
// recording shows them.
func TestKubectlRelay(t *testing.T) {
	t.Parallel()
	s, do := kbGo(t, "k8s-relay", "member", "viewer")
	const relay = kbPath + "/{{cluster}}/relay"
	mine := obj{"password": password, "totpCode": "{{code}}"}
	do(tnSend("on", "admin", "PATCH", relay+"/settings", obj{"enabled": true}, 200), "")
	token := func(user string) string {
		do(tnSend("a token for "+user, user, "POST", relay, mine, 201).tnBefore(kbCode(user)).tnSave(user, "kubeconfig"), "")
		_, after, _ := strings.Cut(s.variables[user], "token: ")
		found, _, _ := strings.Cut(after, "\n")
		return strings.Trim(found, `"`)
	}
	member, viewer := token("member"), token("viewer")
	call := func(name, method, path, token string, body any, status int, extra ...string) obj {
		t.Helper()
		h := map[string]string{"X-Forwarded-Proto": "https", "Authorization": "Bearer " + token}
		for i := 0; i < len(extra); i += 2 {
			h[extra[i]] = extra[i+1]
		}
		return do(Step{Name: name, Method: method, Path: "/k8s-relay/{{cluster}}" + path, JSON: body, Header: h, Status: status}, "")
	}
	seen := func(got obj, step string, wants ...string) {
		t.Helper()
		calls := encode(got["kube"]) + encode(got["kube reads"])
		for _, want := range wants {
			if !strings.Contains(calls, want) {
				t.Errorf("%s: the cluster did not get %s: %s", step, want, calls)
			}
		}
	}

	got := call("read as the member", "GET", "/api/v1/namespaces/shop/pods?limit=1", member, nil, 200,
		"Impersonate-User", "system:admin", "Impersonate-Group", "system:masters", "Impersonate-Uid", "0", "Cookie", "a=b")
	seen(got, "read as the member", "member@example.test", `"limit":"1"`)
	if calls := encode(got); strings.Contains(calls, "system:masters") || strings.Contains(calls, "system:admin") {
		t.Errorf("the caller chose who it is: %s", calls)
	}
	got = call("change as the member", "DELETE", "/api/v1/namespaces/shop/pods/web-2-b", member, nil, 200)
	seen(got, "change as the member", "member@example.test")
	if log := encode(got["database"]); !strings.Contains(log, "kubectl.delete") || !strings.Contains(log, "web-2-b") {
		t.Errorf("the change is not in the log: %s", log)
	}
	seen(call("read as the viewer", "GET", "/api/v1/nodes", viewer, nil, 200), "read as the viewer", "viewer@example.test")
	for name, header := range map[string]string{"no token": "", "a wrong token": "pxck_" + strings.Repeat("a", 43), "the token of the cluster": KubeToken} {
		if got := call(name, "GET", "/api/v1/nodes", header, nil, 401); got["kube reads"] != nil {
			t.Errorf("%s reached the cluster", name)
		}
	}

	// An open terminal ends with its token.
	kbKube(s).exec = func(string, []string) KubeRun { return KubeRun{Echo: true} }
	open := func() *websocket.Conn {
		t.Helper()
		address := strings.Replace(s.URL, "http", "ws", 1) + "/k8s-relay/" + s.variables["cluster"] + "/api/v1/namespaces/shop/pods/web-2-a/exec?command=sh&container=web&stdin=true&stdout=true"
		conn, _, err := websocket.Dial(t.Context(), address, &websocket.DialOptions{Subprotocols: []string{"v5.channel.k8s.io"},
			HTTPHeader: http.Header{"Authorization": {"Bearer " + member}, "X-Forwarded-Proto": {"https"}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.Write(t.Context(), websocket.MessageBinary, []byte("\x00hello")); err != nil {
			t.Fatal(err)
		}
		for said := ""; !strings.Contains(said, "hello"); {
			_, answer, err := conn.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			said += string(answer)
		}
		return conn
	}
	conn := open()
	defer func() { _ = conn.CloseNow() }()
	do(tnGet("the session is shown", "admin", relay+"/sessions", 200), `"exec"`)
	do(tnSend("take it back", "member", "DELETE", relay, nil, 200), `"callsEnded":1`)
	ended := make(chan error, 1)
	go func() { _, _, err := conn.Read(t.Context()); ended <- err }()
	select {
	case err := <-ended:
		if err == nil {
			t.Error("the terminal went on after its token was taken back")
		}
	case <-time.After(5 * time.Second):
		t.Error("the terminal is still open")
	}
	if got := call("after it was taken back", "GET", "/api/v1/namespaces/shop/pods", member, nil, 401); !strings.Contains(encode(got["database"]), "kubectl.refused") {
		t.Errorf("the use of a token that was taken back is not in the log: %s", encode(got["database"]))
	}
	do(tnSend("off", "admin", "PATCH", relay+"/settings", obj{"enabled": false}, 200), "")
	call("after it was turned off", "GET", "/api/v1/nodes", viewer, nil, 401)
}
