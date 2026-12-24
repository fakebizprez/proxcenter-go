package harness

import (
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// cpRelay stands in for an orchestrator that knows the license and runs the
// commands it is asked to run on a node. With a license Node sends them there,
// and never uses its own SSH connection once an orchestrator listens. Record
// with Node 26: the call fails under Node 24, whose fetch refuses the agent that
// Node gives it.
func cpRelay(t testing.TB) map[string]string {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v1/license/status":
			_, _ = io.WriteString(w, `{"licensed":true,"expired":false,"edition":"enterprise_plus","features":[],"options":["api_access","kubernetes"],"option_quantities":{"kubernetes":100}}`)
		case "/api/v1/ssh/exec":
			var asked struct {
				Host, User, Password, Command string
				Port                          int
			}
			_ = json.NewDecoder(r.Body).Decode(&asked)
			output, err := cpRun(net.JoinHostPort(asked.Host, strconv.Itoa(asked.Port)), asked.User, asked.Password, asked.Command)
			answer := obj{"success": err == nil, "output": output}
			if err != nil {
				answer["error"] = err.Error()
			}
			_ = json.NewEncoder(w).Encode(answer)
		default:
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(s.Close)
	return map[string]string{"ORCHESTRATOR_URL": s.URL, "PROXCENTER_OFFLINE": "true"}
}

func cpRun(address, user, password, command string) (string, error) {
	c, err := ssh.Dial("tcp", address, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.Password(password)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		return "", err
	}
	defer c.Close()
	session, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()
	var output strings.Builder
	session.Stdout = &output
	err = session.Run(command)
	return output.String(), err
}

// cpBoth joins the settings of two stand-ins.
func cpBoth(one, two func(testing.TB) map[string]string) func(testing.TB) map[string]string {
	return func(t testing.TB) map[string]string {
		all := one(t)
		maps.Copy(all, two(t))
		return all
	}
}
