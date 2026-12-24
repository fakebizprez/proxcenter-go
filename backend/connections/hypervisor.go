package connections

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// pingESXi reports whether an ESXi host or a vCenter answers. Any answer will
// do, because the login is tried only when guests are moved.
func pingESXi(ctx context.Context, baseURL string, insecure bool) bool {
	client := proxmox.HypervisorClient(insecure)
	defer client.CloseIdleConnections()
	for _, path := range []string{"/sdk/vimServiceVersions.xml", "/"} {
		if func() bool {
			ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
			if err != nil {
				return false
			}
			res, err := client.Do(req)
			if err != nil {
				return false
			}
			_ = res.Body.Close()
			return true
		}() {
			return true
		}
	}
	return false
}

// xen is a login to an XCP-ng pool: through Xen Orchestra, or with direct set
// to the pool master itself.
type xen struct {
	direct         bool
	baseURL        string
	user, password string
	insecure       bool
}

func xenMode(subType string) string {
	if subType == "xapi" {
		return subType
	}
	return "xo"
}

// poolURL is the address of a pool master, given as an IP address, a name or a
// URL. Its API is only on https.
func poolURL(address string) string {
	address = strings.TrimRight(strings.TrimSpace(address), "/")
	if scheme, rest, ok := strings.Cut(address, "://"); ok && (strings.EqualFold(scheme, "http") || strings.EqualFold(scheme, "https")) {
		if strings.EqualFold(scheme, "http") {
			return "https://" + rest
		}
		return address
	}
	return "https://" + address
}

var (
	errNoAnswer = errors.New("no answer")
	badLogin    = regexp.MustCompile(`SESSION_AUTHENTICATION_FAILED|XO API error: 401\b|XAPI HTTP 401\b`)
)

// test logs in and lists the hosts. Its answer is what to tell the user, or ""
// when it worked.
func (x xen) test(ctx context.Context) string {
	client := proxmox.HypervisorClient(x.insecure)
	defer client.CloseIdleConnections()
	what, backend, hint := "XO", "XO server", "Verify the XO URL and credentials."
	try := x.orchestra
	if x.direct {
		what, backend, hint = "pool", "the pool master", "Verify the pool master address and the root credentials."
		try = x.pool
	}
	err := try(ctx, client)
	if err == nil {
		return ""
	}
	reason := err.Error()
	switch {
	case errors.Is(err, errNoAnswer):
		reason = "Unable to connect to " + backend
	case badLogin.MatchString(reason):
		reason = "Invalid credentials"
	}
	return "XCP-ng " + what + " connection failed: " + reason + ". " + hint
}

func send(client *http.Client, req *http.Request) (*http.Response, []byte, error) {
	req.Header.Set("Accept", "application/json")
	res, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	return res, body, nil
}

func (x xen) orchestra(ctx context.Context, client *http.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(x.baseURL, "/")+"/rest/v0/hosts?fields=name_label,address,version", nil)
	if err != nil {
		return errors.New("the address is not valid")
	}
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(x.user+":"+x.password)))
	res, body, err := send(client, req)
	if err != nil {
		return err
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return errors.New("XO API error: " + res.Status)
	}
	if !json.Valid(body) {
		return errors.New("the answer is not valid JSON")
	}
	return nil
}

// fault is an error of the API of XCP-ng.
type fault struct {
	code string
	data []string
}

func (f *fault) Error() string { return strings.Join(append([]string{f.code}, f.data...), " ") }

func (x xen) pool(ctx context.Context, client *http.Client) error {
	base := poolURL(x.baseURL)
	login := func() (session string, err error) {
		result, err := call(ctx, client, base, 1, "session.login_with_password", x.user, x.password, "2.0", "proxcenter")
		if err == nil {
			err = json.Unmarshal(result, &session)
		}
		return session, err
	}
	session, err := login()
	// Another member of the pool says where the master is.
	if f := (*fault)(nil); errors.As(err, &f) && f.code == "HOST_IS_SLAVE" && len(f.data) > 0 && f.data[0] != "" {
		base = poolURL(f.data[0])
		session, err = login()
	}
	if err != nil {
		return err
	}
	_, err = call(ctx, client, base, 2, "host.get_all_records", session)
	_, _ = call(context.WithoutCancel(ctx), client, base, 3, "session.logout", session)
	return err
}

func call(ctx context.Context, client *http.Client, base string, id int, method string, params ...string) (json.RawMessage, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	body, err := json.Marshal(object{"jsonrpc": "2.0", "id": id, "method": method, "params": params})
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/jsonrpc", bytes.NewReader(body))
	if err != nil {
		return nil, errors.New("the address is not valid")
	}
	req.Header.Set("Content-Type", "application/json")
	res, raw, err := send(client, req)
	if err != nil {
		return nil, err
	}
	var answer struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
			Data    []any  `json:"data"`
		} `json:"error"`
	}
	bad := json.Unmarshal(raw, &answer)
	if answer.Error != nil {
		f := &fault{code: answer.Error.Message}
		if f.code == "" {
			f.code = "XAPI_ERROR"
		}
		for _, d := range answer.Error.Data {
			f.data = append(f.data, fmt.Sprint(d))
		}
		return nil, f
	}
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return nil, fmt.Errorf("XAPI HTTP %s on %s", res.Status, method)
	}
	if bad != nil {
		return nil, errors.New("the answer is not valid JSON")
	}
	return answer.Result, nil
}
