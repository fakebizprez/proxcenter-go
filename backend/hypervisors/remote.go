// Package hypervisors reads the machines of the hypervisors ProxCenter can
// migrate from: VMware ESXi and vCenter, Hyper-V, Nutanix and XCP-ng. Ported
// from legacy/frontend/src/lib/{vmware,hyperv,nutanix,xcpng} and the routes of
// the same names.
//
// Intended differences from Node:
//
//   - A route checks connection.view on the connection it reads.
//   - Hyper-V always uses TLS when the address says https. Node turned it off
//     together with the certificate check.
//   - The login to an XCP-ng pool does not follow the address a pool member
//     names as its master, because that would send it the password.
//   - Redirects are not followed, for the same reason.
//   - The id of a machine is checked before it becomes part of a request.
package hypervisors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

type object = map[string]any

// maxAnswer limits what is read of one answer.
const maxAnswer = 64 << 20

// Error is a failure of a hypervisor, in words for the user. They may quote
// the hypervisor.
type Error struct {
	Message string
	Timeout bool
	Status  int    // of an answer over HTTP that is no success
	Code    string // of a refusal by XAPI
	cause   error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

// MaybeDone reports whether a change that failed may still have been made: no
// answer came, or its task went on.
func MaybeDone(err error) bool {
	var e *Error
	return err != nil && (!errors.As(err, &e) || e.Timeout || e.cause != nil)
}

func failed(format string, args ...any) error { return &Error{Message: fmt.Sprintf(format, args...)} }

// Source is a connection to a hypervisor with its opened credentials.
type Source struct {
	ID, Name, Type             string
	SubType, Datacenter, Share string
	BaseURL                    string
	Insecure                   bool
	User, Password             string
}

// Secrets opens stored credentials.
type Secrets interface {
	Decrypt(value string) (string, error)
}

// ErrNoSource means there is no such connection of this type in the tenant.
var ErrNoSource = errors.New("connection not found")

// users are the accounts a stored secret without a user belongs to.
var users = map[string]string{"vmware": "root", "hyperv": "Administrator", "nutanix": "admin", "xcpng": "admin@admin.net"}

// Open reads a connection the tenant owns. kind is its type.
func Open(ctx context.Context, db authz.Querier, secrets Secrets, tenant, id, kind string) (Source, error) {
	rows, err := db.Query(ctx, `SELECT id, name, type, coalesce(sub_type, ''), coalesce(vmware_datacenter, ''), coalesce(hyperv_share_name, ''), "baseUrl", "insecureTLS", '', "apiTokenEnc"
		FROM "Connection" WHERE id = $1 AND tenant_id = $2 AND type = $3`, id, tenant, kind)
	if err != nil {
		return Source{}, err
	}
	s, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Source])
	if errors.Is(err, pgx.ErrNoRows) {
		return Source{}, ErrNoSource
	}
	if err != nil {
		return Source{}, err
	}
	secret, err := secrets.Decrypt(s.Password)
	if err != nil {
		return Source{}, fmt.Errorf("the credentials of connection %s: %w", s.ID, err)
	}
	s.User, s.Password = users[kind], secret
	if s.Pool() {
		s.User = "root"
	}
	if user, password, ok := strings.Cut(secret, ":"); ok && user != "" {
		s.User, s.Password = user, password
	}
	return s, nil
}

// Pool reports whether this is an XCP-ng pool itself, not Xen Orchestra.
func (s Source) Pool() bool { return s.Type == "xcpng" && s.SubType == "xapi" }

// names are how the routes call the types.
var names = map[string]string{"vmware": "VMware", "hyperv": "Hyper-V", "nutanix": "Nutanix", "xcpng": "XCP-ng"}

// mayView checks the right to view the connection in the path.
func mayView(c *api.Call) error { return c.Can("connection.view", authz.Connection(c.Param("id"))) }

// opened opens the connection in the path. Check the right first.
func opened(c *api.Call, kind string) (Source, error) {
	s, err := Open(c.Context(), c.DB, c.Keys, c.Caller.Tenant, c.Param("id"), kind)
	if errors.Is(err, ErrNoSource) {
		return Source{}, api.Refuse(http.StatusNotFound, names[kind]+" connection not found")
	}
	return s, err
}

// view opens the connection in the path for someone who may view it.
func view(c *api.Call, kind string) (Source, error) {
	if err := mayView(c); err != nil {
		return Source{}, err
	}
	return opened(c, kind)
}

// answer turns a failure of a hypervisor into an answer with this status.
func answer(status int, err error) error {
	if e := (*Error)(nil); errors.As(err, &e) {
		return api.Refuse(status, e.Message)
	}
	return err
}

// remote sends requests to one hypervisor.
type remote struct {
	what   string
	client *http.Client
}

func newRemote(what string, insecure bool) remote {
	client := proxmox.HypervisorClient(insecure)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return remote{what, client}
}

func (r remote) close() { r.client.CloseIdleConnections() }

// send returns the whole answer, whatever its status.
func (r remote) send(ctx context.Context, within time.Duration, method, url string, header map[string]string, body string) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, within)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, strings.NewReader(body))
	if err != nil {
		return nil, nil, failed("The address of the %s is not valid", r.what)
	}
	if body == "" {
		req.Body, req.ContentLength = http.NoBody, 0
	}
	for name, value := range header {
		req.Header.Set(name, value)
	}
	lost := func(err error) error {
		if errors.Is(err, context.DeadlineExceeded) {
			return &Error{Message: "The " + r.what + " did not answer in time", Timeout: true, cause: err}
		}
		return &Error{Message: "The " + r.what + " cannot be reached", cause: err}
	}
	res, err := r.client.Do(req)
	if err != nil {
		return nil, nil, lost(err)
	}
	defer res.Body.Close()
	text, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer+1))
	if err != nil {
		return nil, nil, lost(err)
	}
	if len(text) > maxAnswer {
		return nil, nil, failed("The %s sent too long an answer", r.what)
	}
	return res, text, nil
}

func good(res *http.Response) bool { return res.StatusCode >= 200 && res.StatusCode < 300 }

// host is an address without scheme, path and port.
func host(address string) string {
	address = strings.TrimPrefix(strings.TrimPrefix(address, "https://"), "http://")
	address, _, _ = strings.Cut(strings.TrimRight(address, "/"), ":")
	return address
}

// some leaves out a value JavaScript takes for false, as "|| undefined" does.
func some[T comparable](o object, key string, v T) {
	var zero T
	if v != zero {
		o[key] = v
	}
}
