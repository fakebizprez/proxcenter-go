package filerestore

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

// source is the backup files come from: on a storage of Proxmox VE, or straight
// on a Backup Server. It is stored as the request gave it.
type source struct {
	Kind string `json:"kind"`

	Connection string `json:"connId,omitempty"`
	Storage    string `json:"storage,omitempty"`
	Volume     string `json:"volume,omitempty"`

	Server    string  `json:"pbsId,omitempty"`
	Datastore string  `json:"datastore,omitempty"`
	Namespace *string `json:"namespace,omitempty"`
	Type      string  `json:"backupType,omitempty"`
	ID        string  `json:"backupId,omitempty"`
	Time      int64   `json:"backupTime,omitempty"`
	Archive   string  `json:"archive,omitempty"`
}

func (src source) namespace() string {
	if src.Namespace == nil {
		return ""
	}
	return *src.Namespace
}

// item is a file or a folder of the backup.
type item struct {
	Path   string `json:"path"`
	Folder bool   `json:"directory"`
	Size   *int64 `json:"size,omitempty"`
}

// guest is the machine or container that gets the files.
type guest struct {
	Connection string `json:"connId"`
	Node       string `json:"node"`
	Type       string `json:"type"`
	VMID       int    `json:"vmid"`
}

type destination struct {
	Mode  string `json:"mode"` // "original" or "custom"
	Path  string `json:"path,omitempty"`
	Drive string `json:"windowsDrive,omitempty"`
}

type login struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	User       string `json:"username"`
	Password   string `json:"password"`
	Key        string `json:"privateKey"`
	Passphrase string `json:"passphrase"`
	HostKey    string `json:"hostKeyFingerprint"`
	OnlyKey    bool   `json:"onlyHostKey"` // a test then only shows the host key, and gets no password
}

func (l login) access() nodessh.GuestAccess {
	return nodessh.GuestAccess{Host: l.Host, Port: l.Port, User: l.User, Password: l.Password, Key: l.Key, Passphrase: l.Passphrase, HostKey: l.HostKey}
}

type request struct {
	Source   source      `json:"source"`
	Items    []item      `json:"items"`
	Guest    guest       `json:"target"`
	Method   string      `json:"method"` // "agent" or "ssh"
	To       destination `json:"destination"`
	Conflict string      `json:"conflict"`
	SSH      *login      `json:"ssh"`
}

func is(ok func(string) bool) func(any) bool { return func(v any) bool { return ok(v.(string)) } }

func text(most int) s.Type { return s.String().Trim().Min(1).Max(most) }

const mostSafe = 1<<53 - 1

var (
	id = text(64)

	unknownSource = s.Object().Refine(func(any) bool { return false }, "Invalid discriminator value. Expected 'pve' | 'pbs'", "kind")
	sources       = map[string]s.Type{
		"pve": s.Object(
			s.Field{Name: "kind", Type: s.String()},
			s.Field{Name: "connId", Type: id},
			s.Field{Name: "storage", Type: text(128)},
			s.Field{Name: "volume", Type: text(512)},
		),
		"pbs": s.Object(
			s.Field{Name: "kind", Type: s.String()},
			s.Field{Name: "pbsId", Type: id},
			s.Field{Name: "datastore", Type: text(64)},
			s.Field{Name: "namespace", Type: s.String().Trim().Max(256).Optional()},
			s.Field{Name: "backupType", Type: s.Enum("vm", "ct", "host")},
			s.Field{Name: "backupId", Type: text(128)},
			s.Field{Name: "backupTime", Type: s.Int(-mostSafe, mostSafe).Refine(func(v any) bool { return v.(float64) > 0 }, "Too small: expected number to be >0")},
			s.Field{Name: "archive", Type: text(128).Refine(is(func(v string) bool {
				return strings.HasSuffix(v, folderArchive) && !strings.Contains(v, "/")
			}), "Only pxar archives can be restored from PBS directly")},
		),
	}

	items = s.ListOf(s.Object(
		s.Field{Name: "path", Type: s.String().Min(1).Max(4096).Refine(is(func(v string) bool {
			return strings.HasPrefix(v, "/") && !climbs(v) && !strings.Contains(v, "\x00")
		}), "Invalid path")},
		s.Field{Name: "directory", Type: s.Bool()},
		s.Field{Name: "size", Type: s.Int(0, mostSafe).Optional()},
	), 200).Min(1)

	target = s.Object(
		s.Field{Name: "connId", Type: id},
		s.Field{Name: "node", Type: text(128)},
		s.Field{Name: "type", Type: s.Enum("qemu", "lxc")},
		s.Field{Name: "vmid", Type: s.Int(1, 999_999_999)},
	)

	method     = s.Enum("agent", "ssh")
	guestPath  = regexp.MustCompile(`^(/|[A-Za-z]:[\\/])`)
	driveForm  = regexp.MustCompile(`^[A-Za-z]$`)
	printForm  = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/]{43}$`)
	folderForm = s.Object(
		s.Field{Name: "mode", Type: s.Enum("original", "custom")},
		s.Field{Name: "path", Type: s.String().Trim().Max(4096).Refine(is(func(v string) bool {
			return v == "" || (guestPath.MatchString(v) || isHome(v)) && !climbs(v) && !strings.Contains(v, "\x00")
		}), "Invalid folder").Optional()},
		s.Field{Name: "windowsDrive", Type: s.String().Pattern("/^[A-Za-z]$/", driveForm.MatchString, "Invalid string: must match pattern /^[A-Za-z]$/").Optional()},
	)
	// A test shows the host key, and a job needs the one that was confirmed.
	testLogin = loginForm(hostKey.Optional(), s.Field{Name: "onlyHostKey", Type: s.Bool().Optional()})
	jobLogin  = loginForm(hostKey)
	hostKey   = s.String().Pattern("/^SHA256:[A-Za-z0-9+/]{43}$/", printForm.MatchString, "Invalid host key fingerprint")

	testForm = s.Object(
		s.Field{Name: "target", Type: target},
		s.Field{Name: "method", Type: method},
		s.Field{Name: "ssh", Type: testLogin.Optional()},
	)
)

func loginForm(hostKey s.Type, more ...s.Field) s.Type {
	return s.Object(append([]s.Field{
		{Name: "host", Type: text(255)},
		{Name: "port", Type: s.Int(1, 65535).Optional()},
		{Name: "username", Type: text(128)},
		{Name: "password", Type: s.String().Max(4096).Optional()},
		{Name: "privateKey", Type: s.String().Max(16384).Optional()},
		{Name: "passphrase", Type: s.String().Max(4096).Optional()},
		{Name: "hostKeyFingerprint", Type: hostKey},
	}, more...)...).Refine(func(v any) bool {
		login := v.(map[string]any)
		return loose.Truthy(login["onlyHostKey"]) || loose.Truthy(login["password"]) || loose.Truthy(login["privateKey"])
	}, "A password or a private key is required")
}

func jobForm(body any) s.Type {
	from := unknownSource
	if fields, ok := body.(map[string]any); ok {
		if src, ok := fields["source"].(map[string]any); ok {
			if known, ok := sources[loose.Text(src["kind"])]; ok {
				from = known
			}
		}
	}
	return s.Object(
		s.Field{Name: "source", Type: from},
		s.Field{Name: "items", Type: items},
		s.Field{Name: "target", Type: target},
		s.Field{Name: "method", Type: method},
		s.Field{Name: "destination", Type: folderForm},
		s.Field{Name: "conflict", Type: s.Enum("keep", "overwrite", "skip").Optional()},
		s.Field{Name: "ssh", Type: jobLogin.Optional()},
	)
}

func invalid(message string, issues []s.Short) error {
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{"error": message, "issues": issues}}
}

// readBody reads a JSON body.
func readBody(c *api.Call) (v any, err error) {
	d := json.NewDecoder(c.R.Body)
	if d.Decode(&v) != nil {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	return v, nil
}

// readJob reads the body of a new job.
func readJob(c *api.Call) (r request, err error) {
	body, err := readBody(c)
	if err != nil {
		return r, err
	}
	issues, err := jobForm(body).Decode(body, &r)
	if err != nil {
		return r, err
	}
	if len(issues) > 0 {
		return r, invalid("Invalid request", s.Shorten(issues))
	}
	var whole []s.Short
	for i, it := range r.Items {
		if !restorable(r.Source.Kind, it.Path) {
			whole = append(whole, s.Short{Path: "items." + loose.Text(float64(i)) + ".path", Message: "Pick files or folders inside a filesystem, not a whole disk, partition or archive"})
		}
	}
	if len(whole) > 0 {
		return r, invalid("Invalid request", whole)
	}
	return r, nil
}

// readTest reads the body of a test of the way into a guest.
func readTest(c *api.Call) (r request, err error) {
	body, err := readBody(c)
	if err != nil {
		return r, err
	}
	issues, err := testForm.Decode(body, &r)
	if err == nil && len(issues) > 0 {
		err = invalid("Invalid request", s.Shorten(issues))
	}
	return r, err
}

type query struct {
	Connection *string `json:"connId"`
	VMID       *int64  `json:"vmid"`
	Limit      int     `json:"limit"`
}

func readQuery(c *api.Call) (q query, err error) {
	given, sent := map[string]any{}, c.R.URL.Query()
	if sent.Has("connId") {
		given["connId"] = sent.Get("connId")
	}
	var wrong []s.Short
	for _, name := range []string{"vmid", "limit"} {
		if sent.Has(name) {
			n, ok := loose.Numeric(sent.Get(name))
			if ok {
				given[name] = n
			} else {
				wrong = append(wrong, s.Short{Path: name, Message: "Invalid input: expected number, received NaN"})
			}
		}
	}
	issues, err := s.Object(
		s.Field{Name: "connId", Type: id.Optional()},
		s.Field{Name: "vmid", Type: s.Int(1, mostSafe).Optional()},
		s.Field{Name: "limit", Type: s.Int(1, 200).Default(50)},
	).Decode(given, &q)
	if err != nil {
		return q, err
	}
	if all := append(s.Shorten(issues), wrong...); len(all) > 0 {
		order := []string{"connId", "vmid", "limit"}
		sorted := []s.Short{}
		for _, name := range order {
			for _, issue := range all {
				if issue.Path == name {
					sorted = append(sorted, issue)
				}
			}
		}
		return q, invalid("Invalid query", sorted)
	}
	return q, nil
}

// on is the guest as a resource of the permission check.
func (g guest) on() authz.Resource {
	return authz.VM(g.Connection, g.Node, g.Type, loose.Text(float64(g.VMID)))
}
