package nodes

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

const (
	scanTimeout = 20 * time.Second
	// scanHold is how long a scan that did not answer may still run on the node.
	scanHold = 240 * time.Second
)

var (
	storageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-_.]*[A-Za-z0-9]$`)
	scanNode    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
)

func coded(status int, code, message string) error {
	return &api.Refusal{Status: status, Body: map[string]string{"error": message, "code": code}}
}

func wrong(message string) error { return coded(http.StatusBadRequest, "invalid_request", message) }

// addsStorage lets in whoever may add a storage to the cluster.
func addsStorage(c *api.Call) error {
	if err := c.Can("connection.manage", authz.Connection(c.Param("id"))); err != nil {
		return err
	}
	infra, err := c.Infra()
	if err != nil {
		return err
	}
	if _, masked := infra.Mask(); masked {
		return api.Refuse(http.StatusForbidden, "Adding a storage is reserved to the owner of the cluster")
	}
	return nil
}

// hidden answers every other error with one text, because the words of Proxmox
// could repeat a password.
func hidden(c *api.Call, err error, message string) error {
	if err == nil || statusOf(err) != 0 {
		return err
	}
	c.Log.Error(message, "error", err)
	return api.Refuse(http.StatusInternalServerError, message)
}

// statusOf returns the status of a refusal, and 0 for any other error.
func statusOf(err error) int {
	var own *api.Refusal
	if errors.As(err, &own) {
		return own.Status
	}
	var scope *tenant.Refusal
	if errors.As(err, &scope) {
		return scope.Status
	}
	return 0
}

type lun struct {
	WWID        string   `json:"wwid"`
	State       *string  `json:"state"`
	PathsActive *float64 `json:"pathsActive"`
	PathsTotal  *float64 `json:"pathsTotal"`
	Usage       *string  `json:"usage"`
}

// optional is the text of a value, or nil for one JavaScript takes for false.
func optional(v any) *string {
	if !loose.Truthy(v) {
		return nil
	}
	s := text(v)
	return &s
}

func sanLUNs(c *api.Call) error {
	if err := addsStorage(c); err != nil {
		return err
	}
	storage := c.R.URL.Query().Get("storage")
	if !storageName.MatchString(storage) {
		return api.Refuse(http.StatusBadRequest, "Invalid storage id")
	}
	return hidden(c, func() error {
		r, err := open(c)
		if err != nil {
			return err
		}
		config, err := fetch[Row](r, proxmox.Request{Path: "/storage/" + proxmox.Escape(storage)})
		if err != nil {
			return err
		}
		if config["type"] != "iscsi" || !loose.Truthy(config["target"]) {
			return api.Refuse(http.StatusBadRequest, "Not an iSCSI storage")
		}
		if !scanNode.MatchString(r.node) {
			return wrong("Invalid node name")
		}
		found, err := fetch[any](r, proxmox.Request{Path: r.at("/san/luns"), Timeout: scanTimeout})
		if err != nil { // a node before Proxmox VE 9.2 cannot list them
			return r.data(nil)
		}
		number := func(v any) *float64 {
			if n, ok := loose.Numeric(v); ok && v != "" {
				return &n
			}
			return nil
		}
		out := []lun{}
		for _, l := range rows(found) {
			if l["iscsi-target"] == config["target"] && loose.Truthy(l["wwid"]) {
				out = append(out, lun{text(l["wwid"]), optional(l["state"]), number(l["paths-active"]), number(l["paths-total"]), optional(l["usage"])})
			}
		}
		return r.data(out)
	}(), "Could not read the LUNs")
}

// scanLocks keeps a second scan from a node where one may still run. A scan of a
// server that is gone holds a worker of Proxmox for minutes.
type scanLocks struct {
	mu    sync.Mutex
	until map[string]time.Time
}

func (l *scanLocks) take(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	for k, held := range l.until {
		if !held.After(now) {
			delete(l.until, k)
		}
	}
	if _, held := l.until[key]; held {
		return false
	}
	l.until[key] = now.Add(scanHold)
	return true
}

func (l *scanLocks) free(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.until, key)
}

// scanFields are the values each kind of scan sends. The first is needed.
var scanFields = map[string][]string{"nfs": {"server"}, "cifs": {"server", "username", "password", "domain"}, "iscsi": {"portal"}, "lvm": nil}

// scanColumns are the value and the detail of what a scan finds.
var scanColumns = map[string][2]string{"nfs": {"path", "options"}, "cifs": {"share", "description"}, "iscsi": {"target", "portal"}, "lvm": {"vg", "free"}}

func scanQuery(kind string, in loose.Object) (proxmox.Form, error) {
	var out proxmox.Form
	for i, name := range scanFields[kind] {
		value := strings.TrimSpace(loose.Text(in[name]))
		switch {
		case utf8.RuneCountInString(value) > 1024:
			return nil, wrong(name + " is too long")
		case strings.ContainsFunc(value, func(r rune) bool { return r < ' ' }):
			return nil, wrong(name + " holds a control character")
		case value == "" && i == 0:
			return nil, wrong(name + " is required")
		case value != "":
			out.Add(name, value)
		}
	}
	return out, nil
}

func (l *scanLocks) scan(c *api.Call) error {
	if err := addsStorage(c); err != nil {
		return err
	}
	var raw any
	if json.NewDecoder(c.R.Body).Decode(&raw) != nil {
		raw = nil
	}
	in, isObject := raw.(Row)
	if _, isList := raw.([]any); !isObject && !isList {
		return api.Refuse(http.StatusBadRequest, "Invalid JSON body")
	}
	return hidden(c, func() error {
		r, err := open(c)
		if err != nil {
			return err
		}
		kind, _ := in["type"].(string)
		if _, known := scanFields[kind]; !known {
			return wrong("Unsupported scan")
		}
		if !scanNode.MatchString(r.node) {
			return wrong("Invalid node name")
		}
		query, err := scanQuery(kind, in)
		if err != nil {
			return err
		}
		key := r.id + ":" + r.node
		if !l.take(key) {
			return coded(http.StatusConflict, "SCAN_BUSY", "A connection test is already running on this node. Try again in a few minutes.")
		}
		path := r.at("/scan/" + kind)
		if len(query) > 0 {
			path += "?" + query.Encode()
		}
		found, err := fetch[any](r, proxmox.Request{Path: path, Timeout: scanTimeout})
		var status *proxmox.StatusError
		if errors.As(err, &status) {
			l.free(key)
			return coded(http.StatusUnprocessableEntity, "SCAN_FAILED", withoutSecret(scanFailure(status.Message), loose.Text(in["password"])))
		}
		if err != nil {
			return coded(http.StatusGatewayTimeout, "SCAN_TIMEOUT", "The node did not answer the connection test in time. It may still be running it: try again in a few minutes.")
		}
		l.free(key)
		return r.data(scanned(kind, found))
	}(), "Connection test failed")
}

type scanEntry struct {
	Value  string  `json:"value"`
	Detail *string `json:"detail"`
}

func scanned(kind string, found any) []scanEntry {
	columns, out := scanColumns[kind], []scanEntry{}
	for _, row := range rows(found) {
		e := scanEntry{Value: field(row, columns[0]), Detail: optional(row[columns[1]])}
		if v, ok := row["free"]; kind == "lvm" && ok { // no free space is worth showing
			s := text(v)
			e.Detail = &s
		}
		out = append(out, e)
	}
	return out
}

// scanFailure joins the message of Proxmox and the fields it refused.
func scanFailure(raw string) string {
	fields, message, ok := pveAnswer(pveBody(raw))
	if !ok {
		return raw
	}
	var parts, refused []string
	for _, f := range fields {
		refused = append(refused, f[0]+": "+f[1])
	}
	for _, p := range []string{message, strings.Join(refused, " ")} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if joined := strings.TrimSpace(strings.Join(parts, " ")); joined != "" {
		return joined
	}
	return raw
}

// withoutSecret also finds the secret as it was sent, in the address of the
// scan.
func withoutSecret(message, secret string) string {
	secret = strings.TrimSpace(secret)
	if len(secret) < 3 {
		return message
	}
	sent := strings.TrimPrefix(proxmox.Form{{"", secret}}.Encode(), "=")
	return strings.NewReplacer(secret, "***", sent, "***").Replace(message)
}
