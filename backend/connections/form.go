package connections

import (
	"encoding/json"
	"io"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// field is a part of a body. A field sent as null has no value.
type field[T any] struct {
	sent  bool
	value *T
}

func (f field[T]) or(missing T) T {
	if f.value == nil {
		return missing
	}
	return *f.value
}

// any is the value for the database, nil for null.
func (f field[T]) any() any {
	if f.value == nil {
		return nil
	}
	return *f.value
}

// reader checks a body the way the zod schemas of Node do, and words what is
// wrong in the same way.
type reader struct {
	in    map[string]any
	wrong map[string][]string
	// broken is set by a value of a wrong type, after which the rules that join
	// several fields are not checked.
	broken bool
}

// readBody reads the JSON of a request. Node takes null, false, 0 and "" for no
// JSON at all.
func readBody(r *http.Request) (*reader, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	var v any
	if json.Unmarshal(raw, &v) != nil || v == nil || v == false || v == 0.0 || v == "" {
		return nil, api.Refuse(http.StatusBadRequest, "Invalid JSON")
	}
	in, ok := v.(map[string]any)
	if !ok {
		return nil, invalid([]string{"Invalid input: expected object, received " + kind(v, true)}, nil)
	}
	return &reader{in: in, wrong: map[string][]string{}}, nil
}

func invalid(form []string, fields map[string][]string) error {
	if form == nil {
		form = []string{}
	}
	if fields == nil {
		fields = map[string][]string{}
	}
	return &api.Refusal{Status: http.StatusBadRequest, Body: map[string]any{
		"error": "Invalid input", "details": map[string]any{"formErrors": form, "fieldErrors": fields},
	}}
}

func (r *reader) err() error {
	if len(r.wrong) == 0 {
		return nil
	}
	return invalid(nil, r.wrong)
}

func (r *reader) add(key, message string) { r.wrong[key] = append(r.wrong[key], message) }

func kind(v any, set bool) string {
	switch v.(type) {
	case nil:
		if !set {
			return "undefined"
		}
		return "null"
	case bool:
		return "boolean"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

// rule says what a field may be when it is not there or null.
type rule int

const (
	optional rule = iota
	required
	nullable
)

// read returns a field of a type, and false when there is no value to check.
func read[T any](r *reader, key, want string, rule rule) (field[T], bool) {
	v, sent := r.in[key]
	if !sent && rule != required || v == nil && sent && rule == nullable {
		return field[T]{sent: sent}, false
	}
	value, ok := v.(T)
	if !ok {
		r.broken = true
		r.add(key, "Invalid input: expected "+want+", received "+kind(v, sent))
		return field[T]{}, false
	}
	return field[T]{true, &value}, true
}

func (r *reader) boolean(key string, rule rule) field[bool] {
	f, _ := read[bool](r, key, "boolean", rule)
	return f
}

// text reads a text. trim takes the space around it away.
func (r *reader) text(key string, rule rule, trim bool) field[string] {
	f, ok := read[string](r, key, "string", rule)
	if ok && trim {
		*f.value = strings.TrimSpace(*f.value)
	}
	return f
}

// filled is a trimmed text that is not empty before it is trimmed.
func (r *reader) filled(key string, rule rule, empty string) field[string] {
	f, ok := read[string](r, key, "string", rule)
	if ok {
		if *f.value == "" {
			r.add(key, empty)
		}
		*f.value = strings.TrimSpace(*f.value)
	}
	return f
}

func (r *reader) pattern(key string, rule rule, length int, pattern *regexp.Regexp) field[string] {
	f, ok := read[string](r, key, "string", rule)
	if !ok {
		return f
	}
	if n := len(utf16.Encode([]rune(*f.value))); length > 0 && n != length {
		size := "small"
		if n > length {
			size = "big"
		}
		r.add(key, "Too "+size+": expected string to have exactly "+strconv.Itoa(length)+" characters")
	}
	if !pattern.MatchString(*f.value) {
		r.add(key, "Invalid string: must match pattern /"+pattern.String()+"/")
	}
	return f
}

func (r *reader) number(key string, rule rule, least, most float64) field[float64] {
	f, ok := read[float64](r, key, "number", rule)
	if ok {
		r.bounds(key, *f.value, least, most)
	}
	return f
}

func (r *reader) bounds(key string, n, least, most float64) {
	text := func(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }
	if n < least {
		r.add(key, "Too small: expected number to be >="+text(least))
	}
	if n > most {
		r.add(key, "Too big: expected number to be <="+text(most))
	}
}

func (r *reader) integer(key string, rule rule, least, most int) field[int] {
	f, ok := read[float64](r, key, "number", rule)
	if !ok {
		return field[int]{sent: f.sent}
	}
	if *f.value != math.Trunc(*f.value) {
		r.broken = true
		r.add(key, "Invalid input: expected int, received number")
		return field[int]{}
	}
	r.bounds(key, *f.value, float64(least), float64(most))
	n := int(*f.value)
	return field[int]{true, &n}
}

func (r *reader) oneOf(key string, rule rule, options ...string) field[string] {
	v, sent := r.in[key]
	if !sent || v == nil && rule == nullable {
		return field[string]{sent: sent}
	}
	s, _ := v.(string)
	if !slices.Contains(options, s) {
		r.broken = true
		r.add(key, `Invalid option: expected one of "`+strings.Join(options, `"|"`)+`"`)
		return field[string]{}
	}
	return field[string]{true, &s}
}

// form has the fields of a connection that a user can set.
type form struct {
	name, kind, baseURL, fingerprint, location, country, token, tags             field[string]
	owner, subType, user, password, datacenter, share                            field[string]
	sshUser, sshMethod, sshKey, sshPhrase, sshPassword, replication              field[string]
	behindProxy, insecure, hasCeph, ssh, sudo, integrity                         field[bool]
	cephPort, sshPort, zeroRate, regions, regionSize                             field[int]
	latitude, longitude                                                          field[float64]
	maxParallel, maxPerNode, maxPerSourceHost, syncInterval, copyRatePerHostMBps field[int]
}

var (
	fingerprintShape = regexp.MustCompile(`^[0-9A-Fa-f:]{64,95}$`)
	countryShape     = regexp.MustCompile(`^[A-Za-z]{2}$`)
	kinds            = []string{"pve", "pbs", "vmware", "xcpng", "hyperv", "nutanix"}
)

// readForm reads a new connection, or the changes to one. The two differ only
// in what may be left out or null.
func readForm(r *reader, create bool) form {
	must, clears := optional, nullable
	noName, noURL := "Too small: expected string to have >=1 characters", "Too small: expected string to have >=1 characters"
	if create {
		must, clears = required, optional
		noName, noURL = "name is required", "baseUrl is required"
	}
	const limit = 20 // on migrations at once
	f := form{
		name: r.filled("name", must, noName), kind: r.oneOf("type", optional, kinds...), baseURL: r.filled("baseUrl", must, noURL),
		behindProxy: r.boolean("behindProxy", optional), insecure: r.boolean("insecureTLS", optional), hasCeph: r.boolean("hasCeph", optional),
		fingerprint: r.pattern("tlsConfirmFingerprint", optional, 0, fingerprintShape), cephPort: r.integer("cephExporterPort", optional, 1, 65535),
		latitude: r.number("latitude", nullable, -90, 90), longitude: r.number("longitude", nullable, -180, 180), location: r.text("locationLabel", nullable, false),
		country: r.pattern("country", nullable, 2, countryShape), token: r.text("apiToken", optional, true),

		subType: r.oneOf("subType", clears, "esxi", "vcenter", "xo", "xapi"), user: r.text("vmwareUser", optional, true), password: r.text("vmwarePassword", optional, false),
		datacenter: r.text("vmwareDatacenter", clears, true),

		ssh: r.boolean("sshEnabled", optional), sshPort: r.integer("sshPort", optional, 1, 65535), sshUser: r.text("sshUser", optional, true),
		sshMethod: r.oneOf("sshAuthMethod", nullable, "key", "password"), sshKey: r.text("sshKey", nullable, true), sshPhrase: r.text("sshPassphrase", nullable, true),
		sshPassword: r.text("sshPassword", nullable, true), sudo: r.boolean("sshUseSudo", optional), replication: r.text("replicationNetwork", nullable, true),

		zeroRate: r.integer("warmZeroRateLimitMBps", nullable, 0, 100_000), integrity: r.boolean("integrityCheckEnabled", nullable),
		regions: r.integer("integrityRegionCount", nullable, 0, 64), regionSize: r.integer("integrityRegionSizeMiB", nullable, 1, 64),
		maxParallel: r.integer("migrationMaxParallel", nullable, 1, limit), maxPerNode: r.integer("migrationMaxPerNode", nullable, 1, limit),
		maxPerSourceHost: r.integer("migrationMaxPerSourceHost", nullable, 1, limit), syncInterval: r.integer("migrationSyncIntervalSec", nullable, 60, 86400),
		copyRatePerHostMBps: r.integer("migrationCopyRateLimitPerHostMBps", nullable, 0, 100_000),
	}
	if create {
		f.owner, f.share = r.text("ownerTenantId", optional, false), r.text("hypervShareName", optional, true)
	} else {
		f.tags = r.text("tags", nullable, false)
	}
	if f.baseURL.value != nil {
		*f.baseURL.value = strings.TrimRight(*f.baseURL.value, "/")
	}
	if f.country.value != nil {
		*f.country.value = strings.ToUpper(*f.country.value)
	}
	if r.broken {
		return f
	}
	if create {
		f.complete(r)
	}
	// The network is dropped when SSH is turned off, so a leftover in a hidden
	// field must not refuse the request. A new connection starts without SSH.
	off := f.ssh.value != nil && !*f.ssh.value || create && f.ssh.value == nil
	if network := f.replication.or(""); !off && network != "" && !proxmox.ValidCIDR(network) {
		r.add("replicationNetwork", "replicationNetwork must be a CIDR such as 10.10.50.0/24")
	}
	return f
}

// complete checks that a new connection has what its type needs.
func (f form) complete(r *reader) {
	need := func(value field[string], key, message string) {
		if value.or("") == "" {
			r.add(key, message)
		}
	}
	switch f.kind.or("pve") {
	case "pve", "pbs":
		need(f.token, "apiToken", "apiToken is required for PVE/PBS connections")
	case "vmware":
		need(f.user, "vmwareUser", "vmwareUser is required")
		need(f.password, "vmwarePassword", "vmwarePassword is required")
	case "hyperv":
		need(f.user, "vmwareUser", "Hyper-V username is required")
		need(f.password, "vmwarePassword", "Hyper-V password is required")
	case "xcpng":
		need(f.user, "vmwareUser", "XO username is required")
		need(f.password, "vmwarePassword", "XO password is required")
	}
	if !f.ssh.or(false) {
		return
	}
	need(f.sshMethod, "sshAuthMethod", "sshAuthMethod must be 'key' or 'password' when SSH is enabled")
	switch f.sshMethod.or("") {
	case "key":
		need(f.sshKey, "sshKey", "sshKey is required when sshAuthMethod is 'key'")
	case "password":
		need(f.sshPassword, "sshPassword", "sshPassword is required when sshAuthMethod is 'password'")
	}
}

// limits returns the migration settings that fit a type of connection.
func (f form) limits(kind string, set map[string]any) {
	keep := func(name string, v field[int], sent bool) {
		if sent {
			set[name] = v.any()
		}
	}
	if kind == "pve" {
		keep("migrationMaxParallel", f.maxParallel, f.maxParallel.sent)
		keep("migrationMaxPerNode", f.maxPerNode, f.maxPerNode.sent)
	}
	if kind == "vmware" {
		keep("migrationMaxPerSourceHost", f.maxPerSourceHost, f.maxPerSourceHost.sent)
	}
	if kind == "vmware" || kind == "xcpng" {
		keep("migrationSyncIntervalSec", f.syncInterval, f.syncInterval.sent)
		rate := f.copyRatePerHostMBps
		if rate.or(0) == 0 {
			rate.value = nil // no limit
		}
		keep("migrationCopyRateLimitPerHostMBps", rate, rate.sent)
	}
}
