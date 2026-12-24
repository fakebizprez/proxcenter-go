package clusters

import (
	"fmt"
	"math"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// field is a setting of one type of storage.
type field struct {
	key      string
	flag     bool // yes or no
	secret   bool
	required bool
	fixed    bool // Proxmox refuses to change it later
	options  []string
	// with names the choice this field goes with. It is asked for only then.
	with [2]string
}

type storageType struct {
	fields   []field
	contents []string
	shared   bool // the operator says whether it is shared
}

var (
	files = []string{"images", "rootdir", "vztmpl", "iso", "backup", "snippets", "import"}

	storageTypes = map[string]storageType{
		"nfs": {contents: files, fields: []field{
			{key: "server", required: true, fixed: true}, {key: "export", required: true, fixed: true}, {key: "options"},
		}},
		"cifs": {contents: files, fields: []field{
			{key: "server", required: true, fixed: true}, {key: "username"}, {key: "password", secret: true}, {key: "domain"}, {key: "share", required: true, fixed: true},
			{key: "smbversion", options: []string{"default", "2.0", "2.1", "3", "3.0", "3.11"}}, {key: "subdir"},
		}},
		"iscsi": {contents: []string{"images", "none"}, fields: []field{
			{key: "portal", required: true, fixed: true}, {key: "target", required: true, fixed: true}, {key: "managed-multipath", flag: true},
		}},
		"lvm": {contents: []string{"images", "rootdir"}, shared: true, fields: []field{
			{key: "base", fixed: true}, {key: "vgname", required: true, fixed: true}, {key: "saferemove", flag: true},
		}},
		"rbd": {contents: []string{"images", "rootdir"}, fields: []field{
			{key: "monhost", required: true}, {key: "pool", required: true}, {key: "username", required: true}, {key: "keyring", secret: true, required: true}, {key: "krbd", flag: true},
		}},
		"cephfs": {contents: []string{"vztmpl", "iso", "backup", "snippets", "import"}, fields: []field{
			{key: "monhost", required: true}, {key: "username", required: true}, {key: "keyring", secret: true, required: true}, {key: "fs-name"},
		}},
		"zfs": {contents: []string{"images"}, fields: []field{
			{key: "portal", required: true, fixed: true}, {key: "pool", required: true, fixed: true}, {key: "target", required: true, fixed: true},
			{key: "iscsiprovider", required: true, fixed: true, options: []string{"LIO", "comstar", "istgt", "iet"}},
			{key: "lio_tpg", required: true, with: [2]string{"iscsiprovider", "LIO"}},
			{key: "blocksize", fixed: true}, {key: "sparse", flag: true}, {key: "nowritecache", flag: true},
		}},
		"dir": {contents: files, shared: true, fields: []field{{key: "path", required: true, fixed: true}, {key: "is_mountpoint", flag: true}}},
	}

	storageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-_.]*[A-Za-z0-9]$`)
	nodeName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*$`)
	volumeName  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-_.]*:[^\s,]+$`)
	controls    = regexp.MustCompile(`[\x00-\x1f]`)
	keyControls = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f]`) // a keyring has several lines
)

// secrets are the settings that never leave the server once they are written.
var secrets = []string{"password", "keyring", "encryption-key", "master-pubkey"}

func withoutSecrets(config row) row {
	out := row{}
	for k, v := range config {
		if !slices.Contains(secrets, k) {
			out[k] = v
		}
	}
	return out
}

// coded refuses with a code for the interface.
func coded(status int, message, code string) *api.Refusal {
	return &api.Refusal{Status: status, Body: row{"error": message, "code": code}}
}

func badForm(message string) *api.Refusal {
	return coded(http.StatusBadRequest, message, "invalid_request")
}

// settings is what to send to Proxmox about a storage.
type settings struct {
	form   proxmox.Form
	clears []string // the settings a change takes away
}

func (s settings) get(key string) string {
	for _, f := range s.form {
		if f[0] == key {
			return f[1]
		}
	}
	return ""
}

// shown are the settings for the audit log.
func (s settings) shown() row {
	out := row{}
	for _, f := range s.form {
		out[f[0]] = f[1]
	}
	return withoutSecrets(out)
}

// readSettings checks the form for a storage. A change leaves out what cannot be
// changed, keeps a secret that is left empty and clears what else is.
func readSettings(kind string, body loose.Object, change bool) (s settings, err error) {
	spec := storageTypes[kind]
	if !change {
		id := strings.TrimSpace(loose.Text(body["storage"]))
		if !storageName.MatchString(id) {
			return s, badForm("Invalid storage id")
		}
		s.form = proxmox.Form{{"storage", id}, {"type", kind}}
	}
	fields, _ := body["fields"].(row)
	for _, f := range spec.fields {
		if err := s.add(f, fields, change); err != nil {
			return s, err
		}
	}

	content, ok := onceEach(body["content"])
	if len(content) == 0 && ok {
		return s, badForm("Pick at least one content type")
	}
	if !ok || slices.ContainsFunc(content, func(c string) bool { return !slices.Contains(spec.contents, c) }) || slices.Contains(content, "none") && len(content) > 1 {
		return s, badForm("Content type not allowed for this storage")
	}
	s.form.Add("content", strings.Join(content, ","))

	clear := func(key string) {
		if change {
			s.clears = append(s.clears, key)
		}
	}
	nodes, ok := onceEach(body["nodes"])
	if !ok || slices.ContainsFunc(nodes, func(n string) bool { return !nodeName.MatchString(n) }) {
		return s, badForm("Invalid node name")
	}
	if len(nodes) > 0 {
		s.form.Add("nodes", strings.Join(nodes, ","))
	} else {
		clear("nodes")
	}
	if body["enabled"] == false {
		s.form.Add("disable", "1")
	} else {
		clear("disable")
	}
	if spec.shared && body.Has("shared") {
		s.form.Add("shared", bit(loose.Truthy(body["shared"])))
	}
	if limit := bandwidth(body["bwlimit"]); limit != "" {
		s.form.Add("bwlimit", limit)
	} else {
		clear("bwlimit")
	}
	return s, nil
}

func (s *settings) add(f field, fields row, change bool) error {
	if change && f.fixed || f.with[0] != "" && loose.Text(fields[f.with[0]]) != f.with[1] {
		return nil
	}
	raw, given := fields[f.key]
	if f.flag {
		if given {
			s.form.Add(f.key, bit(raw == true || raw == "1"))
		}
		return nil
	}
	value, limit, forbidden := strings.TrimSpace(loose.Text(raw)), 1024, controls
	if f.key == "keyring" {
		limit, forbidden = 8192, keyControls
	}
	switch {
	case len(utf16.Encode([]rune(value))) > limit:
		return badForm(f.key + " is too long")
	case forbidden.MatchString(value):
		return badForm(f.key + " holds a control character")
	case value != "" && f.options != nil && !slices.Contains(f.options, value):
		return badForm("Invalid " + f.key)
	case value == "" || f.key == "smbversion" && value == "default":
		if !change && f.required {
			return badForm(f.key + " is required")
		}
		// lio_tpg is only required beside a choice that cannot change, so a
		// change may clear it.
		if change && !f.secret && (!f.required || f.with[0] != "") {
			s.clears = append(s.clears, f.key)
		}
		return nil
	case f.key == "base" && !volumeName.MatchString(value):
		return badForm("Invalid base volume")
	}
	s.form.Add(f.key, value)
	return nil
}

func bit(on bool) string {
	if on {
		return "1"
	}
	return "0"
}

// onceEach reads a list of texts, each once. ok is false for anything else than
// a list or nothing.
func onceEach(v any) (out []string, ok bool) {
	values, ok := v.(list)
	for _, v := range values {
		if s := loose.Text(v); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, ok || v == nil
}

// bandwidth writes limits in MiB/s the way Proxmox takes them, in KiB/s.
func bandwidth(v any) string {
	limits, _ := v.(row)
	var out []string
	for _, kind := range []string{"default", "migration", "restore", "clone", "move"} {
		if n, ok := limits[kind].(float64); ok && n > 0 {
			out = append(out, fmt.Sprintf("%s=%.0f", kind, math.Floor(n*1024+0.5)))
		}
	}
	return strings.Join(out, ",")
}
