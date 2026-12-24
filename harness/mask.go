package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/secret"
)

// Values that differ between two correct runs are replaced, but only when they
// have the right form. A time in another format stays as it is, and shows up as
// a difference.
var (
	redacted    = regexp.MustCompile(`\[redacted:[0-9a-f]{8}\]`) // hides a secret, under a key of the process
	isoTime     = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)?$`)
	uuid        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	cuid        = regexp.MustCompile(`^c[a-z0-9]{24}$`)
	nanoid      = regexp.MustCompile(`^[A-Za-z0-9_-]{21}$`)
	hexadecimal = regexp.MustCompile(`^[0-9a-f]+$`)
	mixed       = regexp.MustCompile(`[0-9A-Z_-]`)
	prefixed    = regexp.MustCompile(`^((?:assign|role|sda)_)[A-Za-z0-9_-]{12}$`)
	generated   = regexp.MustCompile(`[0-9A-Z]`)
	spreadRole  = regexp.MustCompile(`^(tenant_role_.+_)[A-Za-z0-9_-]{6}$`)
	longID      = regexp.MustCompile(`^[A-Za-z0-9_-]{32}$`)
	argon2      = regexp.MustCompile(`^(\$argon2id\$v=\d+\$m=\d+,t=\d+,p=\d+)\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$`)
	csrf        = regexp.MustCompile(`^[0-9a-f]{64}(\||%7C)[0-9a-f]{64}$`)
	bcrypt      = regexp.MustCompile(`^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$`)
	scrypt      = regexp.MustCompile(`^[0-9a-f]{32}:[0-9a-f]{128}$`)
	jwe         = regexp.MustCompile(`^eyJ[\w-]+\.[\w-]*\.[\w-]+\.[\w-]+\.[\w-]+$`)
	inside      = regexp.MustCompile(`\bc[a-z0-9]{24}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\bv[0-9a-f]{7}\b`)
	apiSecret   = regexp.MustCompile(`^pxc_[A-Za-z0-9_-]{43}$`)
	robotEmail  = regexp.MustCompile(`^([a-z0-9_-]{21})(@service-account\.invalid)$`)
	recoveryKey = regexp.MustCompile(`^([A-Z2-7]{4}-){38}[A-Z2-7]{2}$`)
	recoveryPub = regexp.MustCompile(`^[A-Za-z0-9+/]+==$`)
	escrowed    = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=\.[A-Za-z0-9+/]+=\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+$`)
	hexToken    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	networkName = regexp.MustCompile(`^v[0-9a-f]{7}$`)
	relayToken  = regexp.MustCompile(`\bpxck_[A-Za-z0-9_-]{43}`)
	relayStart  = regexp.MustCompile(`^pxck_[A-Za-z0-9_-]{8}$`)
)

// masker rewrites what one side produced. Ids are named after the step and the
// order in which they first appear, so a row that points at the wrong object is still a difference.
type masker struct {
	pairs   []string
	replace *strings.Replacer
	numbers map[string]string // values such as ports
	fixed   map[string]string // whole texts that a scenario names itself
	learn   func()            // adds to fixed, after each answer
	keys    func() (*secret.Keyring, error)
	ids     map[string]string
	step    string
	count   int // ids first seen in this step
	started time.Time
	exact   bool // also compare the number of decimals in a time
	// measured are keys whose number depends on the moment, such as how long a
	// request took. A scenario names them itself.
	measured map[string]bool
	// signatures are keys whose text signs values that differ between runs. A
	// scenario names them itself, and must show elsewhere that they are right.
	signatures map[string]bool
	// timed are parts of a text that depend on the moment, such as how long a
	// copy took, and what stands for them. A scenario names them itself.
	timed []timed
	// describe says what a random text is, for a scenario that knows more of it.
	describe func(s string, number bool) (string, bool)
}

type timed struct {
	text *regexp.Regexp
	name string
}

// hide gives names to texts that differ between runs. Each text is followed by
// its name, and what is hidden first goes first.
func (m *masker) hide(pairs ...string) {
	m.pairs = append(m.pairs, pairs...)
	m.replace = strings.NewReplacer(m.pairs...)
}

func (m *masker) id(kind, value string) string {
	if m.ids[value] == "" {
		m.count++
		m.ids[value] = fmt.Sprintf("<%s %d of %q>", kind, m.count, m.step)
		if kind == "uuid" {
			// The Proxmox name of a tenant network is made from its id.
			sum := sha256.Sum256([]byte(value))
			m.ids["v"+hex.EncodeToString(sum[:])[:7]] = "<network name of " + m.ids[value] + ">"
		}
	}
	return m.ids[value]
}

// value masks a decoded JSON value. With number false, ids become a plain
// "<id>", which gives rows an order that does not depend on their ids.
func (m *masker) value(v any, number bool) any {
	switch v := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(v))
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, ok := v[k].(json.Number); ok && m.measured[k] {
				out[k] = "<measured>"
				continue
			}
			if text, ok := v[k].(string); ok && text != "" && m.signatures[k] {
				out[k] = fmt.Sprintf("<signature of %d characters>", len(text))
				continue
			}
			out[m.key(k, number)] = m.value(v[k], number)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i := range v {
			out[i] = m.value(v[i], number)
		}
		return out
	case json.Number:
		if s, ok := m.numbers[v.String()]; ok {
			return s
		}
		if n, err := v.Int64(); err == nil {
			if at := time.UnixMilli(n); at.After(m.started.Add(-time.Hour)) && at.Before(m.started.Add(time.Hour)) {
				return "<time in ms>"
			}
		}
		return v
	case string:
		return m.text(v, number)
	}
	return v
}

// key masks an id used as a key. A field name can look like a nanoid, so only
// one seen before as a value counts.
func (m *masker) key(k string, number bool) string {
	if name := m.fixed[k]; name != "" {
		return name
	}
	if m.ids[k] != "" || cuid.MatchString(k) || uuid.MatchString(k) {
		if s, ok := m.text(k, number).(string); ok {
			return s
		}
	}
	return m.replace.Replace(k)
}

func (m *masker) text(s string, number bool) any {
	for _, t := range m.timed {
		s = t.text.ReplaceAllString(s, t.name)
	}
	if name := m.fixed[s]; name != "" {
		return name
	}
	s = relayToken.ReplaceAllString(s, "<kubectl token>")
	if relayStart.MatchString(s) {
		return "<start of a kubectl token>"
	}
	if m.describe != nil {
		if name, ok := m.describe(s, number); ok {
			return name
		}
	}
	// Columns that hold JSON as text are compared as JSON.
	if len(s) > 1 && (s[0] == '{' || s[0] == '[') {
		if v, err := decode([]byte(s)); err == nil {
			return map[string]any{"<json text>": m.value(v, number)}
		}
	}
	// The keys of the assistant are stored sealed behind a prefix.
	if sealed, ok := strings.CutPrefix(s, "enc:"); ok && secret.IsSealed(sealed) {
		return fmt.Sprintf("enc:%v", m.text(sealed, number))
	}
	id := func(kind string) string {
		if !number {
			return "<" + kind + ">"
		}
		return m.id(kind, s)
	}
	switch {
	case isoTime.MatchString(s):
		parts := isoTime.FindStringSubmatch(s)
		if !m.exact {
			parts[1] = "" // PostgreSQL drops zeros at the end
		}
		return fmt.Sprintf("<time, %d decimals, zone %q>", max(len(parts[1])-1, 0), parts[2])
	case apiSecret.MatchString(s):
		// The first characters are stored to find the token by.
		name := id("api token")
		if number {
			m.ids[s[:12]] = "<start of " + name + ">"
		}
		return name
	case strings.HasPrefix(s, "pxc_") && m.ids[s] != "":
		return id("api token")
	case robotEmail.MatchString(s):
		// The address is the id of the account in lower case.
		found := robotEmail.FindStringSubmatch(s)
		if !number {
			return "<nanoid>" + found[2]
		}
		for value, name := range m.ids {
			if strings.ToLower(value) == found[1] {
				return name + " in lower case" + found[2]
			}
		}
		return m.id("nanoid", found[1]) + found[2]
	case recoveryKey.MatchString(s):
		return "<recovery key>"
	case len(s) == 2136 && recoveryPub.MatchString(s):
		return "<public half of a recovery key>"
	case len(s) > 2136 && escrowed.MatchString(s):
		return "<sealed under a recovery key>"
	case strings.HasPrefix(s, "vault:v1:"):
		return "<sealed by Vault>"
	case uuid.MatchString(s):
		return id("uuid")
	case cuid.MatchString(s):
		return id("cuid")
	case nanoid.MatchString(s) && mixed.MatchString(s) && s != "2fa_required_for_user":
		return id("nanoid")
	case prefixed.MatchString(s) && generated.MatchString(s) && s != "role_k8s_operator":
		return prefixed.FindStringSubmatch(s)[1] + id("nanoid 12")
	case spreadRole.MatchString(s):
		return m.known(spreadRole.FindStringSubmatch(s)[1], number) + id("nanoid 6")
	case longID.MatchString(s) && mixed.MatchString(s) && !hexadecimal.MatchString(s):
		return id("nanoid 32")
	case argon2.MatchString(s):
		return "<password hash " + argon2.FindStringSubmatch(s)[1] + ">"
	case csrf.MatchString(s):
		return "<csrf token>"
	case bcrypt.MatchString(s):
		return "<bcrypt " + s[:7] + ">"
	case scrypt.MatchString(s):
		return "<scrypt>"
	case jwe.MatchString(s):
		return "<session token>"
	case hexToken.MatchString(s):
		return id("hash")
	case networkName.MatchString(s) && m.ids[s] != "":
		if !number {
			return "<network name>"
		}
		return m.ids[s]
	case secret.IsSealed(s):
		format := "legacy"
		if strings.HasPrefix(s, "v2:") {
			format = "v2"
		}
		keys, err := m.keys()
		if err != nil {
			return "<sealed " + format + ", keys unreadable: " + err.Error() + ">"
		}
		plain, err := keys.Decrypt(s)
		if err != nil {
			return "<sealed " + format + ", cannot be opened>"
		}
		return "<sealed " + format + ": " + m.opened(plain, number) + ">"
	}
	if name, ok := m.random(s, number); ok {
		return name
	}
	// Ids inside a longer text, such as a path or "connection:node".
	s = m.known(s, number)
	s = redacted.ReplaceAllStringFunc(s, func(found string) string {
		if !number {
			return "<redacted>"
		}
		return m.id("redacted", found)
	})
	return inside.ReplaceAllStringFunc(m.inURL(m.replace.Replace(s), number), func(found string) string {
		if found[0] == 'v' {
			if m.ids[found] == "" {
				return found
			}
			return m.ids[found]
		}
		if !number {
			return "<id>"
		}
		if uuid.MatchString(found) {
			return m.id("uuid", found)
		}
		return m.id("cuid", found)
	})
}

// known masks the ids seen before that have no form of their own inside a
// longer text, such as a nanoid in a path.
func (m *masker) known(s string, number bool) string {
	for value, name := range m.ids {
		if len(value) >= 12 && len(s) > len(value) && !inside.MatchString(value) && strings.Contains(s, value) {
			if !number {
				name = "<id>"
			}
			s = strings.ReplaceAll(s, value, name)
		}
	}
	return s
}

func decode(raw []byte) (any, error) {
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if d.More() {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}

func encode(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		return fmt.Sprintf("<cannot encode: %v>", err)
	}
	return strings.TrimSpace(b.String())
}
