package assistant

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

const (
	cardLasts = 15 * time.Minute
	// A step of a plan waits for those before it. It may, because every check is
	// made again when it runs.
	planLasts = 2 * time.Hour
)

// check is one thing that was looked at before an action.
type check struct {
	Level string `json:"level"` // ok, warn or block
	Text  string `json:"text"`
}

type preflight struct {
	OK     bool    `json:"ok"`
	Checks []check `json:"checks"`
}

func (p preflight) block() *check {
	if i := slices.IndexFunc(p.Checks, func(c check) bool { return c.Level == "block" }); i >= 0 {
		return &p.Checks[i]
	}
	return nil
}

// target is the guest or the node an action is about.
type target struct {
	Conn      string `json:"connId"`
	Cluster   string `json:"cluster"`
	Node      string `json:"node"`
	VMID      *int   `json:"vmid,omitempty"`
	GuestKind string `json:"guestKind,omitempty"`
	Name      string `json:"name"`
}

// label names the target as people read it.
func (t target) label() string {
	if t.VMID == nil {
		return t.Name
	}
	return fmt.Sprintf("%s (%d)", t.Name, *t.VMID)
}

// card is an action the assistant proposed. Only this server can make one: the
// token signs it for one user, tenant and conversation.
type card struct {
	ID        string    `json:"actionId"`
	Kind      string    `json:"kind"`
	Tier      string    `json:"tier"` // safe, or disruptive when the user must confirm twice
	Target    target    `json:"target"`
	Params    row       `json:"params"`
	Preflight preflight `json:"preflight"` // only to show: it is checked again
	Plan      string    `json:"planId,omitempty"`
	Step      int       `json:"step,omitempty"`
	After     int       `json:"after,omitempty"` // the step that must have succeeded
	Expires   int64     `json:"expiresAt"`       // in milliseconds
	Token     string    `json:"token"`
}

func (c card) param(name string) string { return loose.Text(c.Params[name]) }

// plan is a fix in several steps. The user approves each.
type plan struct {
	ID      string     `json:"planId"`
	Finding string     `json:"finding"`
	Title   string     `json:"title"`
	Steps   []planStep `json:"steps"`
}

type planStep struct {
	Step   int     `json:"step"`
	Card   *card   `json:"card,omitempty"`
	Manual *manual `json:"manual,omitempty"`
}

type manual struct {
	Text string `json:"text"`
	Link string `json:"href"`
}

const hostKind = "maintenance" // the only kind about a node

// tierOf says whether an action interrupts something. A container cannot move
// while it runs, so it restarts.
func tierOf(kind string, t target) string {
	if kind == "shutdown" || kind == "reboot" || kind == hostKind || kind == "migrate" && t.GuestKind == "lxc" {
		return "disruptive"
	}
	return "safe"
}

func (c card) String() string {
	t := c.Target
	switch c.Kind {
	case "migrate":
		return "migrate " + t.label() + " from " + t.Node + " to " + c.param("target")
	case "drs_apply":
		return "apply the DRS move of " + t.label() + " on " + t.Node
	case "backup_add":
		return "add " + t.label() + " to backup job " + c.param("jobId")
	case "snapshot":
		return "snapshot " + t.label() + " on " + t.Node + ` as "` + c.param("name") + `"`
	case hostKind:
		if c.param("mode") == "exit" {
			return "take " + t.Name + " out of maintenance"
		}
		return "put " + t.Name + " in maintenance"
	}
	return c.Kind + " " + t.label() + " on " + t.Node
}

// binding is who a card is for.
type binding struct{ user, tenant, conversation string }

// signer makes cards and knows its own.
type signer struct{ key []byte }

var errNoSecret = errors.New("there is no secret to sign the cards of the assistant with")

func newSigner(pepper string) (signer, error) {
	if pepper == "" {
		return signer{}, errNoSecret
	}
	key, err := hkdf.Key(sha256.New, []byte(pepper), nil, "proxcenter-ai-actions/card", 32)
	return signer{key}, err
}

// mac covers everything of a card but its token and what it shows of the checks.
func (s signer) mac(c map[string]any, b binding) []byte {
	signed := row{}
	for name, v := range c {
		if name != "token" && name != "preflight" {
			signed[name] = v
		}
	}
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(canonical(row{"card": signed, "bind": row{"userId": b.user, "tenantId": b.tenant, "conversationId": b.conversation}})))
	return m.Sum(nil)
}

func (s signer) sign(c card, b binding) (card, error) {
	if b.user == "" || b.tenant == "" || b.conversation == "" {
		return card{}, errors.New("a card needs a user, a tenant and a conversation")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return card{}, err
	}
	var plain row
	if err := json.Unmarshal(raw, &plain); err != nil {
		return card{}, err
	}
	c.Token = base64.RawURLEncoding.EncodeToString(s.mac(plain, b))
	return c, nil
}

// verify returns the card behind an object from a browser, when it is one of
// ours for this user, unchanged. It may still have expired.
func (s signer) verify(sent map[string]any, b binding) (c card, ok bool) {
	token, _ := sent["token"].(string)
	given, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(given) == 0 || b.user == "" || b.tenant == "" || b.conversation == "" || !hmac.Equal(given, s.mac(sent, b)) {
		return card{}, false
	}
	// What is not signed must not be read.
	signed := row{}
	for name, v := range sent {
		if name != "preflight" {
			signed[name] = v
		}
	}
	raw, err := json.Marshal(signed)
	if err != nil || json.Unmarshal(raw, &c) != nil {
		return card{}, false
	}
	return c, true
}

func (c card) expired() bool { return c.Expires <= time.Now().UnixMilli() }

// canonical writes a value so that Node writes the same for the same one: the
// fields in the order of their UTF-16 codes, and nothing between them.
func canonical(v any) string {
	var parts []string
	switch v := v.(type) {
	case []any:
		return "[" + strings.Join(list(v, canonical), ",") + "]"
	case row:
		names := make([]string, 0, len(v))
		for name := range v {
			names = append(names, name)
		}
		slices.SortFunc(names, func(a, b string) int { return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b))) })
		for _, name := range names {
			parts = append(parts, quoted(name)+":"+canonical(v[name]))
		}
		return "{" + strings.Join(parts, ",") + "}"
	case string:
		return quoted(v)
	case nil:
		return "null"
	}
	return loose.Text(v)
}

// quoted is JSON.stringify of a text. Go would escape two characters more.
func quoted(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < ' ':
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// issue makes the card of an action.
func (q *question) issue(kind string, t target, params row, p preflight) (card, error) {
	return q.issueStep(kind, t, params, p, "", 0, 0)
}

func (q *question) issueStep(kind string, t target, params row, p preflight, planID string, step, after int) (card, error) {
	s, err := newSigner(q.Keys.Pepper())
	if err != nil {
		return card{}, err
	}
	lasts := cardLasts
	if planID != "" {
		lasts = planLasts
	}
	return s.sign(card{ID: ids.UUID(), Kind: kind, Tier: tierOf(kind, t), Target: t, Params: params, Preflight: p, Plan: planID, Step: step, After: after,
		Expires: time.Now().Add(lasts).UnixMilli()}, q.can.bind)
}

// proposals returns the cards and plans of an answer, in the order they came.
func proposals(trace []step) ([]card, []plan) {
	cards, plans := []card{}, []plan{}
	for _, s := range trace {
		if s.result != nil {
			cards, plans = append(cards, s.cards...), append(plans, s.plans...)
		}
	}
	return cards, plans
}
