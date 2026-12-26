package mcp

import (
	"cmp"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
)

// A dangerous change takes two calls. The first one changes nothing and gets a
// question with a confirmation. The second one has the same arguments and that
// confirmation. The server signs the call and the target as it was, so nothing
// runs when either is another one.
//
// It does not prove that a person saw the question: an agent can confirm its own
// call. It makes sure that the target was looked at and is still the same, and
// it gives the client the moment to ask.

const (
	holds       = 5 * time.Minute // a confirmation
	longestName = 200             // characters of a text from the target
)

var clock = time.Now // tests set it

// ending is why a call with a confirmation runs nothing. It is in the audit log
// too, so it repeats nothing of the call.
type ending string

func (e ending) Error() string { return string(e) }

const (
	errNotThis = ending("the confirmation is not for this call")
	errOld     = ending("the confirmation is too old")
	errChanged = ending("the target has changed since the question")
	errUsed    = ending("the confirmation was used before")
)

// question returns how a tool asks. One that need not ask does so with its
// arguments when a person wants to see every change. It names its guest when
// whoever may use it may look at one.
func (t *tool) question(g given) *asks {
	if t.asks != nil {
		return t.asks
	}
	q, on, with := &asks{}, "", []string{}
	for _, a := range t.args {
		if a.is != guest {
			if _, there := g.args[a.name]; there {
				with = append(with, a.name+" = {args."+a.name+"}")
			}
			continue
		}
		on = " on {args." + a.name + "}"
		look, _ := apitoken.EntryOf(guestEntry)
		if !slices.ContainsFunc(t.Scopes, func(s string) bool { return !slices.Contains(look.Scopes, s) }) {
			q, on = ofGuest(""), " on "+theGuest
		}
	}
	q.says = "Use " + t.name + on
	if len(with) > 0 {
		q.says += ", with " + strings.Join(with, ", ")
	}
	q.says += "."
	return q
}

// lookAt is the request that reads the target of a call.
func (t *tool) lookAt(q *asks, g given) (*request, error) {
	e, _ := apitoken.EntryOf(q.look)
	r := ask(e)
	for _, a := range t.args {
		v, there := g.args[a.name]
		if !there {
			continue
		}
		var err error
		switch {
		case a.is == guest:
			err = r.guest(v.(string))
		case inPath(e.Path, a.place()) || slices.Contains(q.with, a.name):
			err = r.set(a.place(), a.value(v))
		}
		if err != nil {
			return nil, fmt.Errorf("The argument %q %w", a.name, err)
		}
	}
	return r, nil
}

// confirmed asks before a change, or checks the answer to the question. When it
// returns nothing, the change may run, and r has what it takes from the target.
func (s *server) confirmed(ctx context.Context, v *visit, t *tool, g given, r *request) *sdk.CallToolResult {
	q, hide := t.question(g), t.hides(g)
	sent := confirmation{until: clock().Add(holds).Unix(), nonce: rand.Text()}
	if g.confirm != "" {
		var err error
		if sent, err = s.known(v, t, g); err != nil {
			return s.refuse(ctx, v, t, err)
		}
	}
	var target any
	if q.look != "" {
		look, err := t.lookAt(q, g)
		if err != nil {
			return failed("%s", err)
		}
		reading, stop := context.WithTimeout(ctx, longestRead)
		defer stop()
		a := s.ask(reading, v, look.question())
		if a.Status >= http.StatusBadRequest {
			return failed("%s", refusal(a, hide))
		}
		d := json.NewDecoder(strings.NewReader(string(a.Body)))
		d.UseNumber()
		if d.Decode(&target) != nil {
			return failed("Nothing was done: the target cannot be read.")
		}
	}
	state, err := s.mac("target", append([]string{sent.nonce, strconv.FormatInt(sent.until, 10)}, q.state(target)...)...)
	if err != nil {
		return s.refuse(ctx, v, t, err)
	}
	if g.confirm == "" {
		will := q.fill(t, g, target, hide)
		if len(will) > largestAnswer {
			// Shortened it would hide something that the person agrees to.
			return failed("Nothing was done: the question for a person has more than %d KB. They can do this in ProxCenter.", largestAnswer>>10)
		}
		return s.askFirst(v, t, g, sent, state, will, q.look != "")
	}
	if !hmac.Equal([]byte(state), []byte(sent.target)) {
		return s.refuse(ctx, v, t, errChanged)
	}
	if err := s.useUp(ctx, sent); err != nil {
		return s.refuse(ctx, v, t, err)
	}
	for place, path := range q.send {
		if v := valueAt(target, path); v != nil {
			if err := r.set(place, v); err != nil {
				return failed("Nothing was done: the target has a name that cannot be sent.")
			}
		}
	}
	return nil
}

// askFirst is the answer with the question.
func (s *server) askFirst(v *visit, t *tool, g given, c confirmation, target, will string, foreign bool) *sdk.CallToolResult {
	call, err := s.macOfCall(v, t, g, c)
	if err != nil {
		s.Log.Error("cannot sign the question of a tool", "tool", t.name, "error", err)
		return failed("Nothing was done: the question cannot be signed at the moment.")
	}
	raw, _ := json.Marshal(struct { // cannot fail: these are texts
		Status  string `json:"status"`
		Will    string `json:"will"`
		Confirm string `json:"confirm"`
		Until   string `json:"until"`
	}{"confirmation-required", will, fmt.Sprintf("%d.%s.%s.%s", c.until, c.nonce, call, target), time.Unix(c.until, 0).UTC().Format(time.RFC3339)})
	if foreign {
		return said(ofOthers + "\n" + string(raw))
	}
	return said(string(raw))
}

// refuse says why a change did not run, and writes it into the audit log.
func (s *server) refuse(ctx context.Context, v *visit, t *tool, err error) *sdk.CallToolResult {
	why, ok := errors.AsType[ending](err)
	if !ok {
		s.Log.Error("cannot check the confirmation of a tool", "tool", t.name, "error", err)
		return failed("Nothing was done: the confirmation cannot be checked at the moment.")
	}
	if _, err := s.Audit.Record(ctx, audit.Entry{Action: "mcp.refused", Category: "api_tokens", ResourceType: "api_token", ResourceID: v.caller.TokenID,
		Status: audit.Failure, Error: why.Error(), Details: map[string]any{}}); err != nil {
		s.Log.Error("cannot record a refused confirmation", "tool", t.name, "error", err)
	}
	return failed(`Nothing was done: %s. Send the call without "confirm" to be asked again.`, why)
}

// confirmation is what the second call brings back: when it ends, something that
// is there only once, and what the server signed of the call and of the target.
type confirmation struct {
	until        int64 // in seconds since 1970
	nonce        string
	call, target string
}

// mac signs texts for one purpose. The key comes from the same secret as the
// hashes of the tokens.
func (s *server) mac(purpose string, parts ...string) (string, error) {
	pepper := s.Keys.Pepper()
	if pepper == "" {
		return "", errors.New("there is no secret to sign with")
	}
	key, err := hkdf.Key(sha256.New, []byte(pepper), nil, "proxcenter-mcp/"+purpose, 32)
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		_, _ = fmt.Fprintf(m, "%d:", len(p))
		_, _ = io.WriteString(m, p)
	}
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)), nil
}

// macOfCall signs who calls which tool with which arguments, until when.
func (s *server) macOfCall(v *visit, t *tool, g given, c confirmation) (string, error) {
	args, err := json.Marshal(g.args)
	if err != nil {
		return "", err
	}
	return s.mac("call", strconv.FormatInt(c.until, 10), c.nonce, v.caller.TokenID, t.name, string(args), g.key)
}

// known reads the confirmation of a call, when the server gave it for this call.
func (s *server) known(v *visit, t *tool, g given) (c confirmation, err error) {
	parts := strings.Split(g.confirm, ".")
	if len(parts) != 4 {
		return c, errNotThis
	}
	if c.until, err = strconv.ParseInt(parts[0], 10, 64); err != nil {
		return c, errNotThis
	}
	c.nonce, c.call, c.target = parts[1], parts[2], parts[3]
	want, err := s.macOfCall(v, t, g, c)
	switch {
	case err != nil:
		return c, err
	case !hmac.Equal([]byte(want), []byte(c.call)):
		return c, errNotThis
	case clock().Unix() > c.until:
		return c, errOld
	}
	return c, nil
}

// useUp takes a confirmation for good: no other call can use it, on any server.
// The row stays longer than the confirmation holds.
func (s *server) useUp(ctx context.Context, c confirmation) error {
	if _, err := s.DB.Exec(ctx, `DELETE FROM scheduler_leases WHERE name LIKE 'mcp-confirm:%' AND expires_at < $1`, clock().UTC()); err != nil {
		return err
	}
	sum := sha256.Sum256([]byte(c.call))
	tag, err := s.DB.Exec(ctx, `INSERT INTO scheduler_leases (name, holder, expires_at) VALUES ($1, 'mcp', $2) ON CONFLICT DO NOTHING`,
		"mcp-confirm:"+hex.EncodeToString(sum[:20]), time.Unix(c.until, 0).Add(time.Hour).UTC())
	if err == nil && tag.RowsAffected() == 0 {
		err = errUsed
	}
	return err
}

// state is what of the target must stay the same.
func (q *asks) state(target any) []string {
	out := []string{}
	for _, path := range q.same {
		raw, _ := json.Marshal(valueAt(target, path)) // cannot fail: it was read from JSON
		out = append(out, string(raw))
	}
	return out
}

// valueAt returns what is at a path such as "data.name", or nil.
func valueAt(v any, path string) any {
	holder, name := at(v, path)
	return holder[name]
}

var hole = regexp.MustCompile(`\{[^{}]+\}`)

// fill puts the target and the arguments into the question. Of the parts between
// bars it takes the first that is there.
func (q *asks) fill(t *tool, g given, target any, hide []string) string {
	return hole.ReplaceAllStringFunc(q.says, func(m string) string {
		for part := range strings.SplitSeq(strings.Trim(m, "{}"), "|") {
			if arg, ok := strings.CutPrefix(part, "args."); ok {
				v, there := g.args[arg]
				if missing := t.missing(arg); !there || v == "" && missing != "" {
					return cmp.Or(missing, "not given")
				}
				return plain(v, hide)
			}
			path, top := strings.CutPrefix(part, "target.")
			if !top && !strings.HasPrefix(part, "data.") {
				return part
			}
			if v := valueAt(target, path); v != nil && v != "" {
				if s, ok := v.(string); ok {
					v = cut(s, longestName)
				}
				return plain(v, hide)
			}
		}
		return "?"
	})
}

// missing is what a question says of an argument that is not given.
func (t *tool) missing(name string) string {
	for _, a := range t.args {
		if a.name == name {
			return a.missing
		}
	}
	return ""
}

// plain writes a value into a question so that it cannot pass for the text
// around it.
func plain(v any, hide []string) string {
	switch v := conceal(v, hide).(type) {
	case string:
		return strings.ReplaceAll(visible(v), `"`, "'")
	case bool:
		if v {
			return "yes"
		}
		return "no"
	case []any, map[string]any:
		return show(v, hide)
	default:
		return fmt.Sprint(v)
	}
}
