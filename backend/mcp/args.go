package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/apitoken"
)

const (
	longestArg = 4000 // characters
	usualLimit = 50
	mostLimit  = 200
)

// given are the arguments of a call by their names, once they were checked. A
// number is an int64.
type given struct {
	args         map[string]any
	confirm, key string
	start, limit int
}

// read checks the arguments of a call. An error is for the model, and never has
// a value in it: one could be a password.
func (t *tool) read(raw json.RawMessage) (given, error) {
	g := given{limit: usualLimit}
	sent := map[string]any{}
	if len(raw) > 0 {
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.UseNumber()
		if err := d.Decode(&sent); err != nil {
			return g, errors.New("The arguments must be an object.")
		}
	}
	var err error
	if g.args, err = check(t.known(), sent, ""); err != nil {
		return g, err
	}
	for _, a := range t.args {
		if _, there := g.args[a.name]; there && a.onlyOn != "" && a.onlyOn != kindOf(g.args) {
			return g, fmt.Errorf("The argument %q is only for a %s.", a.name, kindNames[a.onlyOn])
		}
	}
	take := func(name string) any {
		v := g.args[name]
		delete(g.args, name)
		return v
	}
	g.confirm, _ = take(argConfirm).(string)
	g.key, _ = take(argOnce).(string)
	if n, ok := take(argStart).(int64); ok {
		g.start = int(min(max(n, 0), math.MaxInt32))
	}
	if n, ok := take(argLimit).(int64); ok {
		g.limit = int(min(max(n, 1), mostLimit))
	}
	return g, nil
}

var kindNames = map[string]string{"qemu": "virtual machine", "lxc": "container"}

// kindOf returns the kind of the guest that a call names.
func kindOf(args map[string]any) string {
	key, _ := args[aGuest.name].(string)
	_, rest, _ := strings.Cut(key, ":")
	kind, _, _ := strings.Cut(rest, ":")
	return kind
}

// check goes through the fields of an object, or the arguments when in is empty.
func check(args []arg, sent map[string]any, in string) (map[string]any, error) {
	out := map[string]any{}
	for name := range sent {
		if !slices.ContainsFunc(args, func(a arg) bool { return a.name == name }) {
			known := make([]string, len(args))
			for i, a := range args {
				known[i] = a.name
			}
			return nil, fmt.Errorf("There is no argument %q%s. There are: %s.", name, in, strings.Join(known, ", "))
		}
	}
	for _, a := range args {
		v := sent[a.name]
		if v == nil {
			if !a.optional {
				return nil, fmt.Errorf("The argument %q%s is missing.", a.name, in)
			}
			continue
		}
		value, problem := a.check(v)
		if problem != nil {
			return nil, fmt.Errorf("The argument %q%s %w", a.name, in, problem)
		}
		out[a.name] = value
	}
	return out, nil
}

var (
	guestForm = regexp.MustCompile(`^[^:]+:(qemu|lxc):[^:]+:[1-9][0-9]{0,8}$`)
	sizeForm  = regexp.MustCompile(`^[1-9][0-9]*[MGT]$`)
	errLong   = errors.New("is longer than 4,000 characters.")
	errZero   = errors.New("has a character that no text can have.") // the database takes no zero byte
)

// check returns the value of an argument in its own type.
func (a arg) check(v any) (any, error) {
	switch v := v.(type) {
	case string:
		if utf8.RuneCountInString(v) > longestArg {
			return nil, errLong
		}
		if strings.Contains(v, "\x00") {
			return nil, errZero
		}
	case []any, map[string]any:
		if raw, err := json.Marshal(v); err != nil || utf8.RuneCount(raw) > longestArg {
			return nil, errLong
		}
	}
	switch a.is {
	case text, size, guest:
		s, ok := v.(string)
		switch {
		case a.is == size && !sizeForm.MatchString(s):
			return nil, errors.New("must be a size with its unit, such as 50G.")
		case !ok:
			return nil, errors.New("must be a text.")
		case a.is == guest && !guestForm.MatchString(s):
			return nil, errors.New(`must name a guest as the "id" of list_guests does: connection:type:node:number.`)
		case a.only != nil && !slices.Contains(a.only, s):
			return nil, fmt.Errorf("must be one of %s.", strings.Join(a.only, ", "))
		}
		return s, nil
	case number:
		n, _ := v.(json.Number)
		whole, err := n.Int64()
		if err != nil {
			return nil, errors.New("must be a whole number.")
		}
		if a.least != 0 && whole < a.least {
			return nil, fmt.Errorf("must be at least %d.", a.least)
		}
		return whole, nil
	case yesNo, flag:
		b, ok := v.(bool)
		if !ok {
			return nil, errors.New("must be true or false.")
		}
		return b, nil
	case texts:
		list, ok := v.([]any)
		if !ok || slices.ContainsFunc(list, func(v any) bool { _, is := v.(string); return !is }) {
			return nil, errors.New("must be a list of texts.")
		}
		if slices.ContainsFunc(list, func(v any) bool { return strings.Contains(v.(string), "\x00") }) {
			return nil, errZero
		}
		return list, nil
	case object:
		fields, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("must be an object.")
		}
		out, err := check(a.of, fields, " in "+a.name)
		if err != nil {
			return nil, fmt.Errorf("is not right: %w", err)
		}
		return out, nil
	case objects:
		list, ok := v.([]any)
		if !ok {
			return nil, errors.New("must be a list of objects.")
		}
		out := []any{}
		for _, v := range list {
			one, err := arg{name: a.name, is: object, of: a.of}.check(v)
			if err != nil {
				return nil, err
			}
			out = append(out, one)
		}
		return out, nil
	}
	panic(fmt.Sprintf("mcp: an argument of an unknown kind %d", a.is))
}

// value is what the route gets.
func (a arg) value(v any) any {
	switch a.is {
	case flag:
		if v == true {
			return 1
		}
		return 0
	case object:
		return build(a.of, v.(map[string]any))
	case objects:
		out := []any{}
		for _, one := range v.([]any) {
			out = append(out, build(a.of, one.(map[string]any)))
		}
		return out
	}
	return v
}

func build(args []arg, have map[string]any) map[string]any {
	out := map[string]any{}
	for _, a := range args {
		if v, ok := have[a.name]; ok {
			out[a.place()] = a.value(v)
		}
	}
	return out
}

// request is a request to an entry that is being put together.
type request struct {
	apitoken.Entry
	parts map[string]string // of the path
	query url.Values
	body  map[string]any
}

func ask(e apitoken.Entry) *request {
	return &request{Entry: e, parts: map[string]string{}, query: url.Values{}, body: map[string]any{}}
}

// set puts a value where the route takes it: into the path, into the body, or
// into the query of a route without a body. "a.b" is the field b of a. In a query
// everything but a text is JSON, so a list is the same there as in a body.
func (r *request) set(place string, v any) error {
	switch {
	case inPath(r.Path, place):
		s := fmt.Sprint(v)
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\%`) || strings.ContainsFunc(s, invisible) {
			return errNotInPath
		}
		r.parts[place] = s
	case r.Method == http.MethodGet || r.Method == http.MethodDelete:
		s, isText := v.(string)
		if !isText {
			raw, _ := json.Marshal(v) // cannot fail: it was read from JSON
			s = string(raw)
		}
		r.query.Set(place, s)
	default:
		at := r.body
		for {
			first, rest, deeper := strings.Cut(place, ".")
			if !deeper {
				at[first] = v
				return nil
			}
			next, _ := at[first].(map[string]any)
			if next == nil {
				next = map[string]any{}
				at[first] = next
			}
			at, place = next, rest
		}
	}
	return nil
}

var errNotInPath = errors.New("cannot be empty or have a slash, a percent sign or an invisible character.")

// guest puts a guest where the route takes it.
func (r *request) guest(key string) error {
	parts := strings.Split(key, ":")
	for i, place := range []string{r.Guest.Connection, r.Guest.Type, r.Guest.Node, r.Guest.Number, r.Guest.Key} {
		value := key
		if i < len(parts) {
			value = parts[i]
		}
		if place == "" {
			continue
		}
		if err := r.set(place, value); err != nil {
			return err
		}
	}
	return nil
}

func (r *request) question() api.Question {
	parts := strings.Split(r.Path, "/")
	for i, part := range parts {
		if name, ok := strings.CutPrefix(part, "{"); ok {
			parts[i] = url.PathEscape(r.parts[strings.TrimSuffix(name, "}")])
		}
	}
	q := api.Question{Method: r.Method, Path: strings.Join(parts, "/")}
	if len(r.query) > 0 {
		q.Path += "?" + r.query.Encode()
	}
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		q.Body, _ = json.Marshal(r.body) // cannot fail: it was read from JSON
	}
	return q
}

// request is the request of a call.
func (t *tool) request(g given) (*request, error) {
	r := ask(t.Entry)
	for _, a := range t.args {
		v, there := g.args[a.name]
		if !there {
			continue
		}
		var err error
		if a.is == guest {
			err = r.guest(v.(string))
		} else {
			err = r.set(a.place(), a.value(v))
		}
		if err != nil {
			return nil, fmt.Errorf("The argument %q %w", a.name, err)
		}
	}
	for place, v := range t.fixed {
		if err := r.set(place, v); err != nil {
			return nil, err
		}
	}
	if t.pages != "" {
		page, size := window(g.start, g.limit)
		r.query.Set("page", strconv.Itoa(page))
		r.query.Set("pageSize", strconv.Itoa(size))
	}
	return r, nil
}
