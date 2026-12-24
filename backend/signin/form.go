package signin

import (
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// form is the JSON body of a settings page. The raw values are kept because
// the order of a mapping counts.
type form struct {
	raw    map[string]json.RawMessage
	values map[string]any
	err    error // the first field of the wrong type
}

func readForm(c *api.Call) (*form, error) {
	f := &form{values: map[string]any{}}
	if err := c.Decode(&f.raw); err != nil {
		return nil, err
	}
	if f.raw == nil {
		return nil, api.Refuse(http.StatusInternalServerError, "The request body is not a JSON object")
	}
	for name, raw := range f.raw {
		f.values[name] = decoded(raw)
	}
	return f, nil
}

func (f *form) on(name string) bool { return truthy(f.values[name]) }

// text returns a field, or other when it says nothing.
func (f *form) text(name, other string) string {
	v := f.values[name]
	if !truthy(v) {
		return other
	}
	s, ok := v.(string)
	if !ok && f.err == nil {
		f.err = api.Refuse(http.StatusBadRequest, fmt.Sprintf("%s must be text", name))
	}
	return s
}

// choice returns a field that is yes or no, or nil when it is not sent as such.
func (f *form) choice(name string) *bool {
	if b, ok := f.values[name].(bool); ok {
		return &b
	}
	return nil
}

// proxy reads the outbound proxy. Without an address there are no credentials.
func (f *form) proxy() (p proxySettings, err error) {
	if typed := trimmed(f.values["proxy_url"]); typed != "" {
		address, problem := checkProxy(typed)
		if problem != "" {
			return p, api.Refuse(http.StatusBadRequest, problem)
		}
		p.url, p.user = address, trimmed(f.values["proxy_username"])
	}
	p.bypass = trimmed(f.values["proxy_bypass"])
	return p, nil
}

func deref(b *bool, other bool) bool {
	if b == nil {
		return other
	}
	return *b
}

func pointer(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// wireRow is a row of a mapping as the settings page has it.
type wireRow struct {
	Group  string `json:"group"`
	Tenant string `json:"tenant"`
	VDC    string `json:"vdc"`
	Role   string `json:"role"`
}

func wire(mapping []grant) string {
	rows := []wireRow{}
	for _, g := range mapping {
		rows = append(rows, wireRow{g.Group, g.Tenant, g.vdc(), g.Role})
	}
	return jsonText(rows)
}
