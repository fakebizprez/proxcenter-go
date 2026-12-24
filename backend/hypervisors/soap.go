package hypervisors

import (
	"context"
	"encoding/xml"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// VSphere is a session on an ESXi host or a vCenter.
//
// Node reads the answers with patterns instead of an XML parser, and what it
// shows depends on that: a name keeps its escapes in one route and not in
// another. govmomi gives other results, so this reads them the same way.
type VSphere struct {
	URL        string
	VCenter    bool
	APIVersion string // such as "8.0.3.0", "" when the host does not tell

	remote                   remote
	cookie                   string
	sessions, props, folders string // ids of its services
}

const soapTimeout = 30 * time.Second

func envelope(inner string) string {
	return `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:urn="urn:vim25"><soapenv:Body>` + inner + `</soapenv:Body></soapenv:Envelope>`
}

func escape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// patterns keeps compiled expressions, because many have a name in them.
var patterns sync.Map

func pattern(expr string) *regexp.Regexp {
	if re, ok := patterns.Load(expr); ok {
		return re.(*regexp.Regexp)
	}
	re := regexp.MustCompile(expr)
	patterns.Store(expr, re)
	return re
}

// first returns the first group of an expression, or "".
func first(expr, text string) string {
	if m := pattern(expr).FindStringSubmatch(text); m != nil {
		return m[1]
	}
	return ""
}

// tag returns the text of the first element of a name that has no children.
func tag(name, text string) string { return first(`<`+name+`>([^<]*)</`+name+`>`, text) }

// leading reads the number a text starts with, as parseInt does. It returns 0
// for anything else.
func leading(s string) int64 {
	n, _ := strconv.ParseInt(first(`^\s*([+-]?\d{1,18})`, s), 10, 64)
	return n
}

// prop returns the value of a property as it is in the answer: a nested value
// keeps its elements, and a text its escapes.
func prop(text, name string) string {
	return first(`<propSet>\s*<name>`+regexp.QuoteMeta(name)+`</name>\s*<val[^>]*>([\s\S]*?)</val>\s*</propSet>`, text)
}

// textProp returns a property that is a text.
func textProp(text, name string) string { return unescape(prop(text, name)) }

var entities = map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'"}

func unescape(s string) string {
	return pattern(`&(#x[0-9a-fA-F]{1,6}|#\d{1,7}|amp|lt|gt|quot|apos);`).ReplaceAllStringFunc(s, func(m string) string {
		ref := m[1 : len(m)-1]
		if ref[0] != '#' {
			return entities[ref]
		}
		digits, base := ref[1:], 10
		if digits[0] == 'x' {
			digits, base = digits[1:], 16
		}
		if n, err := strconv.ParseUint(digits, base, 32); err == nil && n > 0 && n <= 0x10ffff {
			return string(rune(n))
		}
		return m
	})
}

// describeFault says what vSphere refused, or "" when it refused nothing. The
// fault string is often a wrapper, and the detail has the reason.
func describeFault(text string) string {
	message := strings.TrimSpace(first(`<faultstring>([\s\S]*?)</faultstring>`, text))
	detail := first(`<detail>([\s\S]*?)</detail>`, text)
	var parts []string
	if message != "" {
		parts = append(parts, message)
	}
	kind := first(`<(?:\w+:)?(\w+)[\s/>]`, detail)
	if kind != "" && !strings.EqualFold(kind, "faultcause") && !strings.EqualFold(kind, "localizedMessage") {
		parts = append(parts, "fault type: "+kind)
	}
	if l := strings.TrimSpace(first(`<localizedMessage>([\s\S]*?)</localizedMessage>`, detail)); l != "" && l != message {
		parts = append(parts, l)
	}
	return strings.Join(parts, " | ")
}

// call sends one request. A fault that comes with status 200 is not an error.
func (v *VSphere) call(ctx context.Context, within time.Duration, inner string) (string, error) {
	text, _, err := v.request(ctx, within, inner)
	return text, err
}

func (v *VSphere) request(ctx context.Context, within time.Duration, inner string) (text, cookie string, err error) {
	header := map[string]string{"Content-Type": "text/xml; charset=utf-8", "SOAPAction": `"urn:vim25/8.0"`}
	if v.cookie != "" {
		header["Cookie"] = v.cookie
	}
	res, raw, err := v.remote.send(ctx, within, http.MethodPost, v.URL+"/sdk", header, envelope(inner))
	if err != nil {
		return "", "", err
	}
	text = string(raw)
	if !good(res) && !strings.Contains(text, "returnval") {
		fault := describeFault(text)
		if fault == "" {
			fault = head(text, 500)
		}
		return "", "", failed("SOAP error %d: %s", res.StatusCode, fault)
	}
	cookie, _, _ = strings.Cut(res.Header.Get("Set-Cookie"), ";")
	return text, cookie, nil
}

func head(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

const serviceContent = `<urn:RetrieveServiceContent><urn:_this type="ServiceInstance">ServiceInstance</urn:_this></urn:RetrieveServiceContent>`

// refused reports whether an answer holds a fault and no result.
func refused(text string) bool {
	return strings.Contains(text, "faultstring") && !strings.Contains(text, "returnval")
}

// errLogin is what the status route tells from a host that does not answer.
const loginFailed = "VMware login failed: "

// DialVSphere signs in. Close ends the session.
func DialVSphere(ctx context.Context, s Source) (*VSphere, error) {
	v := &VSphere{URL: strings.TrimSuffix(s.BaseURL, "/"), remote: newRemote("VMware host", s.Insecure)}
	text, err := v.call(ctx, soapTimeout, serviceContent)
	if err != nil {
		v.remote.close()
		return nil, err
	}
	or := func(found, missing string) string {
		if found == "" {
			return missing
		}
		return found
	}
	if refused(text) {
		v.remote.close()
		return nil, failed("RetrieveServiceContent failed: %s", or(tag("faultstring", text), "Unknown error"))
	}
	v.sessions = or(first(`<sessionManager[^>]*>([^<]+)</sessionManager>`, text), "ha-sessionmgr")
	v.props = or(first(`<propertyCollector[^>]*>([^<]+)</propertyCollector>`, text), "ha-property-collector")
	v.folders = or(first(`<rootFolder[^>]*>([^<]+)</rootFolder>`, text), "ha-folder-root")
	v.VCenter = tag("apiType", text) == "VirtualCenter"
	v.APIVersion = tag("version", text)
	text, v.cookie, err = v.request(ctx, soapTimeout, `<urn:Login><urn:_this type="SessionManager">`+v.sessions+`</urn:_this><urn:userName>`+escape(s.User)+`</urn:userName><urn:password>`+escape(s.Password)+`</urn:password></urn:Login>`)
	if err == nil && (strings.Contains(text, "InvalidLogin") || refused(text)) {
		err = failed("%s%s", loginFailed, or(tag("faultstring", text), "Authentication failed"))
	}
	if err != nil {
		v.remote.close()
		return nil, err
	}
	return v, nil
}

// Close ends the session on the host, even when the request is over.
func (v *VSphere) Close(ctx context.Context) {
	_, _ = v.call(context.WithoutCancel(ctx), 10*time.Second, `<urn:Logout><urn:_this type="SessionManager">`+v.sessions+`</urn:_this></urn:Logout>`)
	v.remote.close()
}

// MOID is the form of the ids vSphere gives its objects.
var MOID = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,80}$`)

// read asks for properties of objects of one type, in the form Node sends.
func (v *VSphere) read(kind string, paths []string, ids ...string) string {
	var b strings.Builder
	b.WriteString(`<urn:RetrievePropertiesEx><urn:_this type="PropertyCollector">` + v.props + `</urn:_this><urn:specSet><urn:propSet><urn:type>` + kind + `</urn:type>`)
	for _, p := range paths {
		b.WriteString(`<urn:pathSet>` + p + `</urn:pathSet>`)
	}
	b.WriteString(`</urn:propSet>`)
	for _, id := range ids {
		b.WriteString(`<urn:objectSet><urn:obj type="` + kind + `">` + escape(id) + `</urn:obj><urn:skip>false</urn:skip></urn:objectSet>`)
	}
	b.WriteString(`</urn:specSet><urn:options/></urn:RetrievePropertiesEx>`)
	return b.String()
}

// all follows the pages vCenter cuts a long answer into.
func (v *VSphere) all(ctx context.Context, inner string) (string, error) {
	var pages []string
	for range 101 {
		text, err := v.call(ctx, soapTimeout, inner)
		if err != nil {
			return "", err
		}
		pages = append(pages, text)
		// The token stands before the objects, whose values may hold anything.
		result := first(`<returnval[^>]*>([\s\S]*?)</returnval>`, text)
		token := first(`<token>([^<]+)</token>`, pattern(`<objects[\s>]`).Split(result, 2)[0])
		if token == "" {
			break
		}
		inner = `<urn:ContinueRetrievePropertiesEx><urn:_this type="PropertyCollector">` + v.props + `</urn:_this><urn:token>` + token + `</urn:token></urn:ContinueRetrievePropertiesEx>`
	}
	return strings.Join(pages, "\n"), nil
}

// objects returns each object of an answer.
func objects(text string) []string {
	var out []string
	for _, m := range pattern(`<objects>([\s\S]*?)</objects>`).FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

// value is a property and, for a reference, the type of what it points to.
type value struct{ text, kind string }

// each returns the properties of one object.
func each(block string) map[string]value {
	out := map[string]value{}
	for _, m := range pattern(`<propSet>\s*<name>([^<]+)</name>\s*<val\b([^>]*)>([\s\S]*?)</val>\s*</propSet>`).FindAllStringSubmatch(block, -1) {
		// Not xsi:type, which is that of the value itself.
		kind := pattern(`(?:^|[^\w:])type=(?:"([^"]*)"|'([^']*)')`).FindStringSubmatch(m[2])
		at := value{text: strings.TrimSpace(m[3])}
		if kind != nil {
			at.kind = kind[1] + kind[2]
		}
		out[m[1]] = at
	}
	return out
}

// devices cuts the hardware of a machine into the devices of some types, given
// as an expression.
func devices(text, types string) [][2]string {
	var out [][2]string
	for _, at := range pattern(`xsi:type="Virtual(`+types+`)"[^>]*>`).FindAllStringSubmatchIndex(text, -1) {
		body, _, _ := strings.Cut(text[at[1]:], "<VirtualDevice")
		out = append(out, [2]string{text[at[2]:at[3]], body})
	}
	return out
}

func unique(list []string) []string {
	var out []string
	for _, s := range list {
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
