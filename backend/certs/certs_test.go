package certs

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
	"github.com/fakebizprez/proxcenter-go/harness/vectors"
)

type nodeCertificate struct {
	Cert, Key, CommonName, Issuer, Serial, Fingerprint string
	SanNames                                           []string
	NotBefore, NotAfter                                time.Time
}

type nodeVectors struct {
	Own          nodeCertificate
	Certificates []nodeCertificate
	Bundles      []struct{ Name, Cert, Chain, Key, Code, Message string }
	Forms        []struct {
		Form, Value any
		OK          bool
		Problems    any
	}
	HSTS []struct {
		Enabled, IncludeSubDomains, Preload bool
		MaxAge                              int
		Header                              *string
	}
	Backoff []struct{ N, Minutes int }
	Due     []struct {
		Enabled bool
		Source  string
		Domains []string
		Next    *string
		Active  *struct {
			Source   string
			NotAfter time.Time
		}
		Due bool
	}
	Running []struct {
		Status    string
		StartedAt *string
		Running   bool
	}
}

func TestNodeCertificates(t *testing.T) {
	var node nodeVectors
	vectors.Load(t, &node)
	for _, want := range append(node.Certificates, node.Own) {
		c, err := parse(want.Cert)
		if err != nil {
			t.Fatal(err)
		}
		got := nodeCertificate{Cert: want.Cert, Key: want.Key, CommonName: commonName(c), Issuer: lines(c.RawIssuer), Serial: serial(c), Fingerprint: fingerprint(c), SanNames: altNames(c), NotBefore: c.NotBefore, NotAfter: c.NotAfter}
		if !reflect.DeepEqual(got, want) {
			got.Cert, got.Key, want.Cert, want.Key = "", "", "", ""
			t.Errorf("%+v\nwant %+v", got, want)
		}
	}
	if _, err := usable(node.Own.Cert, "", node.Own.Key); err != nil {
		t.Errorf("Go cannot show what Node made: %v", err)
	}
	for _, b := range node.Bundles {
		code, message := "ok", ""
		cert, err := clean(b.Cert, "certificate")
		chain := ""
		if err == nil && trimmed(b.Chain) != "" {
			chain, err = clean(b.Chain, "chain")
		}
		if err == nil {
			_, err = check(cert, chain, b.Key)
		}
		if p := (*Problem)(nil); errors.As(err, &p) {
			code, message = p.Code, p.Message
		} else if err != nil {
			t.Errorf("%s: %v", b.Name, err)
		}
		if code != b.Code || message != b.Message {
			t.Errorf("%s: %s %q, want %s %q", b.Name, code, message, b.Code, b.Message)
		}
		if err == nil && strings.Contains(cert+chain, "PRIVATE") {
			t.Errorf("%s: a key gets through", b.Name)
		}
	}
}

func generic(t *testing.T, v any) (out any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err == nil {
		err = json.Unmarshal(raw, &out)
	}
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNodeSettings(t *testing.T) {
	var node nodeVectors
	vectors.Load(t, &node)
	for i, f := range node.Forms {
		raw, _ := json.Marshal(f.Form)
		var c config
		issues, err := form.Decode(f.Form, &c)
		if err != nil {
			t.Errorf("%d: %s: %v", i, raw, err)
			continue
		}
		if f.OK != (len(issues) == 0) {
			t.Errorf("%d: %.900s: %v, want ok %v", i, raw, issues, f.OK)
		} else if f.OK {
			if got := generic(t, c); !reflect.DeepEqual(got, f.Value) {
				t.Errorf("%d: %v\nwant %v", i, got, f.Value)
			}
		} else if got := generic(t, s.Flatten(issues)); !reflect.DeepEqual(got, f.Problems) {
			t.Errorf("%d: %v\nwant %v", i, got, f.Problems)
		}
	}
	for _, h := range node.HSTS {
		var c config
		c.HSTS.Enabled, c.HSTS.MaxAge, c.HSTS.SubDomains, c.HSTS.Preload = h.Enabled, h.MaxAge, h.IncludeSubDomains, h.Preload
		if got := c.hsts(); h.Header == nil && got != "" || h.Header != nil && got != *h.Header {
			t.Errorf("%+v: %q", h, got)
		}
	}
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	for _, b := range node.Backoff {
		if b.N == 0 {
			continue
		}
		c := config{orderState: orderState{Failures: b.N - 1}}
		if c.fails(now, "x"); *c.Next != *stamp(now.Add(time.Duration(b.Minutes) * time.Minute)) {
			t.Errorf("after %d failures: %s, want %d minutes", b.N, *c.Next, b.Minutes)
		}
	}
	for _, d := range node.Due {
		c := config{Enabled: d.Enabled, Source: d.Source, ACME: acmeConfig{Domains: d.Domains, RenewBefore: 30}, orderState: orderState{Next: d.Next}}
		var active *summary
		if d.Active != nil {
			active = &summary{Source: d.Active.Source}
			active.Until.Time = d.Active.NotAfter
		}
		if got := c.due(active, now); got != d.Due {
			t.Errorf("%+v: %v", d, got)
		}
	}
	for _, r := range node.Running {
		var c config
		c.Order.Status, c.Order.Started = r.Status, r.StartedAt
		if got := c.running(now); got != r.Running {
			t.Errorf("%+v: %v", r, got)
		}
	}
}
