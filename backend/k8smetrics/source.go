package k8smetrics

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// The places a Prometheus may be.
const (
	auto     = "auto"     // the cluster has one that is found by its labels
	service  = "service"  // a Service of the cluster
	external = "external" // an address outside, with a token
)

// setting says where the metrics of a cluster are read.
type setting struct {
	Mode      string    `json:"mode"`
	Namespace *string   `json:"serviceNamespace,omitempty"`
	Name      *string   `json:"serviceName,omitempty"`
	Port      *int      `json:"servicePort,omitempty"`
	URL       *string   `json:"externalUrl,omitempty"`
	CA        *string   `json:"caDataPem,omitempty"`
	Insecure  bool      `json:"insecureSkipTlsVerify"`
	Matchers  *string   `json:"matchers,omitempty"` // for a Prometheus that several clusters share
	HasToken  bool      `json:"hasToken"`
	By        *string   `json:"updatedBy,omitempty"`
	At        *web.Time `json:"updatedAt,omitempty"`

	token  string  // never shown
	sealed *string // the token as it is stored
	forget bool    // the token that is stored
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// stored returns the setting of a cluster, or nil when it has none.
func stored(c *api.Call, db k8s.Querier, cl *k8s.Cluster, lock string) (*setting, error) {
	rows, err := db.Query(c.Context(), `SELECT mode, service_namespace, service_name, service_port, external_url, ca_data_pem, insecure_skip_tls_verify, matchers, updated_by, updated_at, token_enc
		FROM k8s_metrics_sources WHERE cluster_id = $1 AND tenant_id = $2`+lock, cl.ID, cl.Tenant)
	if err != nil {
		return nil, err
	}
	s, err := pgx.CollectExactlyOneRow(rows, func(row pgx.CollectableRow) (s setting, err error) {
		s.At = &web.Time{}
		err = row.Scan(&s.Mode, &s.Namespace, &s.Name, &s.Port, &s.URL, &s.CA, &s.Insecure, &s.Matchers, &s.By, &s.At.Time, &s.sealed)
		return s, err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err == nil && deref(s.sealed) != "" {
		s.HasToken = true
		s.token, err = c.Keys.Decrypt(*s.sealed)
	}
	if s.Mode != service && s.Mode != external {
		s.Mode = auto
	}
	return &s, err
}

const matcher = `[a-zA-Z_][a-zA-Z0-9_]*(=|!=|=~|!~)"(?:[^"\\]|\\.)*"`

var matchers = regexp.MustCompile(`^` + matcher + `(,` + matcher + `)*$`)

// parse reads a setting from a request.
func parse(body k8s.Object) (*setting, error) {
	bad := func(code string) (*setting, error) { return nil, api.Refuse(http.StatusBadRequest, code) }
	text := func(field string) string { s, _ := body[field].(string); return strings.TrimSpace(s) }
	s := &setting{Matchers: nullable(text("matchers"))}
	if s.Mode, _ = body["mode"].(string); s.Mode != auto && s.Mode != service && s.Mode != external {
		return bad("invalid_mode")
	}
	if m := deref(s.Matchers); m != "" && (len(m) > 200 || !matchers.MatchString(m)) {
		return bad("invalid_matchers")
	}
	switch s.Mode {
	case service:
		ns, name := text("serviceNamespace"), text("serviceName")
		if !k8s.ValidNamespace(ns) || !k8s.ValidNamespace(name) {
			return bad("invalid_service")
		}
		n, _ := body["servicePort"].(json.Number)
		port, err := n.Float64()
		if err != nil || port != float64(int(port)) || port < 1 || port > 65535 {
			return bad("invalid_port")
		}
		s.Namespace, s.Name, s.Port = &ns, &name, new(int(port))
	case external:
		s.URL = new(text("externalUrl"))
		if origin, _, err := proxmox.SplitURL(*s.URL); err != nil || !strings.HasPrefix(origin, "https://") {
			return bad("invalid_url")
		}
		ca := text("caDataPem")
		if ca != "" && (len(ca) > 16<<10 || !strings.Contains(ca, "-----BEGIN CERTIFICATE-----")) {
			return bad("invalid_ca")
		}
		if s.token = text("token"); len(s.token) > 4096 {
			return bad("invalid_token")
		}
		s.CA, s.Insecure, s.forget = nullable(ca), body["insecureSkipTlsVerify"] == true, body["clearToken"] == true
	}
	return s, nil
}

// keepToken takes over the token that is stored. It goes only to the server it was
// given for, and only when that server proves itself no less than before.
func (s *setting) keepToken(before *setting) {
	if before == nil || s.Mode != external || s.token != "" || s.forget || before.URL == nil {
		return
	}
	if proxmox.Origin(*before.URL) == proxmox.Origin(*s.URL) && strings.TrimSpace(deref(before.CA)) == deref(s.CA) && (!s.Insecure || before.Insecure) {
		s.token, s.sealed = before.token, before.sealed
	}
}

type candidate struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	Port      int64  `json:"port"`
}

// candidates lists the Services that look like a Prometheus, for the form.
func candidates(ctx context.Context, cl *k8s.Cluster) []candidate {
	out := []candidate{}
	client, err := cl.Client()
	if err != nil {
		return out
	}
	list, _ := client.List(ctx, "/api/v1/services", map[string][]string{"limit": {"500"}})
	for _, o := range list.Items {
		if s := k8sfind.PrometheusOf(o); s != nil && (s.Port == 9090 || strings.Contains(strings.ToLower(s.Name), "prometheus")) {
			out = append(out, candidate{s.Namespace, s.Name, s.Port})
		}
	}
	return out
}

func showSource(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	s, err := stored(c, c.DB, cl, "")
	if err != nil {
		return err
	}
	if s == nil {
		s = &setting{Mode: auto}
	}
	return c.JSON(http.StatusOK, map[string]any{"source": s, "candidates": candidates(c.Context(), cl)})
}

func saveSource(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	s, err := parse(k8s.Body(c))
	if err != nil {
		return err
	}
	if s.token != "" {
		sealed, err := c.Keys.Encrypt(s.token)
		if err != nil {
			return err
		}
		s.sealed = &sealed
	}
	s.By, s.At = new(k8s.By(c)), &web.Time{Time: time.Now().UTC().Truncate(time.Millisecond)}
	err = c.Tx(func(tx pgx.Tx) error {
		before, err := stored(c, tx, cl, " FOR UPDATE")
		if err != nil {
			return err
		}
		s.keepToken(before)
		_, err = tx.Exec(c.Context(), `INSERT INTO k8s_metrics_sources (cluster_id, tenant_id, mode, service_namespace, service_name, service_port, external_url, token_enc, ca_data_pem, insecure_skip_tls_verify, matchers, updated_by, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
			ON CONFLICT (cluster_id) DO UPDATE SET mode = $3, service_namespace = $4, service_name = $5, service_port = $6, external_url = $7, token_enc = $8, ca_data_pem = $9,
				insecure_skip_tls_verify = $10, matchers = $11, updated_by = $12, updated_at = $13`,
			cl.ID, cl.Tenant, s.Mode, s.Namespace, s.Name, s.Port, s.URL, s.sealed, s.CA, s.Insecure, s.Matchers, s.By, s.At.Time)
		return err
	})
	if err != nil {
		return err
	}
	remember(c.Kit).forget(cl.ID)
	s.HasToken = s.sealed != nil
	return c.JSON(http.StatusOK, map[string]any{"source": s})
}

func resetSource(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	if _, err := c.DB.Exec(c.Context(), `DELETE FROM k8s_metrics_sources WHERE cluster_id = $1 AND tenant_id = $2`, cl.ID, cl.Tenant); err != nil {
		return err
	}
	remember(c.Kit).forget(cl.ID)
	return c.JSON(http.StatusOK, map[string]any{"source": setting{Mode: auto}})
}

// testSource counts the series of what someone typed, before it is saved.
func testSource(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.Manage)
	if err != nil {
		return err
	}
	s, err := parse(k8s.Body(c))
	if err != nil {
		return err
	}
	before, err := stored(c, c.DB, cl, "")
	if err != nil {
		return err
	}
	s.keepToken(before)
	remember(c.Kit).forget(cl.ID)
	n := 0.0
	p, err := find(c, cl, s)
	if err == nil {
		n, err = p.containers(c.Context())
	}
	if err != nil {
		return c.JSON(http.StatusOK, map[string]any{"ok": false, "error": codeOf(err)})
	}
	return c.JSON(http.StatusOK, map[string]any{"ok": true, "series": n})
}
