package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// Querier is a pool or a transaction.
type Querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Row is a cluster as an answer shows it. It has no credential.
type Row struct {
	ID                 string          `json:"id"`
	Tenant             string          `json:"tenantId"`
	Name               string          `json:"name"`
	UID                *string         `json:"clusterUid"`
	Context            *string         `json:"contextName"`
	Distro             string          `json:"distro"`
	Source             string          `json:"source"`
	Server             string          `json:"apiServerUrl"`
	CA                 *string         `json:"caDataPem"`
	ServerName         *string         `json:"tlsServerName"`
	Insecure           bool            `json:"insecureSkipTlsVerify"`
	Kind               string          `json:"credentialType"`
	Version            int             `json:"credentialVersion"`
	CredentialAt       web.Time        `json:"credentialUpdatedAt"`
	Connection         *string         `json:"proxmoxConnectionId"`
	Run                *string         `json:"provisioningRunId"`
	Kubernetes         *string         `json:"version"`
	State              string          `json:"healthState"`
	Health             json.RawMessage `json:"healthDetail"`
	HealthAt           *web.Time       `json:"lastHealthAt"`
	SuccessAt          *web.Time       `json:"lastSuccessAt"`
	FailureAt          *web.Time       `json:"lastFailureAt"`
	ErrorCode          *string         `json:"lastErrorCode"`
	ErrorMessage       *string         `json:"lastErrorMessage"`
	CreatedBy          *string         `json:"createdBy"`
	CreatedAt          web.Time        `json:"createdAt"`
	UpdatedAt          web.Time        `json:"updatedAt"`
	UserAccess         bool            `json:"userAccessEnabled"`
	UserAccessHours    int             `json:"userAccessTtlHours"`
	Relay              bool            `json:"relayEnabled"`
	RelayHours         int             `json:"relayTtlHours"`
	RelayDays          int             `json:"relayRetentionDays"`
	MemberNodePort     bool            `json:"memberNodePort"`
	MemberLoadBalancer bool            `json:"memberLoadBalancer"`

	sealed string
}

const columns = `id, tenant_id, name, cluster_uid, context_name, distro::text, source::text, api_server_url, ca_data_pem, tls_server_name,
	insecure_skip_tls_verify, credential_type::text, credential_version, credential_updated_at, proxmox_connection_id, provisioning_run_id, version,
	health_state::text, health_detail, last_health_at, last_success_at, last_failure_at, last_error_code, last_error_message, created_by, created_at,
	updated_at, user_access_enabled, user_access_ttl_hours, relay_enabled, relay_ttl_hours, relay_retention_days, member_node_port, member_load_balancer,
	credential_enc`

func scan(row pgx.CollectableRow) (Row, error) {
	var r Row
	err := row.Scan(&r.ID, &r.Tenant, &r.Name, &r.UID, &r.Context, &r.Distro, &r.Source, &r.Server, &r.CA, &r.ServerName,
		&r.Insecure, &r.Kind, &r.Version, &r.CredentialAt, &r.Connection, &r.Run, &r.Kubernetes,
		&r.State, &r.Health, &r.HealthAt, &r.SuccessAt, &r.FailureAt, &r.ErrorCode, &r.ErrorMessage, &r.CreatedBy, &r.CreatedAt,
		&r.UpdatedAt, &r.UserAccess, &r.UserAccessHours, &r.Relay, &r.RelayHours, &r.RelayDays, &r.MemberNodePort, &r.MemberLoadBalancer,
		&r.sealed)
	return r, err
}

// ForMember is what someone who works in a project reads of its cluster: the
// name and the state, and not where the cluster is.
func (r Row) ForMember() any {
	return struct {
		ID         string    `json:"id"`
		Tenant     string    `json:"tenantId"`
		Name       string    `json:"name"`
		Distro     string    `json:"distro"`
		Source     string    `json:"source"`
		Kubernetes *string   `json:"version"`
		State      string    `json:"healthState"`
		HealthAt   *web.Time `json:"lastHealthAt"`
		SuccessAt  *web.Time `json:"lastSuccessAt"`
		FailureAt  *web.Time `json:"lastFailureAt"`
		CreatedAt  web.Time  `json:"createdAt"`
		UpdatedAt  web.Time  `json:"updatedAt"`
	}{r.ID, r.Tenant, r.Name, r.Distro, r.Source, r.Kubernetes, r.State, r.HealthAt, r.SuccessAt, r.FailureAt, r.CreatedAt, r.UpdatedAt}
}

// Cluster is a cluster ProxCenter can call.
type Cluster struct {
	Row
	Credential Credential
	pool       *pool
}

// Client returns the client of a cluster. ErrConfig means that its credential
// cannot be used.
func (cl *Cluster) Client() (*Client, error) { return cl.pool.get(cl) }

// ErrNoCluster says that the tenant has no such cluster.
var ErrNoCluster = &api.Refusal{Status: http.StatusNotFound, Body: web.Error{Error: "Cluster not found"}}

// ListClusters returns the clusters of a tenant, the newest first.
func ListClusters(ctx context.Context, db Querier, tenant string) ([]Row, error) {
	rows, err := db.Query(ctx, `SELECT `+columns+` FROM kubernetes_clusters WHERE tenant_id = $1 ORDER BY created_at DESC, id`, tenant)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scan)
}

// Find returns a cluster of a tenant, or ErrNoCluster. A route asks for the
// permission first: see Open.
func Find(ctx context.Context, k *api.Kit, tenant, id string) (*Cluster, error) {
	rows, err := k.DB.Query(ctx, `SELECT `+columns+` FROM kubernetes_clusters WHERE id = $1 AND tenant_id = $2`, id, tenant)
	if err != nil {
		return nil, err
	}
	row, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoCluster
	}
	if err != nil {
		return nil, err
	}
	return open(k, row)
}

func open(k *api.Kit, row Row) (*Cluster, error) {
	secret, err := k.Keys.Decrypt(row.sealed)
	if err != nil {
		return nil, fmt.Errorf("open the credential of a cluster: %w", err)
	}
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	return &Cluster{Row: row, pool: clients(k), Credential: Credential{
		Server: row.Server, CA: text(row.CA), ServerName: text(row.ServerName), Insecure: row.Insecure, Kind: row.Kind, Secret: secret, Context: text(row.Context),
	}}, nil
}

// Nodes is how many nodes a cluster has.
type Nodes struct {
	Ready int `json:"nodesReady"`
	Total int `json:"nodesTotal"`
}

// NewCluster is what Create stores.
type NewCluster struct {
	Name, Distro, Source string
	Credential           Credential
	Connection           *string // the Proxmox connection it is linked to
	Nodes                *Nodes
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// Create registers a cluster and returns its id.
func Create(c *api.Call, n NewCluster) (string, error) {
	sealed, err := c.Keys.Encrypt(n.Credential.Secret)
	if err != nil {
		return "", err
	}
	id, now := ids.CUID(), time.Now().UTC()
	_, err = c.DB.Exec(c.Context(), `INSERT INTO kubernetes_clusters (id, tenant_id, name, distro, source, context_name, api_server_url, ca_data_pem, tls_server_name,
			insecure_skip_tls_verify, credential_enc, credential_type, proxmox_connection_id, health_detail, credential_updated_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4::text::"K8sDistro", $5::text::"K8sSource", $6, $7, $8, $9, $10, $11, $12::text::"K8sCredentialType", $13, $14, $15, $15, $15)`,
		id, c.Caller.Tenant, n.Name, n.Distro, n.Source, n.Credential.Context, n.Credential.Server, nullable(n.Credential.CA), nullable(n.Credential.ServerName),
		n.Credential.Insecure, sealed, n.Credential.Kind, n.Connection, n.Nodes, now)
	return id, err
}

// Replace gives a cluster another credential. Clients with the old one are no
// longer used.
func (cl *Cluster) Replace(c *api.Call, cred Credential, nodes *Nodes) error {
	sealed, err := c.Keys.Encrypt(cred.Secret)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	tag, err := c.DB.Exec(c.Context(), `UPDATE kubernetes_clusters SET api_server_url = $3, ca_data_pem = $4, tls_server_name = $5, insecure_skip_tls_verify = $6,
			credential_enc = $7, credential_type = $8::text::"K8sCredentialType", context_name = $9, credential_version = credential_version + 1,
			credential_updated_at = $10, updated_at = $10, health_detail = COALESCE($11, health_detail)
		WHERE id = $1 AND tenant_id = $2`,
		cl.ID, cl.Tenant, cred.Server, nullable(cred.CA), nullable(cred.ServerName), cred.Insecure, sealed, cred.Kind, cred.Context, now, nodes)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNoCluster
	}
	cl.Forget()
	return err
}

// Forget drops the client of a cluster that changed or is gone.
func (cl *Cluster) Forget() { cl.pool.drop(cl.ID) }

// pool keeps one client per cluster, so that calls share its connections.
type pool struct {
	mu   sync.Mutex
	open map[string]pooled
}

type pooled struct {
	version int
	client  *Client
}

func clients(k *api.Kit) *pool {
	return api.Shared(k, func() *pool { return &pool{open: map[string]pooled{}} })
}

func (p *pool) get(cl *Cluster) (*Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if have, ok := p.open[cl.ID]; ok {
		if have.version == cl.Version {
			return have.client, nil
		}
		if have.version > cl.Version {
			// This request read the row before the credential was replaced.
			return Connect(cl.Credential)
		}
		have.client.Close()
	}
	client, err := Connect(cl.Credential)
	if err != nil {
		return nil, err
	}
	for id, other := range p.open {
		if len(p.open) < 100 {
			break
		}
		other.client.Close()
		delete(p.open, id)
	}
	p.open[cl.ID] = pooled{cl.Version, client}
	return client, nil
}

func (p *pool) drop(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if have, ok := p.open[id]; ok {
		have.client.Close()
		delete(p.open, id)
	}
}

// Memo keeps what was read from a cluster, by its credential. Callers that ask
// at the same time share one read. The zero value is ready.
type Memo[T any] struct {
	mu   sync.Mutex
	kept map[string]*memo[T]
}

type memo[T any] struct {
	mu    sync.Mutex
	at    time.Time
	value T
}

// Get returns what was read less than age ago, or reads it now. An error is
// not kept.
func (m *Memo[T]) Get(cl *Cluster, age time.Duration, read func() (T, error)) (T, error) {
	key := fmt.Sprintf("%s:%d", cl.ID, cl.Version)
	m.mu.Lock()
	if m.kept == nil || len(m.kept) > 100 {
		m.kept = map[string]*memo[T]{}
	}
	e := m.kept[key]
	if e == nil {
		e = &memo[T]{}
		m.kept[key] = e
	}
	m.mu.Unlock()
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.at.IsZero() && time.Since(e.at) < age {
		return e.value, nil
	}
	v, err := read()
	if err == nil {
		e.at, e.value = time.Now(), v
	}
	return v, err
}
