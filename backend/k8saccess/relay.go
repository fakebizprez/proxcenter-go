package k8saccess

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	relayPath  = "/k8s-relay/"
	relayLabel = "proxcenter.io/kubectl-relay"
	tokenStart = "pxck_"

	// boundFor is how long a binding is not looked at again.
	boundFor = 10 * time.Minute
)

func relayBinding(role string) string { return prefix + "kubectl-relay:" + role }

// relayGrant is the binding that gives a group of the relay its role. It does
// nothing while the relay names nobody as a member of the group.
func relayGrant(ns, role string) k8s.Object {
	group := clusterGroups[role]
	if ns != "" {
		group = namespaceGroup(ns, role)
	}
	return binding(relayBinding(role), ns, map[string]string{managedBy: "proxcenter", relayLabel: "true"}, role,
		k8s.Object{"apiGroup": "rbac.authorization.k8s.io", "kind": "Group", "name": group})
}

// ensure writes a binding of the relay, or puts it back when it differs. It
// reports false when the namespace does not exist.
func ensure(ctx context.Context, cl *k8s.Client, ns, role string) (bool, error) {
	at, want := k8s.Path(bindings(ns), relayBinding(role)), relayGrant(ns, role)
	have, err := cl.Get(ctx, at)
	if err == nil {
		s, group := k8s.Items(have, "subjects"), k8s.Text(want["subjects"].([]any)[0], "name")
		if k8s.Text(have, "metadata", "labels", relayLabel) == "true" && k8s.Text(have, "roleRef", "kind") == "ClusterRole" && k8s.Text(have, "roleRef", "name") == role &&
			len(s) == 1 && k8s.Text(s[0], "kind") == "Group" && k8s.Text(s[0], "name") == group {
			return true, nil
		}
		err = cl.Delete(ctx, at) // the role of a binding cannot change
	}
	if gone(err) != nil {
		return false, err
	}
	_, err = cl.Send(ctx, http.MethodPost, bindings(ns), want, "")
	switch k8s.Code(err) {
	case k8s.Conflict: // another server just wrote the same
		return true, nil
	case k8s.NotFound:
		return false, nil
	}
	return err == nil, err
}

// bound remembers which bindings are there, by cluster.
type bound struct {
	mu    sync.Mutex
	until map[string]map[[2]string]time.Time // by namespace and role
}

func boundIn(k *api.Kit) *bound {
	return api.Shared(k, func() *bound { return &bound{until: map[string]map[[2]string]time.Time{}} })
}

func (b *bound) fresh(cluster string, key [2]string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.until[cluster][key].After(time.Now())
}

func (b *bound) keep(cluster string, key [2]string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.until[cluster] == nil {
		b.until[cluster] = map[[2]string]time.Time{}
	}
	b.until[cluster][key] = time.Now().Add(boundFor)
}

func (b *bound) forget(cluster string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.until, cluster)
}

// bind makes sure that the groups of some grants have their roles.
func bind(ctx context.Context, k *api.Kit, cl *k8s.Cluster, g Grants) error {
	b := boundIn(k)
	client, err := cl.Client()
	if err != nil {
		return err
	}
	for ns, role := range g.roles() {
		key := [2]string{ns, role}
		if b.fresh(cl.ID, key) {
			continue
		}
		there, err := ensure(ctx, client, ns, role)
		if err != nil {
			return err
		}
		if there {
			b.keep(cl.ID, key)
		}
	}
	return nil
}

// Reasons why the relay cannot be turned on, with the codes of the answer.
const (
	mayNotImpersonate = "impersonate_forbidden"
	unreachable       = "unreachable"
)

// turnOn checks that ProxCenter may act as others in a cluster, writes the two
// bindings for the whole of it, and turns the relay on. why is empty when it
// is on.
func turnOn(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (why string, err error) {
	reason := func(err error) string {
		if k8s.Code(err) == k8s.Forbidden {
			return mayNotImpersonate
		}
		return unreachable
	}
	client, err := cl.Client()
	if err != nil {
		return unreachable, nil
	}
	for _, resource := range []string{"users", "groups"} {
		answer, err := client.Send(ctx, http.MethodPost, "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews", k8s.Object{
			"apiVersion": "authorization.k8s.io/v1", "kind": "SelfSubjectAccessReview",
			"spec": k8s.Object{"resourceAttributes": k8s.Object{"verb": "impersonate", "group": "", "resource": resource}},
		}, "")
		if err != nil {
			return reason(err), nil
		}
		if !k8s.True(answer, "status", "allowed") {
			return mayNotImpersonate, nil
		}
	}
	for _, role := range []string{clusterAdmin, view} {
		if _, err := ensure(ctx, client, "", role); err != nil {
			return reason(err), nil
		}
	}
	boundIn(k).forget(cl.ID)
	return "", setRelay(ctx, k, cl.ID, true)
}

func setRelay(ctx context.Context, k *api.Kit, cluster string, on bool) error {
	_, err := k.DB.Exec(ctx, `UPDATE kubernetes_clusters SET relay_enabled = $2, updated_at = $3 WHERE id = $1`, cluster, on, now())
	return err
}

// turnOff turns the relay off first, then takes back every token and deletes
// the bindings. removed is nil when the cluster could not be told. The bindings
// give nothing while the relay is off.
func turnOff(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (revoked int, removed *int, err error) {
	if err := setRelay(ctx, k, cl.ID, false); err != nil {
		return 0, nil, err
	}
	revoked, _, err = revokeTokens(ctx, k, tokens{cluster: cl.ID}, "kubectl relay turned off", "")
	if err != nil {
		return 0, nil, err
	}
	removed, err = unbind(ctx, k, cl)
	return revoked, removed, err
}

// unbind deletes the bindings of the relay. They stay while the same cluster is
// registered once more with the relay on.
func unbind(ctx context.Context, k *api.Kit, cl *k8s.Cluster) (*int, error) {
	boundIn(k).forget(cl.ID)
	n := 0
	var used bool
	if err := k.DB.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM kubernetes_clusters WHERE id <> $1 AND relay_enabled AND (api_server_url = $2 OR cluster_uid = $3))`,
		cl.ID, cl.Server, cl.UID).Scan(&used); err != nil {
		return nil, err
	}
	if used {
		return &n, nil
	}
	client, err := cl.Client()
	if err != nil {
		return nil, nil
	}
	found, err := allBindings(ctx, client, relayLabel+"=true,"+managedBy+"=proxcenter")
	if err != nil {
		return nil, nil
	}
	for _, b := range found {
		if gone(client.Delete(ctx, k8s.Path(bindings(k8s.Namespace(b)), k8s.Name(b)))) != nil {
			return nil, nil
		}
		n++
	}
	return &n, nil
}

// Leftovers is what stays behind when a cluster leaves ProxCenter, with the
// commands that remove it.
type Leftovers struct {
	Items           []string `json:"items"`
	Commands        []string `json:"commands"`
	ClusterCommands []string `json:"clusterCommands,omitempty"`
}

// Leave takes back the kubectl tokens of a cluster that leaves ProxCenter. When
// it goes on running, the bindings of the relay go too, and what could not be
// deleted is returned.
func Leave(ctx context.Context, k *api.Kit, cl *k8s.Cluster, running bool) (*Leftovers, error) {
	if _, _, err := revokeTokens(ctx, k, tokens{cluster: cl.ID}, "cluster removed", ""); err != nil {
		return nil, err
	}
	if !running {
		return nil, nil
	}
	if removed, err := unbind(ctx, k, cl); err != nil || removed != nil {
		return nil, err
	}
	return &Leftovers{
		Items:           []string{"relay_bindings"},
		ClusterCommands: []string{"kubectl delete clusterrolebinding,rolebinding --all-namespaces -l " + relayLabel + "=true"},
	}, nil
}

// hashToken is how a token is stored. The text in front keeps it apart from the
// hash of an API token.
func hashToken(k *api.Kit, token string) string {
	mac := hmac.New(sha256.New, []byte(k.Keys.Pepper()))
	mac.Write([]byte("k8s-relay-token:" + token))
	return hex.EncodeToString(mac.Sum(nil))
}

// tokens picks tokens of the relay. Empty fields pick all.
type tokens struct {
	id, cluster, tenant, user string
}

// revokeTokens takes back the tokens that are still good, and ends the calls
// they have open here. Another server of ProxCenter ends its own within seconds.
func revokeTokens(ctx context.Context, k *api.Kit, w tokens, reason, by string) (revoked, ended int, err error) {
	rows, err := k.DB.Query(ctx, `UPDATE k8s_relay_tokens SET revoked_at = $5, revoked_reason = $6, revoked_by = NULLIF($7, '')
		WHERE ($1 = '' OR id = $1) AND ($2 = '' OR cluster_id = $2) AND ($3 = '' OR tenant_id = $3) AND ($4 = '' OR user_id = $4) AND revoked_at IS NULL AND expires_at > $5
		RETURNING id`, w.id, w.cluster, w.tenant, w.user, now(), reason, by)
	if err != nil {
		return 0, 0, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return 0, 0, err
	}
	return len(found), relayOf(k).end(found), nil
}

// newToken gives a user a token for the relay of a cluster. The one from before
// stops working.
func newToken(ctx context.Context, k *api.Kit, cl *k8s.Cluster, user, email string) (secret, start string, ends time.Time, err error) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	secret = tokenStart + base64.RawURLEncoding.EncodeToString(b)
	start = secret[:len(tokenStart)+8]
	id, at := ids.CUID(), now()
	ends = at.Add(time.Duration(cl.RelayHours) * time.Hour)
	var old []string
	err = pgx.BeginFunc(ctx, k.DB, func(tx pgx.Tx) error {
		// One at a time, so that two requests do not leave two tokens.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, user); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `UPDATE k8s_relay_tokens SET revoked_at = $3, revoked_reason = 'replaced by a new token', revoked_by = NULL
			WHERE cluster_id = $1 AND user_id = $2 AND revoked_at IS NULL AND expires_at > $3 RETURNING id`, cl.ID, user, at)
		if err != nil {
			return err
		}
		if old, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO k8s_relay_tokens (id, tenant_id, cluster_id, user_id, user_email, token_hash, prefix, issued_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`, id, cl.Tenant, cl.ID, user, email, hashToken(k, secret), start, at, ends)
		return err
	})
	if err != nil {
		return "", "", ends, err
	}
	relayOf(k).end(old)
	return secret, start, ends, nil
}

// publicOrigin is the https address people reach ProxCenter at, or "". kubectl
// sends no token to any other.
func publicOrigin(k *api.Kit) string {
	u, err := url.Parse(k.Getenv("APP_URL"))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return ""
	}
	return "https://" + strings.ToLower(strings.TrimSuffix(u.Host, ":443"))
}

// relayConfig is the kubeconfig for a token of the relay.
func relayConfig(ctx context.Context, k *api.Kit, origin string, cl *k8s.Cluster, token string) (string, error) {
	ca, err := ownCertificate(ctx, k)
	return k8s.Credential{Server: origin + relayPath + cl.ID, CA: ca, Kind: k8s.Token, Secret: token, Context: "proxcenter-" + cl.Row.Name}.Kubeconfig(), err
}

// ownCertificate is the certificate ProxCenter made for itself, when it serves
// HTTPS with it. kubectl must be told to trust it.
func ownCertificate(ctx context.Context, k *api.Kit) (string, error) {
	stored, _, err := settings.Get(ctx, k.DB, "tls", "default")
	if err != nil {
		return "", err
	}
	if stored == nil && k.Getenv("TLS_ENABLED") != "true" || stored != nil && !k8s.True(stored, "enabled") {
		return "", nil
	}
	var source, pem string
	err = k.DB.QueryRow(ctx, `SELECT source, cert_pem FROM tls_certificates WHERE is_active LIMIT 1`).Scan(&source, &pem)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil || source != "self_signed" {
		return "", err
	}
	return pem, nil
}

// heldToken is a token in an answer.
type heldToken struct {
	ID       string    `json:"id"`
	User     string    `json:"userId"`
	Email    string    `json:"userEmail"`
	Prefix   string    `json:"prefix"`
	Issued   web.Time  `json:"issuedAt"`
	Ends     web.Time  `json:"expiresAt"`
	LastUsed *web.Time `json:"lastUsedAt"`
	LastIP   *string   `json:"lastIp"`
}

// liveTokens returns the tokens of a cluster that are still good, the newest
// first.
func liveTokens(ctx context.Context, k *api.Kit, cluster, user string) ([]heldToken, error) {
	rows, err := k.DB.Query(ctx, `SELECT id, user_id, user_email, prefix, issued_at, expires_at, last_used_at, last_ip FROM k8s_relay_tokens
		WHERE cluster_id = $1 AND ($2 = '' OR user_id = $2) AND revoked_at IS NULL AND expires_at > $3 ORDER BY issued_at DESC, id`, cluster, user, now())
	if err != nil {
		return nil, err
	}
	found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[heldToken])
	return append([]heldToken{}, found...), err
}

// stream is a call of a session that is open now.
type stream struct {
	ID        string   `json:"id"`
	Kind      string   `json:"kind"`
	Resource  string   `json:"resource"`
	Namespace string   `json:"namespace"`
	Name      string   `json:"name"`
	IP        string   `json:"clientIp"`
	Started   web.Time `json:"startedAt"`
}

// relaySession is a token as the administrators of a cluster see it.
type relaySession struct {
	ID       string    `json:"id"`
	User     string    `json:"userId"`
	Email    string    `json:"userEmail"`
	Prefix   string    `json:"prefix"`
	State    string    `json:"state"`
	Issued   web.Time  `json:"issuedAt"`
	Ends     web.Time  `json:"expiresAt"`
	Revoked  *web.Time `json:"revokedAt"`
	By       *string   `json:"revokedBy"`
	Reason   *string   `json:"revokedReason"`
	LastUsed *web.Time `json:"lastUsedAt"`
	LastIP   *string   `json:"lastIp"`
	Client   *string   `json:"client"`
	Calls    int       `json:"calls"`
	LastCall *web.Time `json:"lastCallAt"`
	Streams  []stream  `json:"streams"`
}

// silent is how long a stream may go without a sign of life. Its server is gone
// after that.
const silent = 90 * time.Second

func relaySessions(ctx context.Context, k *api.Kit, cluster string, past bool, page, size int) (total int, out []relaySession, err error) {
	at := now()
	const where = ` FROM k8s_relay_tokens WHERE cluster_id = $1 AND (revoked_at IS NOT NULL OR expires_at <= $2) = $3`
	if err := k.DB.QueryRow(ctx, `SELECT count(*)`+where, cluster, at, past).Scan(&total); err != nil {
		return 0, nil, err
	}
	rows, err := k.DB.Query(ctx, `SELECT id, user_id, user_email, prefix, CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at <= $2 THEN 'expired' ELSE 'active' END,
			issued_at, expires_at, revoked_at, revoked_by, revoked_reason, last_used_at, last_ip, NULLIF(client, ''), calls, last_call_at`+where+`
		ORDER BY issued_at DESC, id LIMIT $4 OFFSET $5`, cluster, at, past, size, int64(page)*int64(size))
	if err != nil {
		return 0, nil, err
	}
	out = []relaySession{}
	for rows.Next() {
		s := relaySession{Streams: []stream{}}
		if err := rows.Scan(&s.ID, &s.User, &s.Email, &s.Prefix, &s.State, &s.Issued, &s.Ends, &s.Revoked, &s.By, &s.Reason, &s.LastUsed, &s.LastIP, &s.Client, &s.Calls, &s.LastCall); err != nil {
			rows.Close()
			return 0, nil, err
		}
		out = append(out, s)
	}
	if err := rows.Err(); err != nil || past {
		return total, out, err
	}
	rows, err = k.DB.Query(ctx, `SELECT token_id, id, kind, resource, namespace, name, client_ip, started_at FROM k8s_relay_streams
		WHERE cluster_id = $1 AND last_seen > $2 ORDER BY started_at, id`, cluster, at.Add(-silent))
	if err != nil {
		return 0, nil, err
	}
	var token string
	var s stream
	_, err = pgx.ForEachRow(rows, []any{&token, &s.ID, &s.Kind, &s.Resource, &s.Namespace, &s.Name, &s.IP, &s.Started}, func() error {
		if i := slices.IndexFunc(out, func(o relaySession) bool { return o.ID == token }); i >= 0 {
			out[i].Streams = append(out[i].Streams, s)
		}
		return nil
	})
	return total, out, err
}

// purge deletes the sessions that ended longer ago than their cluster keeps
// them, and the streams of servers that are gone.
func purge(ctx context.Context, k *api.Kit) error {
	tag, err := k.DB.Exec(ctx, `DELETE FROM k8s_relay_tokens t USING kubernetes_clusters c WHERE c.id = t.cluster_id
		AND LEAST(t.expires_at, t.revoked_at) < $1::timestamp - greatest(1, c.relay_retention_days) * interval '1 day'`, now())
	if err != nil {
		return err
	}
	if n := tag.RowsAffected(); n > 0 {
		k.Log.Info("removed ended sessions of the kubectl relay", "sessions", n)
	}
	_, err = k.DB.Exec(ctx, `DELETE FROM k8s_relay_streams WHERE last_seen < $1`, now().Add(-time.Hour))
	return err
}
