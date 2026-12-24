package k8saccess

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

const (
	allowedFor   = 30 * time.Second // how long the check of a token holds
	lookEvery    = 20 * time.Second // how often an open call is checked again
	usedEvery    = time.Minute      // how often the last use of a token is stored
	auditEvery   = 10 * time.Minute // how often a refused token is recorded
	mostRefusals = 120              // of one address in refusalWindow
	refusalSpan  = time.Minute
	mostKept     = 10000
)

// relay is what serves /k8s-relay/<cluster>/..., where kubectl finds the API
// of a cluster.
type relay struct {
	*api.Kit

	mu       sync.Mutex
	allowed  map[[2]string]pass // by hash of the token, and cluster
	open     map[string]map[*call]bool
	ended    map[string]bool      // tokens taken back, by id
	refusals map[string]*window   // by address
	recorded map[string]time.Time // refused tokens in the audit log, by id
}

// pass is a token that was checked.
type pass struct {
	token       string // its id
	user, email string
	cluster     *k8s.Cluster
	as          k8s.Identity
	until       time.Time
}

type window struct {
	from time.Time
	n    int
}

// call is one request that is being answered.
type call struct {
	pass
	hash string
	ip   string
	stop context.CancelFunc
}

func relayOf(k *api.Kit) *relay {
	return api.Shared(k, func() *relay {
		return &relay{Kit: k, allowed: map[[2]string]pass{}, open: map[string]map[*call]bool{}, ended: map[string]bool{}, refusals: map[string]*window{}, recorded: map[string]time.Time{}}
	})
}

// end stops the open calls of some tokens and forgets that they were good.
func (r *relay) end(ids []string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, p := range r.allowed {
		if slices.Contains(ids, p.token) {
			delete(r.allowed, key)
		}
	}
	n := 0
	if len(r.ended) >= mostKept {
		clear(r.ended)
	}
	for _, id := range ids {
		r.ended[id] = true
		for c := range r.open[id] {
			c.stop()
			n++
		}
		delete(r.open, id)
	}
	return n
}

// refused is a refusal in the form kubectl prints.
type refused struct {
	status          int
	reason, message string
}

func (e *refused) Error() string { return e.message }

func (e *refused) write(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	isolate(w.Header())
	web.JSON(w, e.status, struct {
		Kind     string   `json:"kind"`
		Version  string   `json:"apiVersion"`
		Metadata struct{} `json:"metadata"`
		Status   string   `json:"status"`
		Message  string   `json:"message"`
		Reason   string   `json:"reason"`
		Code     int      `json:"code"`
	}{Kind: "Status", Version: "v1", Status: "Failure", Message: e.message, Reason: e.reason, Code: e.status})
}

// isolate keeps a browser that is brought to an answer from running anything in
// it. What a cluster serves would otherwise be a page of ProxCenter.
func isolate(h http.Header) {
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
}

var (
	errInvalid  = &refused{http.StatusUnauthorized, "Unauthorized", "the ProxCenter kubectl token is not valid (expired, revoked or for another cluster)"}
	errNoAnswer = &refused{http.StatusBadGateway, "BadGateway", "the cluster did not answer"}
	errCheck    = &refused{http.StatusBadGateway, "BadGateway", "ProxCenter could not check the kubectl token, try again"}

	clusterForm = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	tokenForm   = regexp.MustCompile(`^pxck_[A-Za-z0-9_-]{9,123}$`)
)

func forbid(message string) error {
	return &refused{http.StatusForbidden, "Forbidden", message}
}

// roots are what kubectl calls on an API server. Behind an address with a path,
// anything else could be another server's.
var roots = []string{"api", "apis", "version", "openapi", "healthz", "livez", "readyz"}

// target takes the path of a call apart: the cluster, and the path in its API
// as it was sent.
func target(sent string) (cluster, path string, err error) {
	cluster, path, _ = strings.Cut(strings.TrimPrefix(sent, relayPath), "/")
	if !clusterForm.MatchString(cluster) {
		return "", "", &refused{http.StatusNotFound, "NotFound", "no such cluster on this ProxCenter kubectl relay"}
	}
	parts := strings.Split(path, "/")
	for i, part := range parts {
		clear, bad := url.PathUnescape(part)
		if bad != nil || strings.Contains(clear, "/") || clear == "." || clear == ".." || clear == "" && i < len(parts)-1 || i == 0 && !slices.Contains(roots, clear) {
			return "", "", &refused{http.StatusNotFound, "NotFound", "only the Kubernetes API is served by the ProxCenter kubectl relay"}
		}
	}
	return cluster, "/" + path, nil
}

// secure reports whether the caller used HTTPS, here or in front of a reverse
// proxy.
func secure(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	first, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	switch strings.ToLower(strings.TrimSpace(first)) {
	case "https":
		return true
	case "http":
		return false
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Ssl")), "on")
}

func (r *relay) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	q = audit.Attach(q)
	if err := r.serve(w, q); err != nil {
		var no *refused
		if !errors.As(err, &no) {
			r.Log.Error("cannot check a kubectl token", "error", err)
			no = errCheck
		}
		no.write(w)
	}
}

func (r *relay) serve(w http.ResponseWriter, q *http.Request) error {
	if !secure(q) {
		return forbid("the ProxCenter kubectl relay is served over HTTPS only")
	}
	cluster, path, err := target(q.URL.EscapedPath())
	if err != nil {
		return err
	}
	kind, token, _ := strings.Cut(q.Header.Get("Authorization"), " ")
	if token = strings.TrimSpace(token); kind != "Bearer" || !strings.HasPrefix(token, tokenStart) {
		return &refused{http.StatusUnauthorized, "Unauthorized", "a ProxCenter kubectl token (pxck_) is required"}
	}
	ip := r.Audit.ClientIP(q)
	if ip == "" {
		ip, _, _ = net.SplitHostPort(q.RemoteAddr)
	}
	c := &call{ip: ip, hash: hashToken(r.Kit, token)}
	if c.pass, err = r.admit(q.Context(), token, c.hash, cluster, ip); err != nil {
		return err
	}
	client, err := c.cluster.Client()
	if err != nil {
		return errNoAnswer
	}
	if client, err = client.As(c.as); err != nil {
		return err
	}
	ctx, stop := context.WithCancel(q.Context())
	defer stop()
	c.stop = stop
	done, ok := r.begin(c)
	if !ok {
		return errInvalid // taken back a moment ago
	}
	defer done()

	what := describe(q, path)
	r.count(ctx, c, q.UserAgent())
	if what.changes {
		if err := r.recordChange(ctx, c, q.Method, what); err != nil {
			return err
		}
	}
	go r.watch(ctx, c, what)
	client.Proxy(w, q.WithContext(ctx), path, relayed, errNoAnswer.write)
	return nil
}

// begin counts a call as open, so that end can stop it. It is refused when
// the token was taken back since it was checked.
func (r *relay) begin(c *call) (done func(), ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, still := r.allowed[[2]string{c.hash, c.cluster.ID}]; !still {
		return nil, false
	}
	if r.open[c.token] == nil {
		r.open[c.token] = map[*call]bool{}
	}
	r.open[c.token][c] = true
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.open[c.token], c)
		if len(r.open[c.token]) == 0 {
			delete(r.open, c.token)
		}
	}, true
}

// admit checks a token, or finds that it was checked a moment ago.
func (r *relay) admit(ctx context.Context, token, hash, cluster, ip string) (pass, error) {
	key := [2]string{hash, cluster}
	r.mu.Lock()
	p, known := r.allowed[key]
	w := r.refusals[addressKey(ip)]
	many := w != nil && time.Since(w.from) < refusalSpan && w.n >= mostRefusals
	r.mu.Unlock()
	if known && p.until.After(time.Now()) {
		return p, nil
	}
	// One that was good before is always checked, so that people who share an
	// address keep their kubectl while someone there tries tokens.
	if many && !known {
		return pass{}, &refused{http.StatusTooManyRequests, "TooManyRequests", "too many refused kubectl tokens from this address, try again in a minute"}
	}
	p, err := pass{}, error(errInvalid)
	if tokenForm.MatchString(token) {
		p, err = r.check(ctx, hash, cluster, ip)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err == nil && r.ended[p.token] {
		p, err = pass{}, errInvalid // while it was checked
	}
	var no *refused
	switch {
	case err == nil:
		if len(r.allowed) >= mostKept {
			clear(r.allowed)
		}
		r.allowed[key] = p
	case errors.As(err, &no) && no.status < 500:
		delete(r.allowed, key)
		if w := r.refusals[addressKey(ip)]; w != nil && time.Since(w.from) < refusalSpan {
			w.n++
			break
		}
		if len(r.refusals) >= mostKept {
			clear(r.refusals)
		}
		r.refusals[addressKey(ip)] = &window{time.Now(), 1}
	}
	return p, err
}

// addressKey is what an address counts under. Whoever has one address of
// version 6 has a whole /64.
func addressKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, _ := a.WithZone("").Prefix(64) // 64 bits always fit
	return p.String()
}

// check reads who a token belongs to and what they may do now.
func (r *relay) check(ctx context.Context, hash, cluster, ip string) (pass, error) {
	var (
		id, tenant, of, user, email   string
		ends                          time.Time
		revoked, used                 *time.Time
		lastIP                        *string
		enabled, robot, factor, alive bool
	)
	err := r.DB.QueryRow(ctx, `SELECT t.id, t.tenant_id, t.cluster_id, t.user_id, t.expires_at, t.revoked_at, t.last_used_at, t.last_ip, u.email, u.enabled, u.service_account, u.totp_enabled,
			coalesce((SELECT enabled FROM tenants WHERE id = t.tenant_id), false)
		FROM k8s_relay_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = $1`, hash).
		Scan(&id, &tenant, &of, &user, &ends, &revoked, &used, &lastIP, &email, &enabled, &robot, &factor, &alive)
	if errors.Is(err, pgx.ErrNoRows) {
		return pass{}, errInvalid
	}
	if err != nil {
		return pass{}, err
	}
	why := ""
	switch {
	case of != cluster:
		why = "another_cluster"
	case revoked != nil:
		why = "revoked"
	case !ends.After(time.Now()):
		why = "expired"
	case !enabled || robot || !factor:
		why = "account"
	case !alive:
		why = "tenant"
	}
	if why != "" {
		r.recordRefusal(ctx, id, tenant, user, email, cluster, ip, why)
		return pass{}, errInvalid
	}
	cl, err := k8s.Find(ctx, r.Kit, tenant, cluster)
	if errors.Is(err, k8s.ErrNoCluster) {
		return pass{}, errInvalid
	}
	if err != nil {
		return pass{}, err
	}
	if !cl.Relay {
		return pass{}, forbid("the kubectl relay is turned off for this cluster in ProxCenter")
	}
	grants, _, err := forKubectl(ctx, r.Kit, user, tenant, cluster)
	if err != nil {
		return pass{}, err
	}
	as, err := grants.identity(user, email)
	switch {
	case errors.Is(err, ErrNoRights):
		return pass{}, forbid("your ProxCenter rights give no access to this cluster")
	case errors.Is(err, ErrTooMany):
		return pass{}, forbid("your ProxCenter rights cover too many namespaces for the kubectl relay")
	case err != nil:
		return pass{}, forbid("a namespace of your ProxCenter rights cannot be carried by the kubectl relay")
	}
	if err := bind(ctx, r.Kit, cl, grants); err != nil {
		return pass{}, &refused{http.StatusBadGateway, "BadGateway", "ProxCenter could not prepare your access in the cluster, try again"}
	}
	if used == nil || time.Since(*used) >= usedEvery || lastIP == nil || *lastIP != ip {
		if _, err := r.DB.Exec(ctx, `UPDATE k8s_relay_tokens SET last_used_at = $2, last_ip = left($3, 64) WHERE id = $1`, id, now(), ip); err != nil {
			return pass{}, err
		}
	}
	until := time.Now().Add(allowedFor)
	if ends.Before(until) {
		until = ends
	}
	return pass{id, user, email, cl, as, until}, nil
}

// recordRefusal writes a row about a token that is no longer good, because
// someone may have stolen it. A token nobody knows tells nothing.
func (r *relay) recordRefusal(ctx context.Context, id, tenant, user, email, cluster, ip, why string) {
	r.mu.Lock()
	again := time.Since(r.recorded[id]) < auditEvery
	if !again {
		if len(r.recorded) >= mostKept {
			clear(r.recorded)
		}
		r.recorded[id] = time.Now()
	}
	r.mu.Unlock()
	if again {
		return
	}
	if _, err := r.Audit.Record(ctx, audit.Entry{
		Action: "kubectl.refused", Category: "k8s", ResourceType: "k8s_cluster", ResourceID: cluster, Status: audit.Failure,
		Details: map[string]any{"tokenId": id, "reason": why}, UserID: user, Email: email, Tenant: tenant, IP: ip,
	}); err != nil {
		r.Log.Error("cannot record a refused kubectl token", "error", err)
	}
}

// recordChange writes a row before a call that changes something, and refuses the
// call when it cannot.
func (r *relay) recordChange(ctx context.Context, c *call, method string, what described) error {
	_, err := r.Audit.Record(ctx, audit.Entry{
		Action: "kubectl." + what.verb(method), Category: "k8s", ResourceType: "k8s_cluster", ResourceID: c.cluster.ID, ResourceName: c.cluster.Row.Name,
		Details: map[string]any{"resource": what.resource, "namespace": what.namespace, "name": what.name}, UserID: c.user, Email: c.email, Tenant: c.cluster.Tenant, IP: c.ip,
	})
	return err
}

// count adds a call to its session. It is only for the page about sessions.
func (r *relay) count(ctx context.Context, c *call, agent string) {
	if _, err := r.DB.Exec(ctx, `UPDATE k8s_relay_tokens SET calls = calls + 1, last_call_at = $2, client = coalesce(NULLIF($3, ''), client) WHERE id = $1`, c.token, now(), clientLabel(agent)); err != nil {
		r.Log.Warn("cannot count a kubectl call", "error", err)
	}
}

var product = regexp.MustCompile(`^([A-Za-z][\w.-]{0,40})/v?(\d[\w.+-]{0,30})`)

// clientLabel makes "kubectl 1.37.4" of "kubectl/v1.37.4 (linux/amd64) ...".
func clientLabel(agent string) string {
	agent = strings.ToValidUTF8(strings.ReplaceAll(agent, "\x00", ""), "")
	if m := product.FindStringSubmatch(strings.TrimSpace(agent)); m != nil {
		return m[1] + " " + m[2]
	}
	first := strings.Fields(agent)
	if len(first) == 0 {
		return ""
	}
	return k8s.Cut(first[0], 40)
}

// described is what a call is about.
type described struct {
	kind                      string // of a call that stays open, or empty
	resource, namespace, name string
	changes                   bool
}

func (d described) verb(method string) string {
	if d.kind != "" {
		return d.kind
	}
	return map[string]string{http.MethodPost: "create", http.MethodPut: "update", http.MethodPatch: "patch", http.MethodDelete: "delete"}[method]
}

// describe reads the path of a call: /api/v1/... or /apis/<group>/<version>/...,
// then maybe namespaces/<name>, then a resource, a name and a subresource.
func describe(r *http.Request, path string) described {
	var d described
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := range parts {
		parts[i], _ = url.PathUnescape(parts[i]) // target has read it
		parts[i] = k8s.Cut(strings.ToValidUTF8(strings.ReplaceAll(parts[i], "\x00", ""), ""), 253)
	}
	skip := map[string]int{"api": 2, "apis": 3}[parts[0]]
	if skip == 0 || len(parts) <= skip {
		return d
	}
	q := r.URL.Query()
	parts = parts[skip:]
	on := func(key string) bool { v := q.Get(key); return q.Has(key) && v != "false" && v != "0" }
	if parts[0] == "watch" {
		d.kind, parts = "watch", parts[1:]
	}
	if len(parts) > 2 && parts[0] == "namespaces" && parts[2] != "status" && parts[2] != "finalize" {
		d.namespace, parts = parts[1], parts[2:]
	}
	sub := ""
	for i, to := range []*string{&d.resource, &d.name, &sub} {
		if i < len(parts) {
			*to = parts[i]
		}
	}
	upgrade := r.Header.Get("Upgrade") != ""
	reads := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case d.resource == "pods" && (sub == "exec" || sub == "attach" || sub == "portforward"):
		d.kind, d.changes = sub, true
		return d
	case sub == "proxy" && upgrade:
		d.kind = "stream"
	case sub == "log" && on("follow"):
		d.kind = "logs"
	case reads && on("watch"):
		d.kind = "watch"
	}
	// A review only asks a question. A dry run changes nothing either.
	d.changes = !reads && !strings.HasSuffix(d.resource, "reviews") && q.Get("dryRun") != "All"
	return d
}

// answerHeaders are what kubectl gets of the headers of an answer. A cluster
// could set the others for all of ProxCenter, such as a cookie.
var answerHeaders = []string{
	"Content-Type", "Content-Length", "Content-Encoding", "Content-Disposition", "Cache-Control", "Date", "Etag",
	"Last-Modified", "Expires", "Vary", "Warning", "Retry-After", "Location", "Www-Authenticate", "Audit-Id",
	"X-Kubernetes-Pf-Flowschema-Uid", "X-Kubernetes-Pf-Prioritylevel-Uid",
}

func relayed(res *http.Response) error {
	if res.StatusCode == http.StatusSwitchingProtocols {
		res.Header.Del("Set-Cookie")
		return nil
	}
	for name := range res.Header {
		if !slices.Contains(answerHeaders, name) {
			delete(res.Header, name)
		}
	}
	isolate(res.Header)
	return nil
}

// watch looks after a call while it goes on. It shows one that stays open in
// the page about sessions, and ends it when its user may no longer have it.
func (r *relay) watch(ctx context.Context, c *call, what described) {
	id := ids.UUID()
	if what.kind != "" {
		_, err := r.DB.Exec(ctx, `INSERT INTO k8s_relay_streams (id, instance, token_id, tenant_id, cluster_id, user_id, username, kind, resource, namespace, name, client_ip, started_at, last_seen)
			VALUES ($1, 'proxcenter', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12)`,
			id, c.token, c.cluster.Tenant, c.cluster.ID, c.user, c.as.User, what.kind, what.resource, what.namespace, what.name, c.ip, now())
		if err != nil && ctx.Err() == nil {
			r.Log.Warn("cannot show an open kubectl call", "error", err)
		}
		defer func() {
			after, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			_, _ = r.DB.Exec(after, `DELETE FROM k8s_relay_streams WHERE id = $1`, id) // purge finds what is left
		}()
	}
	tick := time.NewTicker(lookEvery)
	defer tick.Stop()
	for failures := 0; ; {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		p, err := r.check(ctx, c.hash, c.cluster.ID, c.ip)
		var no *refused
		switch {
		case err == nil && p.as.User == c.as.User && slices.Equal(p.as.Groups, c.as.Groups):
			failures = 0
		case err == nil, errors.As(err, &no) && no.status < 500:
			c.stop() // the rights changed: the client starts again with those of now
			return
		default:
			if failures++; failures == 3 {
				c.stop()
				return
			}
		}
		if what.kind != "" {
			if _, err := r.DB.Exec(ctx, `UPDATE k8s_relay_streams SET last_seen = $2 WHERE id = $1`, id, now()); err != nil && ctx.Err() == nil {
				r.Log.Warn("cannot show an open kubectl call", "error", err)
			}
		}
	}
}
