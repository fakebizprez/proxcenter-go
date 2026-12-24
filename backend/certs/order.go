package certs

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/acme"

	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/certs/dns"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const (
	requestTime   = time.Minute      // for one request to the authority
	pendingTime   = 5 * time.Minute  // for its checks, and for the certificate
	challengeTime = 30 * time.Minute // for an answer nobody took back
	probeTime     = 10 * time.Second
)

// orderer is how an order reaches the world outside.
type orderer struct {
	authority *http.Client // through the proxy of the environment
	direct    *http.Client // name servers, and this server from outside
	names     dns.Resolver
}

func (m *Manager) newOrderer() orderer {
	pool, err := roots(m.kit.Getenv)
	if err != nil {
		m.kit.Log.Error("cannot read NODE_EXTRA_CA_CERTS", "error", err)
	}
	client := func(proxy func(*http.Request) (*url.URL, error)) *http.Client {
		return &http.Client{Timeout: requestTime, Transport: &http.Transport{Proxy: proxy, TLSClientConfig: &tls.Config{RootCAs: pool}, ForceAttemptHTTP2: true, IdleConnTimeout: requestTime}}
	}
	return orderer{authority: client(signin.EnvironmentProxy(m.kit.Getenv)), direct: client(nil)}
}

// runOrder orders a certificate, stores it and shows it. Its progress is in
// the settings and its result in the audit log. ctx ends when this server may
// no longer do it.
func (m *Manager) runOrder(ctx context.Context, trigger string) {
	// The end of an order is written down whatever ended it.
	after := context.WithoutCancel(ctx)
	c, err := m.load(after, m.kit.DB)
	if err != nil {
		m.kit.Log.Error("cannot order a certificate", "error", err)
		return
	}
	started := stamp(time.Now())
	step := func(name string) error {
		_, err := m.change(after, func(now *config) error {
			now.Order.Status, now.Order.Step, now.Order.Started, now.Order.Finished, now.Order.Message = "pending", name, started, nil, nil
			return nil
		})
		return err
	}
	details := map[string]any{"trigger": trigger, "directoryUrl": c.ACME.Directory, "challenge": c.ACME.Challenge, "dnsProvider": c.usedProvider()}
	row := audit.Entry{Action: "tls.issue", Category: "security", ResourceType: "tls_certificate", ResourceName: strings.Join(c.ACME.Domains, ", "), Details: details}

	saved, err := m.issue(ctx, c, step)
	if err == nil {
		err = m.apply(after)
	}
	if err != nil {
		if cause := context.Cause(ctx); cause != nil {
			err = cause
		}
		message := cut(reason(err), 2000)
		m.kit.Log.Error("cannot get a certificate", "error", message)
		row.Status, row.Error = audit.Failure, message
		_, err = m.change(after, func(now *config) error {
			at := time.Now()
			now.Order.Status, now.Order.Step, now.Order.Started, now.Order.Finished, now.Order.Message = "error", "", started, stamp(at), &message
			now.fails(at, message)
			return nil
		})
	} else {
		row.ResourceID, row.ResourceName = saved.ID, saved.Name
		details["sanNames"], details["notAfter"], details["fingerprint"] = saved.Names, saved.Until, saved.Fingerprint
		_, err = m.change(after, func(now *config) error {
			now.orderState = orderState{}
			now.Order.Status, now.Order.Step, now.Order.Started, now.Order.Finished = "ok", "done", started, stamp(time.Now())
			return nil
		})
	}
	if err != nil {
		m.kit.Log.Error("cannot store the result of an order", "error", err)
	}
	if _, err := m.kit.Audit.Record(after, row); err != nil {
		m.kit.Log.Error("cannot write the audit row of an order", "error", err)
	}
}

// fails counts a failure. Let's Encrypt stops answering after five in an hour.
func (c *config) fails(at time.Time, message string) {
	c.Failures++
	c.Next = stamp(at.Add(min(time.Hour, 5*time.Minute<<min(c.Failures-1, 10))))
	c.LastError = &struct {
		At      string `json:"at"`
		Message string `json:"message"`
	}{*stamp(at), message}
}

func (c config) usedProvider() any {
	if c.ACME.Challenge != "dns-01" || c.ACME.DNS.Provider == nil {
		return nil
	}
	return *c.ACME.DNS.Provider
}

// issue gets a certificate and stores it as the active one.
func (m *Manager) issue(ctx context.Context, c config, step func(string) error) (*summary, error) {
	if err := step("preflight"); err != nil {
		return nil, err
	}
	if len(c.ACME.Domains) == 0 {
		return nil, errors.New("no domain configured for the ACME order")
	}
	var p proof
	var wrong []failure
	if c.ACME.Challenge == "dns-01" {
		zone, err := m.zone(c)
		p, wrong = byDNS{zone}, checkZone(ctx, zone, err, c.ACME.Domains)
	} else {
		p, wrong = byHTTP{m}, m.probe(ctx, c.ACME.Domains)
	}
	if len(wrong) > 0 {
		all := make([]string, len(wrong))
		for i, f := range wrong {
			all[i] = f.Domain + ": " + f.Reason
		}
		return nil, errors.New(strings.Join(all, " | "))
	}
	if err := step("order"); err != nil {
		return nil, err
	}
	got, err := m.buy(ctx, c, p)
	if err != nil {
		return nil, err
	}
	var saved *summary
	err = pgx.BeginFunc(ctx, m.kit.DB, func(tx pgx.Tx) error {
		// Another server may have taken over while the authority took its time.
		if err := m.stillHeld(ctx, tx); err != nil {
			return err
		}
		saved, err = m.save(ctx, tx, "acme", got)
		return err
	})
	return saved, err
}

// failure is what is wrong with one name.
type failure struct {
	Domain string `json:"domain"`
	Reason string `json:"reason"`
}

// zone opens the name server of the settings.
func (m *Manager) zone(c config) (*dns.Zone, error) {
	credentials, err := c.open(m.kit.Keys)
	if err != nil {
		return nil, err
	}
	z, err := dns.Open(c.ACME.DNS.provider(), credentials, m.order.direct)
	if err != nil {
		return nil, err
	}
	z.Delay, z.Public = time.Duration(c.ACME.DNS.Delay)*time.Second, m.order.names
	z.Log = func(message string) { m.kit.Log.Info(message) }
	return z, nil
}

// checkZone proves without a change that the zone of every name can be managed.
// problem is why there is no name server.
func checkZone(ctx context.Context, z *dns.Zone, problem error, domains []string) []failure {
	out := []failure{}
	for _, domain := range domains {
		err := problem
		if err == nil {
			err = z.Check(ctx, domain)
		}
		if err != nil {
			out = append(out, failure{domain, err.Error()})
		}
	}
	return out
}

// probe asks for an answer of its own the way the authority will. A name that
// leads elsewhere costs nothing here, and one of a few attempts there.
func (m *Manager) probe(ctx context.Context, domains []string) []failure {
	var out []failure
	for _, domain := range domains {
		if strings.HasPrefix(domain, "*.") {
			out = append(out, failure{domain, "a wildcard name can only be validated by DNS-01: switch the validation method to DNS-01"})
		} else if err := m.probeOne(ctx, domain); err != nil {
			out = append(out, failure{domain, err.Error()})
		}
	}
	return out
}

func (m *Manager) probeOne(ctx context.Context, domain string) error {
	token, answer := "proxcenter-preflight-"+rand.Text(), rand.Text()
	defer m.dropChallenge(ctx, token)
	if err := m.putChallenge(ctx, token, answer, domain); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, probeTime)
	defer cancel()
	host := domain
	if ip := net.ParseIP(domain); ip != nil && ip.To4() == nil {
		host = "[" + domain + "]"
	}
	r, err := http.NewRequestWithContext(ctx, "GET", "http://"+host+"/.well-known/acme-challenge/"+token, nil)
	if err != nil {
		return err
	}
	res, err := m.order.direct.Do(r)
	if err != nil {
		return bare(err)
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode > 299 {
		return fmt.Errorf("the probe URL answered HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if err != nil {
		return err
	}
	if trimmed(string(body)) != answer {
		return errors.New("the probe URL is answered by something else than ProxCenter")
	}
	return nil
}

// bare takes the address off an error of a request.
func bare(err error) error {
	if with := (*url.Error)(nil); errors.As(err, &with) {
		return with.Err
	}
	return err
}

// proof shows an authority that a name is ours.
type proof interface {
	publish(ctx context.Context, client *acme.Client, domain, token string) error
	remove(ctx context.Context, client *acme.Client, domain, token string) error
}

type byDNS struct{ zone *dns.Zone }

func (p byDNS) publish(ctx context.Context, client *acme.Client, domain, token string) error {
	value, err := client.DNS01ChallengeRecord(token)
	if err != nil {
		return err
	}
	return p.zone.Publish(ctx, domain, value)
}

func (p byDNS) remove(ctx context.Context, client *acme.Client, domain, token string) error {
	value, err := client.DNS01ChallengeRecord(token)
	if err != nil {
		return err
	}
	return p.zone.Remove(ctx, domain, value)
}

type byHTTP struct{ m *Manager }

func (p byHTTP) publish(ctx context.Context, client *acme.Client, domain, token string) error {
	answer, err := client.HTTP01ChallengeResponse(token)
	if err != nil {
		return err
	}
	return p.m.putChallenge(ctx, token, answer, domain)
}

func (p byHTTP) remove(ctx context.Context, _ *acme.Client, _, token string) error {
	p.m.dropChallenge(ctx, token)
	return nil
}

// putChallenge stores an answer. The authority may ask another server than the
// one that orders, so it is in the database.
func (m *Manager) putChallenge(ctx context.Context, token, answer, domain string) error {
	_, err := m.kit.DB.Exec(ctx, `INSERT INTO tls_acme_challenges (token, key_authorization, domain, expires_at) VALUES ($1, $2, $3, $4)
		ON CONFLICT (token) DO UPDATE SET key_authorization = excluded.key_authorization, domain = excluded.domain, expires_at = excluded.expires_at`,
		token, answer, domain, time.Now().UTC().Add(challengeTime))
	if err != nil {
		return fmt.Errorf("store an answer for the authority: %w", err)
	}
	return nil
}

func (m *Manager) dropChallenge(ctx context.Context, token string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeTime)
	defer cancel()
	if _, err := m.kit.DB.Exec(ctx, `DELETE FROM tls_acme_challenges WHERE token = $1`, token); err != nil {
		m.kit.Log.Warn("cannot remove an answer for the authority", "error", err)
	}
}

// buy orders a certificate at the authority.
func (m *Manager) buy(ctx context.Context, c config, p proof) (brought, error) {
	var none brought
	client, err := m.account(ctx, c)
	if err != nil {
		return none, err
	}
	request, key, err := signingRequest(c.ACME.Domains)
	if err != nil {
		return none, err
	}
	var ids []acme.AuthzID
	for _, name := range c.ACME.Domains {
		kind := "dns"
		if net.ParseIP(name) != nil {
			kind = "ip"
		}
		ids = append(ids, acme.AuthzID{Type: kind, Value: name})
	}
	order, err := client.AuthorizeOrder(ctx, ids)
	if err != nil {
		return none, err
	}
	if err := prove(ctx, m, client, order.AuthzURLs, c.ACME.Challenge, p); err != nil {
		return none, err
	}
	waiting, cancel := context.WithTimeoutCause(ctx, pendingTime, errPending)
	defer cancel()
	chain, _, err := client.CreateCertFromOrder(waiting, order, request, true)
	if err != nil {
		return none, cmp.Or(context.Cause(waiting), err)
	}
	if len(chain) == 0 {
		return none, errors.New("the CA returned no certificate")
	}
	got := brought{key: key}
	for i, der := range chain {
		text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		if i == 0 {
			got.cert = text
		} else {
			got.chain += text
		}
	}
	return got, nil
}

var errPending = fmt.Errorf("still pending after %v minutes at the CA", pendingTime.Minutes())

// prove answers the questions of an order, one for each name.
func prove(ctx context.Context, m *Manager, client *acme.Client, urls []string, kind string, p proof) error {
	type question struct {
		url, domain string
		challenge   *acme.Challenge
	}
	var open []question
	for _, u := range urls {
		a, err := client.GetAuthorization(ctx, u)
		if err != nil {
			return err
		}
		if a.Status == acme.StatusValid {
			continue
		}
		q := question{url: u, domain: a.Identifier.Value}
		for _, c := range a.Challenges {
			if c.Type == kind {
				q.challenge = c
			}
		}
		if q.challenge == nil {
			return fmt.Errorf("the CA offers no %s challenge for %s", kind, q.domain)
		}
		open = append(open, q)
	}
	defer func() {
		after, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTime)
		defer cancel()
		for _, q := range open {
			if err := p.remove(after, client, q.domain, q.challenge.Token); err != nil {
				m.kit.Log.Warn("cannot take back the proof for a name", "domain", q.domain, "error", err) // a leftover does no harm
			}
		}
	}()
	// All at once: each may wait minutes for its name servers.
	failed := make([]error, len(open))
	var wg sync.WaitGroup
	for i, q := range open {
		wg.Go(func() { failed[i] = p.publish(ctx, client, q.domain, q.challenge.Token) })
	}
	wg.Wait()
	if err := cmp.Or(failed...); err != nil {
		return err
	}
	for _, q := range open {
		if _, err := client.Accept(ctx, q.challenge); err != nil {
			return err
		}
	}
	for _, q := range open {
		waiting, cancel := context.WithTimeoutCause(ctx, pendingTime, errPending)
		_, err := client.WaitAuthorization(waiting, q.url)
		if err != nil {
			err = cmp.Or(context.Cause(waiting), err)
		}
		cancel()
		if err != nil {
			return err
		}
	}
	return nil
}

// account signs in at the authority. There is one account for each, made the
// first time.
func (m *Manager) account(ctx context.Context, c config) (*acme.Client, error) {
	var sealed string
	var known *string
	err := m.kit.DB.QueryRow(ctx, `SELECT key_encrypted, account_url FROM tls_acme_accounts WHERE directory_url = $1`, c.ACME.Directory).Scan(&sealed, &known)
	if errors.Is(err, pgx.ErrNoRows) {
		sealed, err = m.newAccount(ctx, c.ACME)
	}
	if err != nil {
		return nil, fmt.Errorf("the account at the authority: %w", err)
	}
	text, err := m.kit.Keys.Decrypt(sealed)
	if err != nil {
		return nil, err
	}
	var key crypto.Signer
	if key, err = readKey(text); err != nil {
		return nil, err
	}
	client := &acme.Client{Key: key, HTTPClient: m.order.authority, DirectoryURL: c.ACME.Directory, UserAgent: "proxcenter",
		// Only a nonce that is too old is worth another try. The authority counts them.
		RetryBackoff: func(n int, _ *http.Request, res *http.Response) time.Duration {
			if n == 1 && res.StatusCode == http.StatusBadRequest {
				return time.Millisecond
			}
			return 0
		}}
	at, err := client.Discover(ctx)
	if err != nil {
		var answer *acme.Error
		var net *url.Error
		switch {
		case errors.As(err, &answer):
			return nil, fmt.Errorf("the ACME directory answered HTTP %d", answer.StatusCode)
		case errors.As(err, &net):
			return nil, err
		}
		return nil, errors.New("the URL does not point at an ACME directory")
	}
	if at.NonceURL == "" || at.RegURL == "" {
		return nil, errors.New("the URL does not point at an ACME directory")
	}
	who := &acme.Account{}
	if c.ACME.Email != "" {
		who.Contact = []string{"mailto:" + c.ACME.Email}
	}
	if b := c.ACME.Binding; b != nil {
		text, err := m.kit.Keys.Decrypt(b.Key)
		if err != nil {
			return nil, err
		}
		who.ExternalAccountBinding = &acme.ExternalAccountBinding{KID: b.KID, Key: bindingKey(text)}
	} else if at.ExternalAccountRequired {
		return nil, errors.New("this certificate authority requires an external account binding (key ID and HMAC key)")
	}
	// With the same key, this finds the account that is there.
	if _, err := client.Register(ctx, who, acme.AcceptTOS); err != nil && !errors.Is(err, acme.ErrAccountAlreadyExists) {
		return nil, err
	}
	if client.KID == "" {
		return nil, errors.New("the CA returned no account URL")
	}
	if known == nil || *known != string(client.KID) {
		if _, err := m.kit.DB.Exec(ctx, `UPDATE tls_acme_accounts SET account_url = $2 WHERE directory_url = $1`, c.ACME.Directory, string(client.KID)); err != nil {
			return nil, fmt.Errorf("the account at the authority: %w", err)
		}
	}
	return client, nil
}

// bindingKey reads the key an authority hands out, in either alphabet.
func bindingKey(text string) []byte {
	text = strings.NewReplacer("+", "-", "/", "_", "=", "", "\n", "", "\r", "", " ", "").Replace(text)
	key, _ := base64.RawURLEncoding.DecodeString(text)
	return key
}

// reason words an error for the administrator.
func reason(err error) string {
	var (
		answer *acme.Error
		name   *acme.AuthorizationError
		order  *acme.OrderError
		away   *url.Error
	)
	switch {
	case errors.As(err, &name):
		text := "authorization invalid"
		if len(name.Errors) > 0 {
			text = reason(name.Errors[0])
		}
		return name.Identifier + ": " + text
	case errors.As(err, &order):
		if order.Problem != nil {
			return reason(order.Problem)
		}
		return "order " + order.Status
	case errors.As(err, &answer):
		text := answer.Detail
		if text == "" {
			text = fmt.Sprintf("the CA answered HTTP %d", answer.StatusCode)
		}
		var more []string
		for _, p := range answer.Subproblems {
			if p.Detail != "" {
				more = append(more, p.Detail)
			}
		}
		if more != nil {
			text += ": " + strings.Join(more, "; ")
		}
		return text
	case errors.As(err, &away):
		at := away.URL
		if u, err := url.Parse(at); err == nil {
			at = u.Host
		}
		return fmt.Sprintf("%s unreachable (%v)", at, away.Err)
	}
	return err.Error()
}

// cut shortens a text to what the settings may hold.
func cut(text string, most int) string {
	if all := []rune(text); len(all) > most {
		return string(all[:most])
	}
	return text
}
