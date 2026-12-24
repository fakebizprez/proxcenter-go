package connections

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

func change(c *api.Call) error {
	ctx, id := c.Context(), c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return err
	}
	r, err := readBody(c.R)
	if err != nil {
		return err
	}
	f := readForm(r, false)
	if err := r.err(); err != nil {
		return err
	}
	if f.baseURL.sent && c.Caller.Tenant != authz.DefaultTenant {
		if refusal := proxmox.TenantURLRefusal(ctx, f.baseURL.or(""), nil); refusal != "" {
			return bad(refusal)
		}
	}
	// Each tenant changes its own connections, the provider too.
	old, err := find(ctx, c.DB, id, c.Caller.Tenant)
	if err != nil {
		return err
	}
	if f.kind.sent && f.kind.or("") != old.Type {
		return bad("Connection type is immutable; create a new connection instead")
	}

	set := f.changes(old)
	if err := f.secrets(c, old, set); err != nil {
		return err
	}
	trust, err := f.retrust(c, old, set)
	if err != nil {
		return err
	}
	conn, moved, err := f.reached(c, old, set, trust)
	if err != nil {
		return err
	}
	if moved {
		if has, known, _ := detectCeph(ctx, c.Proxmox, conn); known {
			set["hasCeph"] = has
		}
	}

	var changed row
	err = c.Tx(func(tx pgx.Tx) error {
		if err := unmoved(ctx, tx, old); err != nil {
			return err
		}
		if changed, err = update(ctx, tx, id, set); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "connections", ResourceType: "connection", ResourceID: id, ResourceName: changed.Name, Details: journal(set)})
		return err
	})
	if err != nil {
		return err
	}
	if moved {
		conn.ID = id
		discover(c, conn)
	}
	return c.JSON(http.StatusOK, data{changed.fields()})
}

// unmoved locks a connection and refuses when another change came first. The
// secret and the trust were chosen for the address that was read.
func unmoved(ctx context.Context, tx pgx.Tx, old row) error {
	var same bool
	err := tx.QueryRow(ctx, `SELECT "baseUrl" = $2 AND "apiTokenEnc" = $3 AND "insecureTLS" = $4 AND tls_trust_pem IS NOT DISTINCT FROM $5 AND tenant_id = $6 FROM "Connection" WHERE id = $1 FOR UPDATE`,
		old.ID, old.BaseURL, old.Token, old.InsecureTLS, old.TrustPEM, old.Tenant).Scan(&same)
	if errors.Is(err, pgx.ErrNoRows) {
		return proxmox.ErrNotFound
	}
	if err == nil && !same {
		return api.Refuse(http.StatusConflict, "The connection was changed meanwhile, try again")
	}
	return err
}

// changes returns the columns that change, without the secrets.
func (f form) changes(old row) object {
	set := object{}
	put := func(name string, sent bool, value any) {
		if sent {
			set[name] = value
		}
	}
	put("name", f.name.sent, f.name.or(""))
	put("baseUrl", f.baseURL.sent, f.baseURL.or(""))
	put("behindProxy", f.behindProxy.sent, f.behindProxy.or(false))
	put("insecureTLS", f.insecure.sent, f.insecure.or(false))
	put("cephExporterPort", f.cephPort.sent && old.Type == "pve", f.cephPort.or(0))
	put("latitude", f.latitude.sent, f.latitude.any())
	put("longitude", f.longitude.sent, f.longitude.any())
	put("locationLabel", f.location.sent, nullIfEmpty(f.location.or("")))
	put("country", f.country.sent, f.country.any())
	put("tags", f.tags.sent, nullIfEmpty(f.tags.or("")))
	put("subType", f.subType.sent, f.subType.any())
	put("vmwareDatacenter", f.datacenter.sent, nullIfEmpty(f.datacenter.or("")))
	if old.Type == "xcpng" && (f.subType.sent || f.baseURL.sent) {
		mode := xenMode(f.subType.or(text(old.SubType)))
		put("subType", f.subType.sent, mode)
		put("baseUrl", mode == "xapi", poolURL(f.baseURL.or(old.BaseURL)))
	}

	off := f.ssh.sent && !f.ssh.or(false)
	put("sshEnabled", f.ssh.sent, f.ssh.or(false))
	put("sshPort", f.sshPort.sent, f.sshPort.or(0))
	put("sshUser", f.sshUser.sent, or(f.sshUser.or(""), "root"))
	put("sshUseSudo", f.sudo.sent, f.sudo.or(false))
	put("sshAuthMethod", off || f.sshMethod.sent, f.sshMethod.any())
	put("replicationNetwork", off, nil)
	put("replicationNetwork", f.replication.sent && !off, nullIfEmpty(f.replication.or("")))
	if old.Type == "pve" {
		put("warmZeroRateLimitMBps", f.zeroRate.sent, f.zeroRate.any())
		put("integrityCheckEnabled", f.integrity.sent, f.integrity.any())
		put("integrityRegionCount", f.regions.sent, f.regions.any())
		put("integrityRegionSizeMiB", f.regionSize.sent, f.regionSize.any())
	}
	f.limits(old.Type, set)
	return set
}

// secrets seals the secrets that change, and clears those that no longer count.
// Unlike in Node, the login of a hypervisor is only for a hypervisor, and its
// stored password is never sent to a new address, or without the check of a
// certificate that was on: Node would mix the token of a server into such a
// login, past the checks of retrust.
func (f form) secrets(c *api.Call, old row, set object) error {
	var err error
	seal := func(name, secret string) {
		if err == nil {
			set[name], err = c.Keys.Encrypt(secret)
		}
	}
	if token := f.token.or(""); token != "" {
		seal("apiTokenEnc", token)
	}
	if !old.server() {
		stored, unread := c.Keys.Decrypt(old.Token)
		login := f.user.sent || f.password.sent
		keeps := f.password.or("") == "" && (login || f.token.or("") == "")
		address, moves := set["baseUrl"].(string)
		if keeps && (unread != nil || stored != "" && !strings.HasSuffix(stored, ":")) {
			if moves && proxmox.Origin(address) != proxmox.Origin(old.BaseURL) {
				return bad("The address changed: type the password again, so the stored one is not sent to another server")
			}
			if f.insecure.or(old.InsecureTLS) && !old.InsecureTLS {
				return bad("Turning certificate verification off needs the password typed again")
			}
		}
		if login {
			// A part that is not given stays as it is.
			user, password := "root", ""
			if u, p, ok := strings.Cut(stored, ":"); ok && u != "" {
				user, password = u, p
			}
			seal("apiTokenEnc", or(f.user.or(""), user)+":"+or(f.password.or(""), password))
		}
	}

	if f.ssh.sent && !f.ssh.or(false) {
		set["sshKeyEnc"], set["sshPassEnc"] = nil, nil
	}
	switch f.sshMethod.or("") {
	case "password":
		set["sshKeyEnc"] = nil
	case "key":
		// The phrase of a key is kept in the place of the password.
		if f.sshPhrase.or("") == "" {
			set["sshPassEnc"] = nil
		}
	}
	replace := func(name, secret string) {
		if set[name] = nil; secret != "" {
			seal(name, secret)
		}
	}
	if f.sshKey.sent {
		replace("sshKeyEnc", f.sshKey.or(""))
	}
	if f.sshPhrase.sent || f.sshPassword.sent {
		replace("sshPassEnc", or(f.sshPhrase.or(""), f.sshPassword.or("")))
	}
	return err
}

// retrust decides what happens to the trust in the certificate. The stored token
// is bound to the address it was confirmed for: a new address, or an end to the
// check, never sends it to a server nobody confirmed.
func (f form) retrust(c *api.Call, old row, set object) (*proxmox.Trust, error) {
	if !old.server() {
		return nil, nil
	}
	baseURL := old.BaseURL
	if f.baseURL.sent {
		baseURL = f.baseURL.or("")
	}
	insecure := f.insecure.or(old.InsecureTLS)
	moved := proxmox.Origin(baseURL) != proxmox.Origin(old.BaseURL)
	token := f.token.or("")
	switch {
	case insecure && (moved || !old.InsecureTLS):
		if token == "" {
			message := "Turning certificate verification off needs the API token typed again"
			if moved {
				message = "The address changed: type the API token again, or turn certificate verification on, so the stored token is not sent to an unverified server"
			}
			return nil, &api.Refusal{Status: http.StatusBadRequest, Body: object{"code": "tls_token_required", "error": message}}
		}
		setTrust(c, set, nil)
		return nil, nil
	case insecure || !moved && !old.InsecureTLS && f.fingerprint.or("") == "":
		return old.trust(), nil
	}
	if token == "" {
		var err error
		if token, err = c.Keys.Decrypt(old.Token); err != nil {
			return nil, err
		}
	}
	trust, err := establish(c, proxmox.TrustRequest{
		PBS: old.Type == "pbs", BaseURL: baseURL, Token: proxmox.Token(token), Confirmed: f.fingerprint.or(""),
		// At the same address the token already goes to this server.
		TokenInUse: !moved && old.InsecureTLS, Previous: old.TrustFingerprint,
	}, http.StatusBadRequest)
	if err != nil {
		return nil, err
	}
	set["insecureTLS"] = false
	setTrust(c, set, trust)
	if old.Type == "pbs" && trust != nil {
		set["fingerprint"] = trust.Fingerprint
	}
	return trust, nil
}

// reached returns a cluster as it is reached after the change. moved is false
// when nothing about that changes, or for any other type.
func (f form) reached(c *api.Call, old row, set object, trust *proxmox.Trust) (conn proxmox.Connection, moved bool, err error) {
	_, address := set["baseUrl"]
	_, token := set["apiTokenEnc"]
	_, check := set["insecureTLS"]
	if old.Type != "pve" || !address && !token && !check {
		return conn, false, nil
	}
	conn = proxmox.Connection{BaseURL: old.BaseURL, InsecureTLS: old.InsecureTLS, Trust: trust}
	if address {
		conn.BaseURL = set["baseUrl"].(string)
	}
	if check {
		conn.InsecureTLS = set["insecureTLS"].(bool)
	}
	sealed := old.Token
	if token {
		sealed = set["apiTokenEnc"].(string)
	}
	open, err := c.Keys.Decrypt(sealed)
	conn.Token = proxmox.Token(open)
	return conn, true, err
}

// journal is what the audit log keeps of a change: of a secret only that it
// changed, and of a certificate only its fingerprint.
func journal(set object) object {
	out := without(maps.Clone(set), "tlsTrustPem")
	for sealed, name := range map[string]string{"apiTokenEnc": "apiTokenChanged", "sshKeyEnc": "sshKeyChanged", "sshPassEnc": "sshPassChanged"} {
		if s, ok := out[sealed].(string); ok && s != "" {
			delete(out, sealed)
			out[name] = true
		}
	}
	if at, ok := out["tlsConfirmedAt"].(time.Time); ok {
		out["tlsConfirmedAt"] = web.Time{Time: at}
	}
	return out
}
