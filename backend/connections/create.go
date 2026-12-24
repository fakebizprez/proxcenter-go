package connections

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

func bad(message string) error { return api.Refuse(http.StatusBadRequest, message) }

func create(c *api.Call) error {
	if err := c.CanGlobally(manage); err != nil {
		return err
	}
	r, err := readBody(c.R)
	if err != nil {
		return err
	}
	f := readForm(r, true)
	if err := r.err(); err != nil {
		return err
	}
	kind := f.kind.or("pve")
	owner, err := ownerOf(c, f, kind)
	if err != nil {
		return err
	}
	ctx := c.Context()
	baseURL := f.baseURL.or("")
	if c.Caller.Tenant != authz.DefaultTenant {
		if refusal := proxmox.TenantURLRefusal(ctx, baseURL, nil); refusal != "" {
			return bad(refusal)
		}
		infra, err := c.Infra()
		if err != nil {
			return err
		}
		if infra.Kind == tenant.IaaS {
			// Node goes on, and the database refuses the row at the end.
			return api.Refuse(http.StatusForbidden, "A tenant with virtual datacenters cannot own connections")
		}
	}

	insecure := f.insecure.or(false)
	conn := proxmox.Connection{BaseURL: baseURL, Token: proxmox.Token(f.token.or("")), InsecureTLS: insecure}
	set := object{
		"tenantId": owner, "name": f.name.or(""), "type": kind, "baseUrl": baseURL, "behindProxy": f.behindProxy.or(false), "insecureTLS": insecure, "hasCeph": false,
		"latitude": f.latitude.any(), "longitude": f.longitude.any(), "locationLabel": f.location.any(), "country": f.country.any(),
	}
	if (kind == "pve" || kind == "pbs") && !insecure {
		// Until the operator has confirmed the certificate, the token stays here.
		conn.Trust, err = establish(c, proxmox.TrustRequest{PBS: kind == "pbs", BaseURL: baseURL, Token: conn.Token, Confirmed: f.fingerprint.or("")}, http.StatusBadRequest)
		if err != nil {
			return err
		}
		setTrust(c, set, conn.Trust)
	}
	if err := f.credentials(c, kind, set); err != nil {
		return err
	}
	if kind == "pve" {
		set["cephExporterPort"] = f.cephPort.or(9926)
		set["warmZeroRateLimitMBps"], set["integrityCheckEnabled"] = f.zeroRate.any(), f.integrity.any()
		set["integrityRegionCount"], set["integrityRegionSizeMiB"] = f.regions.any(), f.regionSize.any()
	}
	f.limits(kind, set)
	if err := f.try(c, kind, conn, set); err != nil {
		return err
	}

	var made row
	err = c.Tx(func(tx pgx.Tx) error {
		if made, err = insert(ctx, tx, set); err != nil {
			return err
		}
		if kind == "pve" && owner == authz.DefaultTenant {
			// Only clusters of the provider can hold virtual datacenters.
			if _, err := tx.Exec(ctx, `INSERT INTO provider_connections (connection_id) VALUES ($1)`, made.ID); err != nil {
				return err
			}
		}
		details := object{"type": kind, "baseUrl": baseURL, "insecureTLS": insecure, "tlsTrust": nil, "hasCeph": f.hasCeph.or(false), "sshEnabled": f.ssh.or(false)}
		if t := conn.Trust; t != nil {
			details["tlsTrust"] = object{"kind": t.Kind, "fingerprint": t.Fingerprint, "checkName": t.CheckName}
		}
		if f.ssh.or(false) {
			details["sshPort"], details["sshUser"], details["sshAuthMethod"] = f.sshPort.or(22), f.sshUser.or("root"), f.sshMethod.any()
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "create", Category: "connections", ResourceType: "connection", ResourceID: made.ID, ResourceName: made.Name, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	if kind == "pve" {
		conn.ID = made.ID
		discover(c, conn)
	}
	out := without(made.fields(), "tenantId", "subType", "vmwareDatacenter", "hypervShareName", "fingerprint", "tlsTrustKind", "tlsTrustFingerprint", "tlsCheckName", "tlsConfirmedBy", "tlsConfirmedAt",
		"accessProfile", "licenseExcluded", "tags", "sshKeyConfigured", "sshPassConfigured")
	out["sshConfigured"] = f.ssh.or(false) && (f.sshKey.or("") != "" || f.sshPassword.or("") != "")
	return c.JSON(http.StatusCreated, data{out})
}

// ownerOf returns the tenant a new connection belongs to. Only the provider can
// make one for another tenant, which must be one that owns clusters.
func ownerOf(c *api.Call, f form, kind string) (string, error) {
	owner := f.owner.or("")
	if owner == "" || owner == c.Caller.Tenant {
		return c.Caller.Tenant, nil
	}
	infra, err := c.Infra()
	if err != nil {
		return "", err
	}
	if infra.Kind != tenant.Provider {
		return "", api.Refuse(http.StatusForbidden, "Only the provider can create a connection for another tenant")
	}
	if kind != "pve" && kind != "pbs" {
		return "", bad("Only PVE and PBS connections can be owned by an MSP tenant")
	}
	t, err := c.Tenants.Get(c.Context(), owner)
	switch {
	case errors.Is(err, tenant.ErrNotFound):
		return "", bad("Unknown tenant: " + owner)
	case err != nil:
		return "", err
	case text(t.OperatingModel) != string(tenant.MSP):
		return "", bad("The owner tenant must be an MSP tenant (or omit ownerTenantId for the provider pool)")
	case !t.Enabled:
		return "", bad("Tenant " + owner + " is disabled")
	}
	return owner, nil
}

// credentials seals the secrets of a new connection and sets what goes with
// them.
func (f form) credentials(c *api.Call, kind string, set object) error {
	var err error
	seal := func(name, secret string) {
		if err == nil {
			set[name], err = c.Keys.Encrypt(secret)
		}
	}
	external := func(user string) { seal("apiTokenEnc", or(f.user.or(""), user)+":"+f.password.or("")) }
	switch kind {
	case "vmware":
		external("root")
		set["subType"], set["vmwareDatacenter"] = f.subType.or("esxi"), nullIfEmpty(f.datacenter.or(""))
	case "xcpng":
		mode := xenMode(f.subType.or(""))
		external(xenUser(mode))
		set["subType"] = mode
		if mode == "xapi" {
			set["baseUrl"] = poolURL(f.baseURL.or(""))
		}
	case "hyperv":
		external("Administrator")
		set["hypervShareName"] = or(f.share.or(""), "VMs")
	case "nutanix":
		external("admin")
	default:
		seal("apiTokenEnc", f.token.or(""))
	}
	if kind == "xcpng" || kind == "hyperv" || kind == "nutanix" {
		set["sshEnabled"] = false
		return err
	}

	on := f.ssh.or(false)
	set["sshEnabled"], set["sshPort"], set["sshUser"], set["sshUseSudo"] = on, f.sshPort.or(22), f.sshUser.or("root"), on && f.sudo.or(false)
	if !on {
		return err
	}
	set["sshAuthMethod"] = f.sshMethod.any()
	if kind == "pve" {
		set["replicationNetwork"] = nullIfEmpty(f.replication.or(""))
	}
	switch f.sshMethod.or("") {
	case "key":
		seal("sshKeyEnc", f.sshKey.or(""))
		if phrase := f.sshPhrase.or(""); phrase != "" {
			seal("sshPassEnc", phrase)
		}
	case "password":
		seal("sshPassEnc", f.sshPassword.or(""))
	}
	return err
}

func xenUser(mode string) string {
	if mode == "xapi" {
		return "root"
	}
	return "admin@admin.net"
}

func or(s, missing string) string {
	if s == "" {
		return missing
	}
	return s
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// try uses a connection before it is stored, and learns what it can from it.
func (f form) try(c *api.Call, kind string, conn proxmox.Connection, set object) error {
	ctx := c.Context()
	version := proxmox.Request{Path: "/version"}
	switch kind {
	case "pve":
		if _, err := c.Proxmox.PVE(ctx, conn, version); err != nil {
			return bad("PVE authentication failed: " + err.Error())
		}
		has, _, listed := detectCeph(ctx, c.Proxmox, conn)
		if !listed {
			c.Log.Warn("cannot tell whether a new cluster runs Ceph")
		}
		set["hasCeph"] = has
	case "pbs":
		if _, err := c.Proxmox.PBS(ctx, conn, version); err != nil {
			return bad("PBS authentication failed: " + err.Error())
		}
		if conn.Trust != nil {
			set["fingerprint"] = conn.Trust.Fingerprint
		} else if print, err := serverPrint(ctx, conn.BaseURL); err != nil {
			c.Log.Warn("cannot read the certificate of a new backup server", "error", err)
		} else {
			set["fingerprint"] = print
		}
	case "vmware":
		if !pingESXi(ctx, conn.BaseURL, conn.InsecureTLS) {
			return bad("ESXi connection failed: Unable to connect to ESXi host. Verify the host IP/hostname and network connectivity.")
		}
	case "xcpng":
		mode := xenMode(f.subType.or(""))
		x := xen{direct: mode == "xapi", baseURL: set["baseUrl"].(string), user: or(f.user.or(""), xenUser(mode)), password: f.password.or(""), insecure: conn.InsecureTLS}
		if problem := x.test(ctx); problem != "" {
			return bad(problem)
		}
	}
	return nil
}

// serverPrint reads the fingerprint of a backup server. As in Node, an address
// without a port means the usual one of a backup server.
func serverPrint(ctx context.Context, baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", errors.New("the address is not valid")
	}
	if u.Port() == "" {
		u.Host += ":8007"
	}
	probe, err := proxmox.ProbeTLS(ctx, u.String())
	if err != nil {
		return "", err
	}
	return probe.Certificate.Fingerprint, nil
}

// discover stores the addresses of the nodes for failover, after the answer.
func discover(c *api.Call, conn proxmox.Connection) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(c.Context()), 5*time.Minute)
	go func() {
		defer cancel()
		c.Proxmox.DiscoverNodeIPs(ctx, conn, conn.ID)
	}()
}
