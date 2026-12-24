package connections

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// establish returns the trust to store, and the refusal of a route when the
// operator must still confirm the certificate. unread is the status for one
// that cannot be read.
func establish(c *api.Call, r proxmox.TrustRequest, unread int) (*proxmox.Trust, error) {
	trust, err := c.Proxmox.EstablishTrust(c.Context(), r)
	var (
		confirm *proxmox.ConfirmationRequired
		probe   *proxmox.ProbeError
	)
	switch {
	case errors.As(err, &confirm):
		return nil, &api.Refusal{Status: http.StatusConflict, Body: confirm.Body()}
	case errors.As(err, &probe):
		return nil, api.Refuse(unread, probe.Error())
	}
	return trust, err
}

// setTrust sets the columns of a trust, or clears them.
func setTrust(c *api.Call, set object, t *proxmox.Trust) {
	set["tlsTrustKind"], set["tlsTrustPem"], set["tlsTrustFingerprint"], set["tlsCheckName"], set["tlsConfirmedBy"], set["tlsConfirmedAt"] = nil, nil, nil, true, nil, nil
	if t == nil {
		return
	}
	set["tlsTrustKind"], set["tlsTrustPem"], set["tlsTrustFingerprint"], set["tlsCheckName"] = t.Kind, t.PEM, t.Fingerprint, t.CheckName
	set["tlsConfirmedBy"], set["tlsConfirmedAt"] = nullIfEmpty(or(c.Caller.Email, c.Caller.UserID)), now()
}

// certified reads a connection whose certificate can be confirmed, for a caller
// who may manage it.
func certified(c *api.Call) (row, error) {
	if err := c.NotIaaS(); err != nil {
		return row{}, err
	}
	id := c.Param("id")
	if err := c.Can(manage, authz.Connection(id)); err != nil {
		return row{}, err
	}
	r, err := managed(c, id)
	if errors.Is(err, proxmox.ErrNotFound) || err == nil && r.Type != "pve" && r.Type != "pbs" {
		return row{}, api.Refuse(http.StatusNotFound, "Connection not found")
	}
	return r, err
}

func certificate(c *api.Call) error {
	r, err := certified(c)
	if err != nil {
		return err
	}
	status, err := standing(c, r)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{status})
}

// standing says how the certificate of a connection stands: "system", "verified",
// "changed" or "insecure".
func standing(c *api.Call, r row) (object, error) {
	trust := r.trust()
	if !r.InsecureTLS && trust == nil {
		return object{"status": "system"}, nil
	}
	token, err := c.Keys.Decrypt(r.Token)
	if err != nil {
		return nil, err
	}
	request := proxmox.TrustRequest{PBS: r.Type == "pbs", BaseURL: r.BaseURL, Token: proxmox.Token(token), TokenInUse: true}
	out := object{"status": "insecure", "current": nil, "confirmation": nil, "systemTrusted": true}
	if !r.InsecureTLS {
		probe, err := proxmox.ProbeTLS(c.Context(), r.BaseURL)
		if err != nil {
			return nil, unreadable(err)
		}
		anchor, err := trust.View()
		if err != nil {
			return nil, err
		}
		current := object{"kind": trust.Kind, "fingerprint": trust.Fingerprint, "checkName": trust.CheckName, "confirmedBy": r.ConfirmedBy, "confirmedAt": r.ConfirmedAt, "anchor": anchor}
		if trust.Vouches(probe.PEM, probe.Host) {
			return object{"status": "verified", "current": current}, nil
		}
		// The token has never gone to a server with this certificate.
		request.TokenInUse, request.Previous = false, &trust.Fingerprint
		out["status"], out["current"] = "changed", current
	}
	_, err = c.Proxmox.EstablishTrust(c.Context(), request)
	var confirm *proxmox.ConfirmationRequired
	if errors.As(err, &confirm) {
		out["confirmation"], out["systemTrusted"] = confirm.View, false
		return out, nil
	}
	return out, unreadable(err)
}

func unreadable(err error) error {
	if probe := (*proxmox.ProbeError)(nil); errors.As(err, &probe) {
		return api.Refuse(http.StatusBadGateway, probe.Error())
	}
	return err
}

func confirm(c *api.Call) error {
	r, err := certified(c)
	if err != nil {
		return err
	}
	var body struct {
		Fingerprint any `json:"fingerprint"`
	}
	// What is not a fingerprint counts as none, and the answer shows the one to
	// confirm.
	_ = json.NewDecoder(c.R.Body).Decode(&body)
	print, _ := body.Fingerprint.(string)
	if !fingerprintShape.MatchString(print) {
		print = ""
	}
	token, err := c.Keys.Decrypt(r.Token)
	if err != nil {
		return err
	}
	trust, err := establish(c, proxmox.TrustRequest{
		PBS: r.Type == "pbs", BaseURL: r.BaseURL, Token: proxmox.Token(token), Confirmed: print, TokenInUse: r.InsecureTLS, Previous: r.TrustFingerprint,
	}, http.StatusBadGateway)
	if err != nil {
		return err
	}
	set := object{"insecureTLS": false}
	setTrust(c, set, trust)
	details := object{"tlsVerification": "on", "tlsTrust": "system authorities", "previous": r.TrustFingerprint}
	if trust != nil {
		details["tlsTrust"] = object{"kind": trust.Kind, "fingerprint": trust.Fingerprint, "checkName": trust.CheckName}
		if r.Type == "pbs" {
			set["fingerprint"] = trust.Fingerprint
		}
	}
	if r.InsecureTLS {
		details["previous"] = "not verified"
	}
	ctx := c.Context()
	err = c.Tx(func(tx pgx.Tx) error {
		if r, err = update(ctx, tx, r.ID, set); err != nil {
			return err
		}
		_, err := c.Audit.RecordTx(ctx, tx, audit.Entry{Action: "update", Category: "connections", ResourceType: "connection", ResourceID: r.ID, ResourceName: r.Name, Details: details})
		return err
	})
	if err != nil {
		return err
	}
	status, err := standing(c, r)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{status})
}
