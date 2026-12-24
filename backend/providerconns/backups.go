package providerconns

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// datastores names the datastores of a Backup Server. The settings list more
// than the token can use, so they are only asked when nothing else is known.
func datastores(c *api.Call) error {
	conn, err := c.Loader.PBSUnchecked(c.Context(), c.Param("id"))
	if err != nil {
		if errors.Is(err, proxmox.ErrNotFound) {
			return api.Refuse(http.StatusBadGateway, err.Error())
		}
		var kind string
		if c.DB.QueryRow(c.Context(), `SELECT type FROM "Connection" WHERE id = $1`, c.Param("id")).Scan(&kind) == nil && kind != "pbs" {
			return api.Refuse(http.StatusBadGateway, err.Error())
		}
		return err
	}
	ask := func(path string) ([]string, error) {
		raw, err := c.Proxmox.PBS(c.Context(), conn, proxmox.Request{Path: path})
		if err != nil {
			return nil, err
		}
		var found []struct {
			Store string `json:"store"`
			Name  string `json:"name"`
		}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &found); err != nil {
				return nil, err
			}
		}
		names := []string{}
		for _, d := range found {
			if d.Store != "" {
				names = append(names, d.Store)
			} else if d.Name != "" {
				names = append(names, d.Name)
			}
		}
		return names, nil
	}
	names, usable := ask("/admin/datastore")
	if len(names) == 0 {
		configured, err := ask("/config/datastore")
		switch {
		case err == nil:
			names = configured
		case usable != nil:
			return upstream(usable)
		default:
			c.Log.Warn("cannot read the settings of a backup server", "connection", conn.ID, "error", err)
		}
	}
	return c.JSON(http.StatusOK, data{names})
}

// capture reads the certificate of a Backup Server and stores its fingerprint,
// which Proxmox VE needs to use the server. Nobody has vouched for that
// certificate, so it never replaces one that an operator confirmed.
func capture(c *api.Call) error {
	id := c.Param("id")
	var address string
	var confirmed *string
	err := c.DB.QueryRow(c.Context(), `SELECT "baseUrl", CASE WHEN tls_trust_kind = 'certificate' THEN nullif(tls_trust_fingerprint, '') END FROM "Connection" WHERE id = $1 AND type = 'pbs'`, id).Scan(&address, &confirmed)
	if errors.Is(err, pgx.ErrNoRows) {
		return api.Refuse(http.StatusNotFound, "PBS connection not found")
	}
	if err != nil {
		return err
	}
	at, err := url.Parse(address)
	if err != nil || at.Scheme != "https" || at.Hostname() == "" {
		return api.Refuse(http.StatusBadGateway, "Invalid PBS baseUrl (https required): "+address)
	}
	if at.Port() == "" {
		at.Host += ":8007"
	}
	shown, err := proxmox.ProbeTLS(c.Context(), at.String())
	if err != nil {
		return api.Refuse(http.StatusBadGateway, err.Error())
	}
	fingerprint := shown.Certificate.Fingerprint
	answer := data{map[string]string{"fingerprint": fingerprint}}
	if confirmed != nil {
		if *confirmed != fingerprint {
			return api.Refuse(http.StatusConflict, "The server certificate changed (confirmed "+*confirmed+", presented "+fingerprint+"): verify it from the connection list")
		}
		return c.JSON(http.StatusOK, answer)
	}
	done, err := c.DB.Exec(c.Context(), `UPDATE "Connection" SET fingerprint = $2, "updatedAt" = date_trunc('milliseconds', now() AT TIME ZONE 'UTC')
		WHERE id = $1 AND "baseUrl" = $3 AND (tls_trust_kind = 'certificate' AND tls_trust_fingerprint <> '') IS NOT TRUE`, id, fingerprint, address)
	if err != nil {
		return err
	}
	if done.RowsAffected() == 0 {
		return api.Refuse(http.StatusConflict, "The connection was changed meanwhile. Try again")
	}
	return c.JSON(http.StatusOK, answer)
}
