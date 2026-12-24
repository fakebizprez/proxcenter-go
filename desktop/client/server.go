package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"time"
)

// HostKey is the SSH key of a node. Pending is another key that the node showed
// since, which nobody confirmed.
type HostKey struct {
	Host      string     `json:"host"` // with its port
	Type      string     `json:"keyType"`
	Print     string     `json:"fingerprint"`
	Pending   string     `json:"pendingFingerprint"`
	Confirmed *time.Time `json:"confirmedAt"`
	By        string     `json:"confirmedBy"`
	LastUsed  time.Time  `json:"lastUsedAt"`
}

// HostKeys lists the SSH keys the server knows.
func (c *Client) HostKeys(ctx context.Context) ([]HostKey, error) {
	a, err := Get[struct {
		Keys []HostKey `json:"keys"`
	}](ctx, c, "/api/v1/ssh/host-keys")
	return a.Keys, err
}

// ConfirmHostKey trusts the key of a host that has exactly this fingerprint.
func (c *Client) ConfirmHostKey(ctx context.Context, host, print string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/ssh/host-keys/confirm", map[string]string{"host": host, "fingerprint": print})
	return err
}

// ForgetHostKey removes the key of a host.
func (c *Client) ForgetHostKey(ctx context.Context, host string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/ssh/host-keys/"+url.PathEscape(host), nil)
	return err
}

// ServerCertificate is a certificate the server has for HTTPS.
type ServerCertificate struct {
	ID     string    `json:"id"`
	Source string    `json:"source"` // "self_signed", "uploaded" or "acme"
	Name   string    `json:"commonName"`
	Names  []string  `json:"sanNames"`
	Issuer string    `json:"issuer"`
	Print  string    `json:"fingerprint"`
	Until  time.Time `json:"notAfter"`
	Active bool      `json:"isActive"`
}

// HTTPS is how the server is reached over HTTPS.
type HTTPS struct {
	On        bool
	Redirect  bool   // plain HTTP is sent to HTTPS
	Least     string // "TLSv1.2" or "TLSv1.3"
	Listening bool
	Port      int
	Wrong     []string // addresses in the setup that do not fit
	Order     Ordering
	settings  map[string]any // as the server gave them, so that nothing gets lost
}

// Ordering is how certificates are got from an authority such as Let's Encrypt.
type Ordering struct {
	Directory string
	Email     string
	Domains   []string
	ByDNS     bool // prove a domain through its name server and not over HTTP
	Provider  string
	Fields    map[string]string // of the provider. A secret is empty when it is set
	Status    string            // of the last order: "idle", "pending", "ok" or "error"
	Message   string
}

const tlsPath = "/api/v1/settings/tls"

// HTTPS reads how the server is reached.
func (c *Client) HTTPS(ctx context.Context) (out HTTPS, err error) {
	a, err := Get[struct {
		Settings json.RawMessage `json:"settings"`
		Listener struct {
			Listening bool `json:"listening"`
		} `json:"listener"`
		Port int `json:"tlsPort"`
		URLs struct {
			Issues []string `json:"issues"`
		} `json:"urlCoherence"`
	}](ctx, c, tlsPath)
	if err != nil {
		return out, err
	}
	var v struct {
		On       bool   `json:"enabled"`
		Redirect bool   `json:"redirectHttp"`
		Least    string `json:"minVersion"`
		ACME     struct {
			Directory string   `json:"directoryUrl"`
			Email     string   `json:"email"`
			Domains   []string `json:"domains"`
			Challenge string   `json:"challenge"`
			DNS       struct {
				Provider    string            `json:"provider"`
				Credentials map[string]string `json:"credentials"`
			} `json:"dns"`
		} `json:"acme"`
		Order struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"order"`
	}
	if err := errors.Join(json.Unmarshal(a.Settings, &v), json.Unmarshal(a.Settings, &out.settings)); err != nil {
		return out, err
	}
	out.On, out.Redirect, out.Least, out.Listening, out.Port, out.Wrong = v.On, v.Redirect, v.Least, a.Listener.Listening, a.Port, a.URLs.Issues
	out.Order = Ordering{v.ACME.Directory, v.ACME.Email, v.ACME.Domains, v.ACME.Challenge == "dns-01", v.ACME.DNS.Provider, v.ACME.DNS.Credentials, v.Order.Status, v.Order.Message}
	return out, nil
}

// SetHTTPS changes how the server is reached. v comes from HTTPS.
func (c *Client) SetHTTPS(ctx context.Context, v HTTPS) error {
	raw, err := json.Marshal(v.settings) // a copy, because the caller may keep v
	if err != nil {
		return err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	acme, _ := body["acme"].(map[string]any)
	if acme == nil {
		return errors.New("the settings of HTTPS were not read")
	}
	body["enabled"], body["redirectHttp"], body["minVersion"] = v.On, v.Redirect, v.Least
	acme["directoryUrl"], acme["email"], acme["domains"], acme["challenge"] = v.Order.Directory, v.Order.Email, append([]string{}, v.Order.Domains...), "http-01"
	if v.Order.ByDNS {
		acme["challenge"] = "dns-01"
	}
	names, _ := acme["dns"].(map[string]any)
	if names == nil {
		names = map[string]any{"validationDelaySeconds": 30}
	}
	names["provider"], names["credentials"] = nil, v.Order.Fields
	if v.Order.Provider != "" {
		names["provider"] = v.Order.Provider
	}
	if v.Order.Fields == nil {
		names["credentials"] = map[string]string{}
	}
	acme["dns"] = names
	_, err = Send[struct{}](ctx, c, http.MethodPut, tlsPath, body)
	return err
}

// Certificates lists the newest certificates.
func (c *Client) Certificates(ctx context.Context) ([]ServerCertificate, error) {
	a, err := Get[struct {
		All []ServerCertificate `json:"certificates"`
	}](ctx, c, tlsPath+"/certificates")
	return a.All, err
}

// UseCertificate makes the server show a certificate it has.
func (c *Client) UseCertificate(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, tlsPath+"/certificates/"+url.PathEscape(id)+"/activate", nil)
	return err
}

// MakeCertificate makes the server sign one for itself, and use it.
func (c *Client) MakeCertificate(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, tlsPath+"/self-signed", nil)
	return err
}

// BringCertificate gives the server a certificate with its key, as PEM.
func (c *Client) BringCertificate(ctx context.Context, cert, key string) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, tlsPath+"/upload", map[string]string{"certPem": cert, "keyPem": key})
	return err
}

// OrderCertificate starts an order with the authority. It takes minutes.
func (c *Client) OrderCertificate(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, tlsPath+"/acme/order", nil)
	return err
}

// Encryption is how stored passwords are protected.
type Encryption struct {
	Provider struct {
		Kind string `json:"kind"` // where the key is that protects the others
		Ref  string `json:"ref"`
	} `json:"provider"`
	Active string `json:"activeKid"`
	Keys   []struct {
		ID      string    `json:"kid"`
		State   string    `json:"state"`
		Created time.Time `json:"createdAt"`
	} `json:"keys"`
	Left        map[string]int `json:"remaining"` // values under each key
	RecoveryKey bool           `json:"recoveryKey"`
}

// words are for the codes with which the server refuses these changes.
var words = map[string]string{
	"rotation_in_progress":   "Stored passwords are still moving to the newest key. Try again in a minute.",
	"recovery_key_exists":    "There is a recovery key already.",
	"recovery_key_required":  "Make a recovery key first.",
	"kek_change_in_progress": "The key that protects the others is changing. Try again in a minute.",
	"passphrase-too-short":   "The passphrase needs at least 12 characters.",
	"wrong-passphrase":       "The passphrase is wrong.",
	"invalid-file":           "This is not a saved configuration.",
	"missing-file":           "The file is empty.",
	"unsupported-version":    "This version of ProxCenter cannot read the file.",
	"file-too-large":         "The file is too large.",
	"newer-schema":           "The file comes from a newer version of ProxCenter. Update this server first.",
}

func worded(err error) error {
	var no *Error
	if errors.As(err, &no) && words[no.Message] != "" {
		no.Message = words[no.Message]
	}
	return err
}

// Moving reports whether a new key is on its way, or passwords are still under
// an old one. No other key can be made meanwhile.
func (e Encryption) Moving() bool {
	for _, k := range e.Keys {
		if k.State != "active" {
			return true
		}
	}
	return false
}

const encryptionPath = "/api/v1/settings/encryption"

// Encryption reads how stored passwords are protected.
func (c *Client) Encryption(ctx context.Context) (Encryption, error) {
	return read[Encryption](ctx, c, encryptionPath)
}

// NewKey makes a new key and moves all stored passwords to it.
func (c *Client) NewKey(ctx context.Context) error {
	_, err := Send[struct{}](ctx, c, http.MethodPost, encryptionPath+"/rotate", nil)
	return worded(err)
}

// RecoveryKey makes the key that brings the passwords back when the server lost
// its own. It is shown this once. replace ends the one before.
func (c *Client) RecoveryKey(ctx context.Context, replace bool) (string, error) {
	a, err := Send[data[struct {
		Key string `json:"recoveryKey"`
	}]](ctx, c, http.MethodPost, encryptionPath+"/recovery-key", map[string]bool{"replace": replace})
	return a.Data.Key, worded(err)
}

// Forward is a syslog server that gets the audit log.
type Forward struct {
	ID         string   `json:"id,omitempty"`
	Name       string   `json:"name"`
	On         bool     `json:"enabled"`
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	Transport  string   `json:"transport"` // "udp", "tcp" or "tls"
	Format     string   `json:"format"`    // "rfc5424", "rfc3164" or "cef"
	Framing    string   `json:"framing"`   // "newline" or "octet-counting"
	Facility   int      `json:"facility"`
	Hostname   string   `json:"hostname"`
	Categories []string `json:"categories"`
	TLS        struct {
		Verify bool   `json:"verify"`
		CA     string `json:"ca"`
		Name   string `json:"serverName"`
	} `json:"tls"`
	// Sent, Lost and Error tell how it goes.
	Sent, Lost int    `json:"-"`
	Error      string `json:"-"`
}

const syslogPath = "/api/v1/settings/syslog"

// Forwards lists the syslog servers.
func (c *Client) Forwards(ctx context.Context) ([]Forward, error) {
	a, err := Get[struct {
		All    []Forward `json:"destinations"`
		Status map[string]struct {
			Sent    int    `json:"sent"`
			Dropped int    `json:"dropped"`
			Failed  int    `json:"failed"`
			Error   string `json:"lastError"`
		} `json:"status"`
	}](ctx, c, syslogPath)
	for i, f := range a.All {
		s := a.Status[f.ID]
		a.All[i].Sent, a.All[i].Lost, a.All[i].Error = s.Sent, s.Dropped+s.Failed, s.Error
	}
	return a.All, err
}

// SetForwards stores all syslog servers.
func (c *Client) SetForwards(ctx context.Context, all []Forward) error {
	_, err := Send[struct{}](ctx, c, http.MethodPut, syslogPath, map[string]any{"destinations": append([]Forward{}, all...)})
	return err
}

// TryForward sends one line to a syslog server, which need not be stored.
func (c *Client) TryForward(ctx context.Context, f Forward) error {
	a, err := Send[struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}](ctx, c, http.MethodPost, syslogPath+"/test", f)
	if err == nil && !a.OK {
		err = errors.New(a.Error)
	}
	return err
}

const configPath = "/api/v1/admin/config-backup"

// Export returns a file with the whole configuration, encrypted with a
// passphrase. It holds every stored password.
func (c *Client) Export(ctx context.Context, passphrase string) ([]byte, error) {
	file, err := Send[json.RawMessage](ctx, c, http.MethodPost, configPath+"/export", map[string]string{"passphrase": passphrase})
	return file, worded(err)
}

// Exported says what a file with a configuration holds.
type Exported struct {
	Created       string `json:"createdAt"`
	Version       string `json:"appVersion"`
	Compatibility string `json:"compatibility"` // "same", "older", "newer" or "unknown"
	Sections      []struct {
		Name string `json:"key"`
		Rows int    `json:"rows"`
	} `json:"sections"`
}

// Inspect opens a file with a configuration, and changes nothing.
func (c *Client) Inspect(ctx context.Context, file []byte, passphrase string) (Exported, error) {
	a, err := sendFile[data[Exported]](ctx, c, configPath+"/inspect", file, passphrase)
	return a.Data, err
}

// Import replaces the whole configuration with the one in a file.
func (c *Client) Import(ctx context.Context, file []byte, passphrase string) error {
	_, err := sendFile[struct{}](ctx, c, configPath+"/import", file, passphrase)
	return err
}

func sendFile[T any](ctx context.Context, c *Client, path string, file []byte, passphrase string) (out T, err error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var b bytes.Buffer
	form := multipart.NewWriter(&b)
	part, err := form.CreateFormFile("file", "configuration.json")
	if err == nil {
		_, err = io.Copy(part, bytes.NewReader(file))
	}
	if err = errors.Join(err, form.WriteField("passphrase", passphrase), form.Close()); err != nil {
		return out, err
	}
	out, err = answer[T](ctx, c, request{method: http.MethodPost, path: path, kind: form.FormDataContentType(), accept: "application/json", body: &b})
	return out, worded(err)
}

// Health is how the server itself does.
type Health struct {
	Server struct {
		Version string  `json:"version"`
		Host    string  `json:"hostname"`
		Uptime  float64 `json:"uptimeSeconds"`
		Memory  float64 `json:"rssBytes"`
	} `json:"frontend"`
	Database *struct {
		Version     string  `json:"version"`
		Size        float64 `json:"sizeBytes"`
		Connections int     `json:"connections"`
		Limit       int     `json:"maxConnections"`
	} `json:"database"`
	Disks []struct {
		Path  string  `json:"path"`
		Total float64 `json:"totalBytes"`
		Free  float64 `json:"freeBytes"`
	} `json:"disks"`
}

// Health reads how the server does.
func (c *Client) Health(ctx context.Context) (Health, error) {
	return Get[Health](ctx, c, "/api/v1/system/status")
}
