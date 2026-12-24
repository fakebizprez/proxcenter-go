package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// Connection is a cluster, a Backup Server or another platform that the server
// reaches.
type Connection struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Kind     string    `json:"type"` // pve, pbs, vmware, hyperv, nutanix or xcpng
	Address  string    `json:"baseUrl"`
	Insecure bool      `json:"insecureTLS"` // its certificate is not checked
	SSH      bool      `json:"sshEnabled"`
	Created  time.Time `json:"createdAt"`
}

// Connections lists the connections.
func (c *Client) Connections(ctx context.Context) ([]Connection, error) {
	return read[[]Connection](ctx, c, "/api/v1/connections")
}

// NewConnection is a cluster or a Backup Server to add.
type NewConnection struct {
	Name, Kind, Address string
	Token               string // like root@pam!name=secret
	// Confirmed is the fingerprint the user has compared, or "".
	Confirmed string
	// Key or Password lets ProxCenter sign in to the nodes over SSH, as User.
	User, Key, Password string
}

// Certificate is what a server shows for itself.
type Certificate struct {
	Name        string `json:"commonName"`
	Issuer      string `json:"issuerCommonName"`
	Fingerprint string `json:"fingerprint"`
	Ends        string `json:"validTo"`
}

// Unconfirmed is the answer when the user must confirm a certificate first.
type Unconfirmed struct {
	Address     string      `json:"address"`
	Shown       Certificate `json:"presented"`
	Fingerprint string      `json:"confirmFingerprint"`
}

func (u *Unconfirmed) Error() string { return "the certificate of " + u.Address + " is not confirmed" }

// Connect adds a cluster or a Backup Server. The error is an *Unconfirmed when
// the user must compare a fingerprint first. No token was sent then.
func (c *Client) Connect(ctx context.Context, n NewConnection) error {
	body := map[string]any{"name": n.Name, "type": n.Kind, "baseUrl": n.Address, "apiToken": n.Token}
	if n.Confirmed != "" {
		body["tlsConfirmFingerprint"] = n.Confirmed
	}
	if n.Key != "" || n.Password != "" {
		body["sshEnabled"], body["sshUser"] = true, n.User
		if n.Key != "" {
			body["sshAuthMethod"], body["sshKey"] = "key", n.Key
		} else {
			body["sshAuthMethod"], body["sshPassword"] = "password", n.Password
		}
	}
	_, err := Send[struct{}](ctx, c, http.MethodPost, "/api/v1/connections", body)
	var e *Error
	if errors.As(err, &e) && e.Code == "tls_confirmation_required" {
		var said struct {
			TLS *Unconfirmed `json:"tls"`
		}
		if json.Unmarshal(e.Body, &said) == nil && said.TLS != nil && said.TLS.Fingerprint != "" {
			return said.TLS
		}
	}
	return err
}

// Disconnect removes a connection. Nothing changes on the cluster itself.
func (c *Client) Disconnect(ctx context.Context, id string) error {
	_, err := Send[struct{}](ctx, c, http.MethodDelete, "/api/v1/connections/"+url.PathEscape(id), nil)
	var e *Error
	if errors.As(err, &e) && e.Code == "CONNECTION_IN_USE" {
		var said struct {
			Usage struct {
				Blocking map[string][]string `json:"blocking"`
			} `json:"usage"`
		}
		if json.Unmarshal(e.Body, &said) == nil {
			var by []string
			for kind, names := range said.Usage.Blocking {
				by = append(by, kind+": "+strings.Join(names, ", "))
			}
			slices.Sort(by)
			return fmt.Errorf("it is still used by %s", strings.Join(by, "; "))
		}
	}
	return err
}

// Finding is one result of a check.
type Finding struct {
	ID     string         `json:"id"`
	Probe  string         `json:"probe"`  // api, tls, privileges, version, clock, quorum or ssh
	Status string         `json:"status"` // ok, warn, fail or skip
	Hint   string         `json:"hint"`
	Facts  map[string]any `json:"params"`
}

// Check tries everything the server needs of a cluster.
func (c *Client) Check(ctx context.Context, id string) ([]Finding, error) {
	a, err := Send[struct {
		Items []Finding `json:"items"`
	}](ctx, c, http.MethodPost, "/api/v1/connections/"+url.PathEscape(id)+"/check", nil)
	return a.Items, err
}
