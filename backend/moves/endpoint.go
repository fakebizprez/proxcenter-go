package moves

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/nodessh"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// endpoint is where the source reaches the target. Its text has the API token
// of the target, so it must not be shown or logged.
type endpoint struct{ host, text string }

var printForm = regexp.MustCompile(`^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){31}$`)

// endpointOf finds the address of a node and the certificate it shows. The
// certificate must be the one its cluster knows it by, when the cluster says.
func endpointOf(c *api.Call, conn proxmox.Connection, node string) (e endpoint, err error) {
	base, err := url.Parse(conn.BaseURL)
	if err != nil {
		return e, err
	}
	at, err := c.SSHNodes.Endpoint(c.Context(), nodessh.Connection{ID: conn.ID, BaseURL: conn.BaseURL, BehindProxy: conn.BehindProxy}, node)
	if err != nil {
		return e, err
	}
	e.host = at.Host
	port := cmp.Or(base.Port(), "8006")
	known := reportedPrint(c, conn, node)
	shown, err := shownPrint(c.Context(), net.JoinHostPort(e.host, port))
	if err != nil {
		c.Log.Warn("cannot read the certificate of the target of a copy", "connection", conn.ID, "node", node, "error", err)
	}
	if known != "" && shown != "" && !strings.EqualFold(known, shown) {
		return e, fmt.Errorf(`The host resolved for node "%s" (%s) does not present the certificate the target cluster reports for that node. Check the node's address (managed host / SSH address) and its pveproxy certificate before migrating.`, node, e.host) //nolint:staticcheck // shown to users
	}
	print := cmp.Or(known, shown)
	if print == "" {
		return e, errors.New("Could not retrieve TLS fingerprint from target cluster. Please ensure the target is reachable.") //nolint:staticcheck // shown to users
	}
	if known == "" {
		c.Log.Warn("the target cluster reports no certificate for a node, trusting the one it shows", "connection", conn.ID, "node", node)
	}
	e.text = strings.Join([]string{"apitoken=PVEAPIToken=" + string(conn.Token), "host=" + e.host, "port=" + port, "fingerprint=" + print}, ",")
	return e, nil
}

// reportedPrint returns the fingerprint a cluster knows a node by, or "".
func reportedPrint(c *api.Call, conn proxmox.Connection, node string) string {
	// field returns a fingerprint from the first row that has a value.
	field := func(rows []object, key, value, name string) string {
		i := slices.IndexFunc(rows, func(r object) bool { return r[key] == value })
		if i < 0 {
			return ""
		}
		print, _ := rows[i][name].(string)
		return printForm.FindString(print)
	}
	certificates, _ := list(c, conn, "/nodes/"+proxmox.Escape(node)+"/certificates/info")
	served := "pve-ssl.pem"
	if slices.ContainsFunc(certificates, func(r object) bool { return r["filename"] == "pveproxy-ssl.pem" }) {
		served = "pveproxy-ssl.pem" // one the owner brought
	}
	if print := field(certificates, "filename", served, "fingerprint"); print != "" {
		return print
	}
	nodes, _ := list(c, conn, "/cluster/config/nodes")
	return field(nodes, "name", node, "pve_fp")
}

// shownPrint returns the fingerprint of the certificate a server shows. It
// trusts any, because the caller compares it.
func shownPrint(ctx context.Context, address string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := (&tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true}}).DialContext(ctx, "tcp", address) //nolint:gosec // see above
	if err != nil {
		return "", err
	}
	defer conn.Close()
	sent := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(sent) == 0 {
		return "", errors.New("the server shows no certificate")
	}
	sum := sha256.Sum256(sent[0].Raw)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":"), nil
}
