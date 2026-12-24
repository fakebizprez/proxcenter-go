package k8sviews

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

type certificate struct {
	ID      string `json:"id"` // apiserver, ca or client
	Subject string `json:"subject"`
	End     string `json:"notAfter"`
}

type certificateList struct {
	All []certificate `json:"certificates"`
	// Error says why there is none of the API server: unreachable or blocked.
	Error string `json:"apiServerError,omitempty"`
}

// readings are what was read, by the credential of a cluster.
type readings struct {
	mu   sync.Mutex
	kept map[string]reading
}

type reading struct {
	until time.Time
	list  certificateList
}

// certificates shows how long the certificates a cluster depends on are good: the
// one of its API server, the authority that signed it and ProxCenter's own.
func certificates(c *api.Call) error {
	cl, err := k8s.Open(c, k8s.View)
	if err != nil {
		return err
	}
	all := api.Shared(c.Kit, func() *readings { return &readings{kept: map[string]reading{}} })
	key := fmt.Sprintf("%s:%d", cl.ID, cl.Version)
	all.mu.Lock()
	have := all.kept[key]
	all.mu.Unlock()
	if time.Now().After(have.until) {
		have = reading{time.Now().Add(time.Hour), readCertificates(c.Context(), cl.Credential)}
		if have.list.Error != "" {
			have.until = time.Now().Add(time.Minute) // it may only be starting again
		}
		if c.Context().Err() == nil {
			all.mu.Lock()
			if len(all.kept) > 100 {
				clear(all.kept)
			}
			all.kept[key] = have
			all.mu.Unlock()
		}
	}
	return c.JSON(http.StatusOK, have.list)
}

func readCertificates(ctx context.Context, cred k8s.Credential) certificateList {
	list := certificateList{All: []certificate{}}
	switch cert, err := k8s.Peer(ctx, cred); {
	case err == nil:
		list.All = append(list.All, describe("apiserver", cert))
	case errors.Is(err, k8s.ErrBlocked):
		list.Error = "blocked"
	default:
		list.Error = "unreachable"
	}
	own, _ := k8s.SplitPEM(cred.Secret)
	for _, given := range []struct{ id, pem string }{{"ca", cred.CA}, {"client", own}} {
		if block, _ := pem.Decode([]byte(given.pem)); block != nil {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				list.All = append(list.All, describe(given.id, cert))
			}
		}
	}
	return list
}

func describe(id string, cert *x509.Certificate) certificate {
	return certificate{id, subject(cert), cert.NotAfter.UTC().Format("2006-01-02T15:04:05.000Z")}
}

var attributes = map[string]string{"2.5.4.3": "CN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street",
	"2.5.4.10": "O", "2.5.4.11": "OU", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID"}

var escaped = strings.NewReplacer(`\`, `\\`, `,`, `\,`, `+`, `\+`, `"`, `\"`, `<`, `\<`, `>`, `\>`, `;`, `\;`)

// subject writes who a certificate is for, in the order the certificate has it.
func subject(cert *x509.Certificate) string {
	var name pkix.RDNSequence
	_, _ = asn1.Unmarshal(cert.RawSubject, &name) // it was read before
	parts := []string{}
	for _, set := range name {
		values := []string{}
		for _, a := range set {
			key := attributes[a.Type.String()]
			if key == "" {
				key = a.Type.String()
			}
			values = append(values, key+"="+escaped.Replace(fmt.Sprint(a.Value)))
		}
		parts = append(parts, strings.Join(values, " + "))
	}
	return strings.Join(parts, ", ")
}
