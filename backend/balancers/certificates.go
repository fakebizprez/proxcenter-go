package balancers

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/certs"
	"github.com/fakebizprez/proxcenter-go/backend/database"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/vdc"
	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// This file has the certificates of a tenant. A key comes in once and never goes out: it
// is stored encrypted, and opened only for the file of a machine.

// pair is a certificate with its key, checked and written again. So nothing else than
// that gets into the file of a machine.
type pair struct {
	chain, key string // PEM
	names      []string
	ends       time.Time
}

const (
	mostInChain   = 10
	shortestRSA   = 2048
	mostCertified = 100 // certificates of a virtual datacenter
)

// weak are the signatures that OpenSSL in Ubuntu does not take from anybody but the root
// itself.
var weak = []x509.SignatureAlgorithm{x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.DSAWithSHA256, x509.ECDSAWithSHA1}

// fields says to which field a problem of backend/certs belongs.
var fields = map[string]string{"key_mismatch": "privateKey", "unreadable_key": "privateKey", "passphrase_protected": "privateKey", "broken_chain": "chain"}

// pairOf checks what somebody brings. No error has a part of it, because a key may be in
// any field.
func pairOf(cert, chain, key string) (p pair, err error) {
	b, err := certs.Read(cert, chain, key)
	if problem := (*certs.Problem)(nil); errors.As(err, &problem) {
		field := fields[problem.Code]
		if field == "" {
			field = "certificate"
			if strings.HasPrefix(problem.Message, "the chain field") || strings.Contains(problem.Message, " of the chain field") {
				field = "chain"
			}
		}
		return p, wrong(field, strings.ToUpper(problem.Message[:1])+problem.Message[1:])
	}
	if err != nil {
		return p, wrong("certificate", "This is no certificate that can be read")
	}
	if len(b.Chain) >= mostInChain {
		return p, wrong("chain", "A certificate has up to nine others after it")
	}
	// HAProxy, or the browsers of the clients, would refuse these.
	switch key := b.Key.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() < shortestRSA {
			return p, wrong("privateKey", "An RSA key needs 2048 bits or more")
		}
	case *ecdsa.PrivateKey:
	default:
		return p, wrong("privateKey", "A key is RSA or ECDSA. Browsers take no other")
	}
	at := time.Now()
	for i, c := range append([]*x509.Certificate{b.Leaf}, b.Chain...) {
		field := "certificate"
		if i > 0 {
			field = "chain"
		}
		switch {
		case !c.NotAfter.After(at):
			return p, wrong(field, "It ended on "+c.NotAfter.UTC().Format(time.DateOnly))
		case c.NotBefore.After(at):
			return p, wrong(field, "It does not hold before "+c.NotBefore.UTC().Format(time.RFC3339))
		case slices.Contains(weak, c.SignatureAlgorithm) && !bytes.Equal(c.RawIssuer, c.RawSubject):
			return p, wrong(field, "Its signature is too weak: "+c.SignatureAlgorithm.String())
		}
		p.chain += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	if len(b.Leaf.ExtKeyUsage)+len(b.Leaf.UnknownExtKeyUsage) > 0 && !slices.Contains(b.Leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) && !slices.Contains(b.Leaf.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return p, wrong("certificate", "This certificate is not made for a server")
	}
	if p.names = namesIn(b.Leaf); len(p.names) == 0 {
		return p, wrong("certificate", "This certificate has no name of a host")
	}
	raw, err := x509.MarshalPKCS8PrivateKey(b.Key)
	if err != nil {
		return p, wrong("privateKey", "The private key is of a kind that cannot be used")
	}
	p.key, p.ends = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw})), b.Leaf.NotAfter.UTC()
	return p, nil
}

// namesIn are the names of hosts that a certificate is for, without what is none.
func namesIn(c *x509.Certificate) (out []string) {
	all := slices.Clone(c.DNSNames)
	for _, ip := range c.IPAddresses {
		all = append(all, ip.String())
	}
	if len(all) == 0 {
		all = []string{c.Subject.CommonName}
	}
	for _, name := range all {
		name = strings.ToLower(name)
		if hostname(strings.TrimPrefix(name, "*.")).word() != "" || strings.Contains(name, ":") && len(name) < 40 && !strings.ContainsAny(name, " \n") {
			out = append(out, name)
		}
	}
	return out
}

// shownCertificate is one as the routes show it. It has no field for a key.
type shownCertificate struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Names  []string `json:"names"`
	EndsAt web.Time `json:"endsAt"`
	UsedBy []string `json:"usedBy"` // the names of balancers
}

// usesOf is the condition for a balancer b that names the certificate c.
const usesOf = `b.vdc_id = c.vdc_id AND b.listeners @> jsonb_build_array(jsonb_build_object('certificates', jsonb_build_array(c.id)))`

func certificatesOf(ctx context.Context, db authz.Querier, rest string, args ...any) ([]shownCertificate, error) {
	rows, err := db.Query(ctx, `SELECT c.id, c.name, c.names, c.ends_at, ARRAY(SELECT b.name FROM balancers b WHERE `+usesOf+` ORDER BY b.name) FROM balancer_certificates c `+rest, args...)
	if err != nil {
		return nil, fmt.Errorf("read the certificates: %w", err)
	}
	all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (c shownCertificate, err error) {
		return c, row.Scan(&c.ID, &c.Name, &c.Names, &c.EndsAt.Time, &c.UsedBy)
	})
	if err != nil {
		return nil, fmt.Errorf("read the certificates: %w", err)
	}
	return append([]shownCertificate{}, all...), nil
}

var errNoCertificate = refuse(http.StatusNotFound, "NOT_FOUND", "There is no such certificate")

func certificateIn(ctx context.Context, db authz.Querier, vdc, id, lock string) (shownCertificate, error) {
	all, err := certificatesOf(ctx, db, `WHERE c.vdc_id = $1 AND c.id = $2`+lock, vdc, id)
	if err == nil && len(all) == 0 {
		err = errNoCertificate
	}
	if err != nil {
		return shownCertificate{}, err
	}
	return all[0], nil
}

func listCertificates(c *api.Call, home vdc.Place) error {
	all, err := certificatesOf(c.Context(), c.DB, `WHERE c.vdc_id = $1 ORDER BY c.name, c.id`, home.ID)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{all})
}

// brought is what somebody sends. The key has a name that every log takes for a secret. No
// row of the audit log has the request, because the key may be in the wrong field.
type brought struct {
	Name        string `json:"name"`
	Certificate string `json:"certificate"`
	Chain       string `json:"chain"`
	Key         string `json:"privateKey"`
}

// readBrought reads it. What cannot be read is not repeated: it may be the key.
func readBrought(c *api.Call) (in brought, err error) {
	if err = c.DecodeStrict(&in); err != nil {
		return in, wrong("", "The request cannot be read. It has the fields name, certificate, chain and privateKey, as texts")
	}
	in.Name = strings.TrimSpace(in.Name)
	if strings.Contains(in.Name, "-----") {
		return in, wrong("name", "A name is one line of up to 64 characters")
	}
	return in, called(in.Name, "")
}

func createCertificate(c *api.Call, home vdc.Place) error {
	ctx := c.Context()
	in, err := readBrought(c)
	if err != nil {
		return err
	}
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	p, err := pairOf(in.Certificate, in.Chain, in.Key)
	if err != nil {
		return err
	}
	sealed, err := c.Keys.Encrypt(p.key)
	if err != nil {
		return err
	}
	id := ids.UUID()
	var out shownCertificate
	if err := c.Tx(func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT FROM vdcs WHERE id = $1 FOR NO KEY UPDATE`, home.ID); err != nil {
			return err
		}
		var has int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM balancer_certificates WHERE vdc_id = $1`, home.ID).Scan(&has); err != nil {
			return err
		}
		if has >= mostCertified {
			return refuse(http.StatusConflict, "CERTIFICATE_LIMIT", "A virtual datacenter has up to 100 certificates. Delete one that nobody uses.")
		}
		if _, err := tx.Exec(ctx, `INSERT INTO balancer_certificates (id, vdc_id, name, chain, key_enc, names, ends_at, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $8)`,
			id, home.ID, in.Name, p.chain, sealed, p.names, p.ends, now()); database.Duplicate(err) {
			return errCertificateTaken
		} else if err != nil {
			return err
		}
		if out, err = certificateIn(ctx, tx, home.ID, id, ""); err != nil {
			return err
		}
		return out.told(c, tx, home, "create")
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusCreated, data{out})
}

var errCertificateTaken = refuse(http.StatusConflict, "NAME_TAKEN", "Another certificate of this virtual datacenter has this name")

func (s *shownCertificate) told(c *api.Call, tx pgx.Tx, home vdc.Place, action string) error {
	return told(c, tx, home, audit.Entry{Action: action, ResourceType: "balancer_certificate", ResourceID: s.ID, ResourceName: s.Name, Details: object{"vdcId": home.ID, "vdc": home.Name, "names": s.Names, "endsAt": s.EndsAt, "usedBy": s.UsedBy}})
}

// changeCertificate gives a certificate another name, or new content. All balancers that
// use it get that, each as work of its own.
func changeCertificate(c *api.Call, home vdc.Place) error {
	ctx, id := c.Context(), c.Param("certificate")
	in, err := readBrought(c)
	if err != nil {
		return err
	}
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	if _, err := certificateIn(ctx, c.DB, home.ID, id, ""); err != nil {
		return err
	}
	var p pair
	var sealed string
	content := in.Certificate+in.Chain+in.Key != ""
	if content {
		if p, err = pairOf(in.Certificate, in.Chain, in.Key); err != nil {
			return err
		}
		if sealed, err = c.Keys.Encrypt(p.key); err != nil {
			return err
		}
	}
	var out shownCertificate
	var users []balancer
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		if _, err = certificateIn(ctx, tx, home.ID, id, ` FOR UPDATE OF c`); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE balancer_certificates SET name = $2, updated_at = $3 WHERE id = $1`, id, in.Name, now()); database.Duplicate(err) {
			return errCertificateTaken
		} else if err != nil {
			return err
		}
		if content {
			if _, err := tx.Exec(ctx, `UPDATE balancer_certificates SET chain = $2, key_enc = $3, names = $4, ends_at = $5 WHERE id = $1`, id, p.chain, sealed, p.names, p.ends); err != nil {
				return err
			}
			// They do not have it until somebody has looked again, also when their work
			// cannot begin now: the job brings it then.
			if users, err = balancersOf(ctx, tx, `JOIN balancer_certificates c ON c.id = $1 WHERE b.served_at IS NOT NULL AND b.deleting_at IS NULL AND `+usesOf+` ORDER BY b.id FOR UPDATE OF b`, id); err != nil {
				return err
			}
			for _, b := range users {
				if _, err := tx.Exec(ctx, `UPDATE balancers SET wanted = '', state = $2, problem = $3 WHERE id = $1`, b.ID, waiting, lateText); err != nil {
					return err
				}
			}
		}
		if out, err = certificateIn(ctx, tx, home.ID, id, ""); err != nil {
			return err
		}
		return out.told(c, tx, home, "update")
	}); err != nil {
		return err
	}
	for _, b := range users {
		run := ids.UUID()
		err := startChange(c, home, run, b.ID, b.Name, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE balancers SET run_id = $2 WHERE id = $1`, b.ID, run)
			return err
		})
		if err != nil && !errors.Is(err, errWorks) {
			c.Log.Error("cannot bring a certificate to a balancer now, so the job does it", "balancer", b.ID, "error", err)
		}
	}
	return c.JSON(http.StatusOK, data{out})
}

// removeCertificate deletes one that no listener names.
func removeCertificate(c *api.Call, home vdc.Place) error {
	ctx, id := c.Context(), c.Param("certificate")
	if err := awake(ctx, c.DB, home.Connection); err != nil {
		return err
	}
	var out shownCertificate
	if err := c.Tx(func(tx pgx.Tx) (err error) {
		// Whoever stores a listener with it locks this row too, and is waited for here.
		if _, err = certificateIn(ctx, tx, home.ID, id, ` FOR UPDATE OF c`); err != nil {
			return err
		}
		if out, err = certificateIn(ctx, tx, home.ID, id, ""); err != nil {
			return err
		}
		if len(out.UsedBy) > 0 {
			return &api.Refusal{Status: http.StatusConflict, Body: object{"error": "This certificate is still used by " + strings.Join(out.UsedBy, ", ") + ". Take it from the listeners first.", "code": "IN_USE", "uses": out.UsedBy}}
		}
		if _, err := tx.Exec(ctx, `DELETE FROM balancer_certificates WHERE id = $1`, id); err != nil {
			return err
		}
		return out.told(c, tx, home, "delete")
	}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, data{out})
}

// certificatesIn returns the identifiers of the certificates that some listeners name.
func certificatesIn(all []listener) []string {
	out := []string{}
	for _, l := range all {
		out = append(out, l.Certificates...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// pemsOf opens certificates of a virtual datacenter for its machines, in the order of
// their identifiers. One of another vDC is not there, whoever named it.
func pemsOf(ctx context.Context, k *api.Kit, vdc string, ids []string) (map[string]certificate, error) {
	rows, err := k.DB.Query(ctx, `SELECT id, chain, key_enc FROM balancer_certificates WHERE vdc_id = $1 AND id = ANY($2)`, vdc, ids)
	if err != nil {
		return nil, fmt.Errorf("read the certificates of a balancer: %w", err)
	}
	out := map[string]certificate{}
	var id, chain, key string
	_, err = pgx.ForEachRow(rows, []any{&id, &chain, &key}, func() error {
		plain, err := k.Keys.Decrypt(key)
		if err != nil {
			return fmt.Errorf("open the key of the certificate %s: %w", id, err)
		}
		content := chain + plain
		out[id] = certificate{Sum: sumOf(content), Content: []byte(content)}
		return nil
	})
	if err == nil && len(out) < len(ids) {
		err = errors.New("A certificate of a listener is not there")
	}
	if err != nil {
		return nil, fmt.Errorf("read the certificates of a balancer: %w", err)
	}
	return out, nil
}
