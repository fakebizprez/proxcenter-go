package k8sbricks

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sinfra"
)

// DatabaseOptions say which addresses databases get: a range for the MetalLB of
// ProxCenter, or the name of a pool that a MetalLB of others has.
type DatabaseOptions struct {
	Range   string `json:"range,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	Gateway string `json:"gateway,omitempty"`
	Pool    string `json:"pool,omitempty"`
}

// DatabasePool is the pool with the range of DatabaseOptions.
const DatabasePool = "pxc-databases"

func (o *DatabaseOptions) formed() bool {
	if len(o.Range) > 100 || len(o.CIDR) > 40 || len(o.Gateway) > 40 {
		return false
	}
	if o.Pool != "" {
		return *o == DatabaseOptions{Pool: o.Pool} && k8s.ValidNamespace(o.Pool)
	}
	return o.Range != "" && o.CIDR != ""
}

func checkDatabases(c *api.Call, cl *k8s.Cluster, d *k8sinfra.Detection, bricks []k8sinfra.Brick, o *DatabaseOptions) error {
	client, err := cl.Client()
	if err != nil {
		return err
	}
	switch {
	case d.MetalLB == "absent":
		return conflict("no_metallb")
	case d.MetalLB == "foreign" && o.Pool == "":
		return bad("pool_required")
	case d.MetalLB == "foreign":
		pools, err := client.List(c.Context(), "/apis/metallb.io/v1beta1/ipaddresspools", url.Values{"limit": {"500"}})
		if err != nil {
			return errUnreachable
		}
		for _, p := range pools.Items {
			if k8s.Name(p) == o.Pool {
				return nil
			}
		}
		return bad("unknown_pool")
	case o.Range == "":
		return bad("range_required")
	}
	span, _ := parseRange(o.Range)
	if other, ok := rangeOf(bricks, "metallb"); ok && other.meets(span) {
		return errRangeInUse
	}
	if err := span.refused(o.CIDR, reservedIn(cl, d, o.Gateway)); err != nil {
		return err
	}
	// A database keeps its address as long as it is there.
	services, err := client.All(c.Context(), "/api/v1/services", nil)
	if err != nil {
		return errUnreachable
	}
	for _, s := range services.Items {
		if k8s.Text(s, "metadata", "annotations", "metallb.io/address-pool") != DatabasePool {
			continue
		}
		for _, in := range k8s.Items(s, "status", "loadBalancer", "ingress") {
			if a, err := netip.ParseAddr(k8s.Text(in, "ip")); err == nil && !span.Has(a) {
				return refuse(http.StatusBadRequest, "range_conflict", map[string]any{"reason": "address_in_use", "address": a.String()})
			}
		}
	}
	return nil
}

// databasesOf names all databases of a cluster, also those that ProxCenter did not
// make.
func databasesOf(ctx context.Context, client *k8s.Client) ([]string, error) {
	all, err := client.All(ctx, "/apis/postgresql.cnpg.io/v1/clusters", nil)
	if k8s.IsNotFound(err) {
		return nil, nil
	}
	var names []string
	for _, o := range all.Items {
		names = append(names, k8s.Namespace(o)+"/"+k8s.Name(o))
	}
	return names, err
}

func noDatabases(c *api.Call, cl *k8s.Cluster) error {
	client, err := cl.Client()
	if err != nil {
		return err
	}
	names, err := databasesOf(c.Context(), client)
	if err != nil {
		return errUnreachable // nobody knows whether one is there
	}
	if len(names) > 0 {
		return refuse(http.StatusConflict, "databases_exist", map[string]any{"databases": names})
	}
	return nil
}

func (w *work) noDatabases() error {
	names, err := databasesOf(w.Context(), w.client)
	if err == nil && len(names) > 0 {
		err = fmt.Errorf("the cluster has %d databases by now, such as %s. The operator stays", len(names), names[0])
	}
	return err
}

// The operator and the plugin show each other a certificate, and each trusts exactly
// the one that it finds in the Secret of the other. The names are those of the chart.
var pairs = []struct {
	secret, name string
	usage        x509.ExtKeyUsage
}{
	{"barman-cloud-server-tls", "barman-cloud", x509.ExtKeyUsageServerAuth},
	{"barman-cloud-client-tls", "barman-cloud-client", x509.ExtKeyUsageClientAuth},
}

const (
	lasts   = 3650 // days, of a certificate
	soon    = 365  // days before its end, when an installation makes a new one
	secrets = "/api/v1/namespaces/cnpg-system/secrets"
)

// certificates makes what cert-manager would make for the plugin, without having to
// be in the cluster.
func (w *work) certificates() error {
	if err := w.addOn.Space(w.Through(), w.client); err != nil {
		return err
	}
	for _, p := range pairs {
		have, err := w.client.Get(w.Context(), k8s.Path(secrets, p.secret))
		if err != nil && !k8s.IsNotFound(err) {
			return err
		}
		if err == nil && k8s.Ours(have) && good(have, p.name) {
			continue
		}
		cert, key, err := newPair(p.name, p.usage)
		if err != nil {
			return err
		}
		if _, err := w.client.WriteSecret(w.Through(), k8s.Object{"type": "kubernetes.io/tls", "metadata": k8s.Object{"name": p.secret, "namespace": w.addOn.Namespace},
			"data": k8s.Object{"tls.crt": base64.StdEncoding.EncodeToString(cert), "tls.key": base64.StdEncoding.EncodeToString(key)}}); err != nil {
			return fmt.Errorf("the certificate %s: %w", p.secret, err)
		}
		w.Say("Made the certificate %s for ten years.", p.secret)
	}
	return nil
}

func pairOf(secret k8s.Object) (cert, key []byte) {
	cert, _ = base64.StdEncoding.DecodeString(k8s.Text(secret, "data", "tls.crt"))
	key, _ = base64.StdEncoding.DecodeString(k8s.Text(secret, "data", "tls.key"))
	return cert, key
}

// good reports whether a certificate can still be used for a while.
func good(secret k8s.Object, name string) bool {
	pair, err := tls.X509KeyPair(pairOf(secret))
	return err == nil && pair.Leaf.Subject.CommonName == name && time.Now().AddDate(0, 0, soon).Before(pair.Leaf.NotAfter)
}

func newPair(name string, usage x509.ExtKeyUsage) (cert, key []byte, err error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	number, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now().UTC()
	about := &x509.Certificate{SerialNumber: number, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(0, 0, lasts),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}, BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, about, about, private.Public(), private)
	if err != nil {
		return nil, nil, err
	}
	hidden, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: hidden}), nil
}

// mark changes with the certificates. In the notes of the pods it makes both programs
// start again, because the operator reads a new certificate only when it starts.
func (w *work) mark() (string, error) {
	var all bytes.Buffer
	for _, p := range pairs {
		secret, err := w.client.Get(w.Context(), k8s.Path(secrets, p.secret))
		if err != nil {
			return "", err
		}
		cert, _ := pairOf(secret)
		all.Write(cert)
	}
	sum := sha256.Sum256(all.Bytes())
	return hex.EncodeToString(sum[:8]), nil
}

// twice are values that both charts know. The operator does nothing for a database
// while it or the plugin is away, not even replace a lost primary. So there are two of
// each, on two nodes where there are as many.
func twice(chart, mark string) map[string]any {
	return map[string]any{
		"replicaCount":   2,
		"podAnnotations": map[string]any{"proxcenter.io/certificates": mark},
		"resources":      map[string]any{"requests": map[string]any{"cpu": "100m", "memory": "200Mi"}},
		"topologySpreadConstraints": []any{map[string]any{"maxSkew": 1, "topologyKey": "kubernetes.io/hostname", "whenUnsatisfiable": "ScheduleAnyway",
			"labelSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": chart}}}},
	}
}

// operator returns the values of the operator. With its own 90 days, the certificate
// that a tenant saved would stop working every three months.
func (w *work) operator() (map[string]any, error) {
	mark, err := w.mark()
	v := twice("cloudnative-pg", mark)
	v["config"] = map[string]any{"data": map[string]any{"CERTIFICATE_DURATION": fmt.Sprint(lasts)}}
	return v, err
}

func (w *work) plugin() error {
	mark, err := w.mark()
	if err != nil {
		return err
	}
	v := twice("plugin-barman-cloud", mark)
	v["certificate"] = map[string]any{"createClientCertificate": false, "createServerCertificate": false, "createIssuer": false}
	return w.put(barman, v)
}

func (w *work) plugged() error { return w.runs(barman) }

// addresses gives databases a pool of their own. A MetalLB of others has one.
func (w *work) addresses() error {
	if w.Databases.Pool != "" {
		w.Say("Databases get their addresses from the pool %s.", w.Databases.Pool)
		return nil
	}
	return w.hand(DatabasePool, w.Databases.Range)
}

// unplug takes the plugin away before the operator, unless there are databases.
func (w *work) unplug() error {
	if err := w.noDatabases(); err != nil {
		return err
	}
	return barman.Remove(w.Run, w.client)
}

// clear takes away what the charts did not make.
func (w *work) clear() error {
	paths := []string{metallbObjects + "l2advertisements/" + DatabasePool, metallbObjects + "ipaddresspools/" + DatabasePool}
	for _, p := range pairs {
		paths = append(paths, secrets+"/"+p.secret)
	}
	for _, path := range paths {
		have, err := w.client.Get(w.Context(), path)
		if err == nil && k8s.Ours(have) {
			err = w.client.Delete(w.Through(), path)
		}
		if err != nil && !k8s.IsNotFound(err) {
			return err
		}
	}
	w.Say("The namespace “%s” and the kinds of the operator stay. Deleting a kind would delete every database.", w.addOn.Namespace)
	return nil
}
