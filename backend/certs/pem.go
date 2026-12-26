package certs

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Problem is what is wrong with a certificate or key that someone brings. It
// never has a part of it: a private key in the wrong field would end up in the
// answer and the log.
type Problem struct{ Code, Message string }

func (p *Problem) Error() string { return p.Message }

var (
	certificateBlock = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----`)
	privateBlock     = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----`)
)

// clean returns only the certificates in a text, each of which can be read.
// The column they go to is not encrypted, so nothing else may get there.
func clean(text, field string) (string, error) {
	if privateBlock.MatchString(text) {
		return "", &Problem{"private_key_in_certificate", "the " + field + " field contains a private key; paste only the certificate here and put the key in the private key field"}
	}
	blocks := certificateBlock.FindAllString(text, -1)
	if blocks == nil {
		return "", &Problem{"not_a_certificate", "the " + field + " field holds no PEM certificate"}
	}
	for i, block := range blocks {
		c, err := parse(block)
		if err == nil && strings.Count(block, "-----BEGIN") == 1 {
			// Written again, it holds nothing but the certificate.
			blocks[i] = strings.TrimSuffix(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), "\n")
		} else {
			message := "the " + field + " field is not a PEM certificate"
			if len(blocks) > 1 {
				message = fmt.Sprintf("block %d of the %s field is wrapped as a certificate but does not parse as one", i+1, field)
			}
			return "", &Problem{"not_a_certificate", message}
		}
	}
	return strings.Join(blocks, "\n") + "\n", nil
}

// parse reads the first certificate of a text.
func parse(text string) (*x509.Certificate, error) {
	block, _ := pem.Decode([]byte(text))
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, &Problem{"not_a_certificate", "not a PEM certificate"}
	}
	return x509.ParseCertificate(block.Bytes)
}

// readKey reads the private key in a text.
func readKey(text string) (crypto.Signer, error) {
	for rest := []byte(text); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			return nil, &Problem{"unreadable_key", "the private key cannot be read; it must be a PEM private key"}
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			return nil, &Problem{"passphrase_protected", "the private key is protected by a passphrase; decrypt it first"}
		}
		if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
			return key, nil
		}
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			if signer, ok := key.(crypto.Signer); ok {
				return signer, nil
			}
		}
		return nil, &Problem{"unreadable_key", "the private key is of a kind that cannot be used"}
	}
}

// check refuses a certificate that the listener could not serve: with the key
// of another, in a chain in the wrong order, or after its end. The texts of
// the certificates are clean.
func check(cert, chain, key string) (*x509.Certificate, error) {
	leaf, err := parse(cert)
	if err != nil {
		return nil, err
	}
	private, err := readKey(key)
	if err != nil {
		return nil, err
	}
	if public, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !public.Equal(private.Public()) {
		return nil, &Problem{"key_mismatch", "the private key does not match the certificate"}
	}
	child := leaf
	if chain != "" {
		for i, block := range certificateBlock.FindAllString(chain, -1) {
			parent, err := parse(block)
			if err != nil {
				return nil, err
			}
			if parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) != nil {
				return nil, &Problem{"broken_chain", fmt.Sprintf("certificate %d of the bundle is not signed by the one that follows it", i+1)}
			}
			child = parent
		}
	}
	if !leaf.NotAfter.After(time.Now()) {
		return nil, &Problem{"expired", "the certificate expired on " + leaf.NotAfter.UTC().Format("2006-01-02T15:04:05.000Z")}
	}
	return leaf, nil
}

// The fields of a certificate, as Node words them.

func fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return strings.ReplaceAll(fmt.Sprintf("% X", sum[:]), " ", ":")
}

func serial(c *x509.Certificate) string {
	return fmt.Sprintf("%X", c.SerialNumber.Bytes())
}

var attributes = map[string]string{
	"2.5.4.3": "CN", "2.5.4.4": "SN", "2.5.4.5": "serialNumber", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.9": "street", "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.12": "title",
	"2.5.4.17": "postalCode", "2.5.4.42": "GN", "2.5.4.46": "dnQualifier", "2.5.4.97": "organizationIdentifier",
	"1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC", "0.9.2342.19200300.100.1.1": "UID",
}

// names returns the parts of a subject or issuer, such as "CN=a", in order.
func names(raw []byte) []string {
	var sets []asn1.RawValue
	if _, err := asn1.Unmarshal(raw, &sets); err != nil {
		return nil
	}
	var out []string
	for _, set := range sets {
		var parts []string
		for rest := set.Bytes; len(rest) > 0; {
			var pair struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			var err error
			if rest, err = asn1.Unmarshal(rest, &pair); err != nil {
				return out
			}
			name := attributes[pair.Type.String()]
			if name == "" {
				name = pair.Type.String()
			}
			parts = append(parts, name+"="+escape(text(pair.Value)))
		}
		out = append(out, strings.Join(parts, " + "))
	}
	return out
}

func text(v asn1.RawValue) string {
	if v.Tag == asn1.TagBMPString {
		var s string
		if _, err := asn1.Unmarshal(v.FullBytes, &s); err == nil {
			return s
		}
	}
	if v.Tag == asn1.TagT61String {
		var s []rune
		for _, b := range v.Bytes {
			s = append(s, rune(b))
		}
		return string(s)
	}
	return string(bytes.ToValidUTF8(v.Bytes, []byte("\uFFFD")))
}

// escape marks what has a meaning in a name, as RFC 2253 has it.
func escape(value string) string {
	var b strings.Builder
	for i, r := range value {
		switch {
		case strings.ContainsRune(`,+"\<>;`, r), r == '#' && i == 0, r == ' ' && (i == 0 || i == len(value)-1):
			b.WriteString(`\` + string(r))
		case r < ' ' || r == 0x7f:
			fmt.Fprintf(&b, `\%02X`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

var subjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// altNames returns the names a certificate is for, in its own order.
func altNames(c *x509.Certificate) []string {
	out := []string{}
	for _, e := range c.Extensions {
		var all []asn1.RawValue
		if !e.Id.Equal(subjectAltName) {
			continue
		}
		if _, err := asn1.Unmarshal(e.Value, &all); err != nil {
			continue
		}
		for _, v := range all {
			switch v.Tag {
			case 1, 2, 6: // an email address, a name, a URL
				if len(v.Bytes) > 0 {
					out = append(out, string(v.Bytes))
				}
			case 7:
				if ip, ok := netip.AddrFromSlice(v.Bytes); ok {
					out = append(out, address(ip))
				}
			}
		}
	}
	return out
}

// address writes an IPv6 address in full, as OpenSSL does.
func address(ip netip.Addr) string {
	if ip.Is4() {
		return ip.String()
	}
	raw := ip.As16()
	parts := make([]string, 8)
	for i := range parts {
		parts[i] = fmt.Sprintf("%X", int(raw[2*i])<<8|int(raw[2*i+1]))
	}
	return strings.Join(parts, ":")
}

func commonName(c *x509.Certificate) string {
	for _, part := range names(c.RawSubject) {
		if name, ok := strings.CutPrefix(part, "CN="); ok && name != "" {
			return name
		}
	}
	if all := altNames(c); len(all) > 0 {
		return all[0]
	}
	return ""
}

// altNameExtension lists names in the order given. The names in the template
// of a certificate lose it.
func altNameExtension(names []string) (pkix.Extension, error) {
	var all []asn1.RawValue
	for _, name := range names {
		if ip, err := netip.ParseAddr(name); err == nil {
			all = append(all, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: ip.Unmap().AsSlice()})
		} else {
			all = append(all, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(name)})
		}
	}
	raw, err := asn1.Marshal(all)
	return pkix.Extension{Id: subjectAltName, Value: raw}, err
}

// Brought is a certificate that somebody brings for something else than ProxCenter's own
// address, with its key. It has been checked: the key fits, each one of the chain signed
// the one before it, and it has not ended.
type Brought struct {
	Leaf  *x509.Certificate
	Chain []*x509.Certificate // what follows it
	Key   crypto.Signer
}

// Read reads one. The certificate may bring its chain along. An error is a *Problem, and
// never has a part of what was brought.
func Read(cert, chain, key string) (b Brought, err error) {
	text, err := clean(cert, "certificate")
	if err != nil {
		return b, err
	}
	if strings.TrimSpace(chain) != "" {
		more, err := clean(chain, "chain")
		if err != nil {
			return b, err
		}
		text += more
	}
	blocks := certificateBlock.FindAllString(text, -1)
	if b.Leaf, err = check(blocks[0], strings.Join(blocks[1:], "\n"), key); err != nil {
		return b, err
	}
	for _, block := range blocks[1:] {
		c, err := parse(block)
		if err != nil {
			return b, err
		}
		b.Chain = append(b.Chain, c)
	}
	b.Key, err = readKey(key)
	return b, err
}
