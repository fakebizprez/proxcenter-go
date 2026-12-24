package dns

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dynamic updates (RFC 2136) signed with a shared key (TSIG, RFC 8945), as
// nsupdate sends them. The few messages this needs are written by hand.

const (
	typeSOA   = 6
	typeTXT   = 16
	typeTSIG  = 250
	classIN   = 1
	classNONE = 254
	classANY  = 255

	flagAnswer        = 0x8000
	flagAuthoritative = 0x0400
	flagTruncated     = 0x0200
	opUpdate          = 5 << 11

	fudge = 300 // seconds that the clocks may differ
)

var algorithms = map[string]func() hash.Hash{
	"hmac-sha1": sha1.New, "hmac-sha224": sha256.New224, "hmac-sha256": sha256.New, "hmac-sha384": sha512.New384, "hmac-sha512": sha512.New,
}

func updateError(format string, args ...any) error {
	return fmt.Errorf("RFC 2136: "+format, args...)
}

var be = binary.BigEndian

func u16(b []byte, n int) []byte { return be.AppendUint16(b, uint16(n)) }

// appendName writes a name without compression and in lower case.
func appendName(b []byte, name string) ([]byte, error) {
	start := len(b)
	if name = strings.ToLower(strings.TrimSuffix(name, ".")); name != "" {
		for label := range strings.SplitSeq(name, ".") {
			if label == "" || len(label) > 63 {
				return nil, updateError("%q is not a valid DNS name", name)
			}
			b = append(append(b, byte(len(label))), label...)
		}
	}
	if b = append(b, 0); len(b)-start > 255 {
		return nil, updateError("%q is longer than a DNS name may be", name)
	}
	return b, nil
}

func header(id, flags int, counts ...int) []byte {
	b := u16(u16(nil, id), flags)
	for _, n := range counts {
		b = u16(b, n)
	}
	return b
}

// question asks a server about a zone. It must answer from what it holds
// itself, so recursion is not asked for.
func question(id int, zone string) ([]byte, error) {
	b, err := appendName(header(id, 0, 1, 0, 0, 0), zone)
	if err != nil {
		return nil, err
	}
	return u16(u16(b, typeSOA), classIN), nil
}

// change adds one value to a name, or removes just that one.
func change(id int, zone, name, value string, add bool) ([]byte, error) {
	b, err := appendName(header(id, opUpdate, 1, 0, 1, 0), zone)
	if err != nil {
		return nil, err
	}
	if b, err = appendName(u16(u16(b, typeSOA), classIN), name); err != nil {
		return nil, err
	}
	class, ttl := classNONE, 0
	if add {
		class, ttl = classIN, 60
	}
	var text []byte
	for part := range slices.Chunk([]byte(value), 255) {
		text = append(append(text, byte(len(part))), part...)
	}
	b = be.AppendUint32(u16(u16(b, typeTXT), class), uint32(ttl))
	return append(u16(b, len(text)), text...), nil
}

// tsigKey signs messages.
type tsigKey struct {
	name, algorithm string
	secret          []byte
}

// signature is what a TSIG record says.
type signature struct {
	signed     uint64 // 48 bits of seconds
	fudge, err int
	mac, other []byte
	start      int // of the record in the message
}

func u48(b []byte, n uint64) []byte { return be.AppendUint32(u16(b, int(n>>32)), uint32(n)) }

// mac signs a message as it is without its TSIG record. The answer to a
// request also covers the signature of the request.
func (k tsigKey) mac(message []byte, s signature, request []byte) []byte {
	h := hmac.New(algorithms[k.algorithm], k.secret)
	if request != nil {
		h.Write(append(u16(nil, len(request)), request...))
	}
	h.Write(message)
	b, _ := appendName(nil, k.name)
	b, _ = appendName(be.AppendUint32(u16(b, classANY), 0), k.algorithm)
	b = u16(u16(u48(b, s.signed), s.fudge), s.err)
	h.Write(append(u16(b, len(s.other)), s.other...))
	return h.Sum(nil)
}

// sign adds a TSIG record to a message.
func (k tsigKey) sign(message []byte, now time.Time) (signed, mac []byte, err error) {
	s := signature{signed: uint64(now.Unix()), fudge: fudge}
	mac = k.mac(message, s, nil)
	data, err := appendName(nil, k.algorithm)
	if err != nil {
		return nil, nil, err
	}
	data = append(u16(u16(u48(data, s.signed), s.fudge), len(mac)), mac...)
	data = u16(u16(append(data, message[:2]...), 0), 0)
	if signed, err = appendName(slices.Clone(message), k.name); err != nil {
		return nil, nil, err
	}
	signed = be.AppendUint32(u16(u16(signed, typeTSIG), classANY), 0)
	signed = append(u16(signed, len(data)), data...)
	be.PutUint16(signed[10:], be.Uint16(signed[10:])+1)
	return signed, mac, nil
}

type record struct {
	name        string
	kind, class int
	start       int // of the record
	data, end   int // of its data
}

type message struct {
	raw            []byte
	flags, code    int
	answers, extra []record
}

var errMalformed = errors.New("RFC 2136: malformed answer")

// readName reads a name, which can point to an earlier one.
func readName(raw []byte, at int) (name string, next int, err error) {
	var labels []string
	next = -1
	for jumps := 0; ; {
		if at >= len(raw) {
			return "", 0, errMalformed
		}
		n := int(raw[at])
		switch {
		case n == 0:
			if next < 0 {
				next = at + 1
			}
			return strings.Join(labels, "."), next, nil
		case n&0xc0 == 0xc0:
			if jumps++; at+1 >= len(raw) || jumps > 64 {
				return "", 0, errMalformed
			}
			if next < 0 {
				next = at + 2
			}
			at = n&0x3f<<8 | int(raw[at+1])
		case n&0xc0 != 0 || at+1+n > len(raw):
			return "", 0, errMalformed
		default:
			labels = append(labels, strings.ToLower(string(raw[at+1:at+1+n])))
			at += 1 + n
		}
	}
}

func read(raw []byte) (*message, error) {
	if len(raw) < 12 {
		return nil, errMalformed
	}
	m := &message{raw: raw, flags: int(be.Uint16(raw[2:]))}
	m.code = m.flags & 0xf
	at := 12
	for range be.Uint16(raw[4:]) {
		_, next, err := readName(raw, at)
		if err != nil || next+4 > len(raw) {
			return nil, errMalformed
		}
		at = next + 4
	}
	for section := range 3 {
		for range be.Uint16(raw[6+2*section:]) {
			name, next, err := readName(raw, at)
			if err != nil || next+10 > len(raw) {
				return nil, errMalformed
			}
			r := record{name: name, kind: int(be.Uint16(raw[next:])), class: int(be.Uint16(raw[next+2:])), start: at, data: next + 10}
			if r.end = r.data + int(be.Uint16(raw[next+8:])); r.end > len(raw) {
				return nil, errMalformed
			}
			switch section {
			case 0:
				m.answers = append(m.answers, r)
			case 2:
				m.extra = append(m.extra, r)
			}
			at = r.end
		}
	}
	return m, nil
}

// signature returns the TSIG record, which is the last one, or nil.
func (m *message) signature() (*signature, error) {
	if len(m.extra) == 0 || m.extra[len(m.extra)-1].kind != typeTSIG {
		return nil, nil
	}
	r := m.extra[len(m.extra)-1]
	_, at, err := readName(m.raw, r.data)
	if err != nil || at+10 > r.end {
		return nil, errMalformed
	}
	b := m.raw[at:r.end]
	s := &signature{signed: uint64(be.Uint16(b))<<32 | uint64(be.Uint32(b[2:])), fudge: int(be.Uint16(b[6:])), start: r.start}
	n := int(be.Uint16(b[8:]))
	if b = b[10:]; len(b) < n+6 {
		return nil, errMalformed
	}
	s.mac, b = b[:n], b[n:]
	s.err = int(be.Uint16(b[2:]))
	if n = int(be.Uint16(b[4:])); len(b) < 6+n {
		return nil, errMalformed
	}
	s.other = b[6 : 6+n]
	return s, nil
}

// updater is a server that takes signed updates.
type updater struct {
	host  string
	port  string
	key   tsigKey
	zone  string // empty to look for it
	zones map[string]string
	// udp and tcp are how long to wait for an answer.
	udp, tcp time.Duration
}

var isBase64 = regexp.MustCompile(`^[A-Za-z0-9+/]+=*$`)

func openUpdate(c map[string]string, _ *http.Client) (server, error) {
	host, port, err := splitServer(c["server"])
	if err != nil {
		return nil, err
	}
	u := &updater{host: host, port: port, zones: map[string]string{}, udp: 5 * time.Second, tcp: 10 * time.Second,
		zone: strings.ToLower(strings.TrimSuffix(c["zone"], ".")),
		key:  tsigKey{name: strings.ToLower(strings.TrimSuffix(c["keyName"], ".")), algorithm: strings.ToLower(c["keyAlgorithm"])}}
	if algorithms[u.key.algorithm] == nil {
		return nil, updateError("unsupported key algorithm %q", u.key.algorithm)
	}
	text := spaces.ReplaceAllString(c["keySecret"], "")
	if isBase64.MatchString(text) {
		u.key.secret, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(text, "="))
	}
	if len(u.key.secret) == 0 || err != nil {
		return nil, updateError(`the key secret is not base64 (what "tsig-keygen" prints after "secret")`)
	}
	return u, nil
}

// splitServer reads host, host:port or [address]:port.
func splitServer(text string) (host, port string, err error) {
	text = strings.TrimSpace(text)
	host, port = text, "53"
	if ip, err := netip.ParseAddr(text); err != nil || !ip.Is6() {
		if inner, ok := strings.CutPrefix(text, "["); ok {
			var after string
			if host, after, ok = strings.Cut(inner, "]"); !ok || after != "" && after[0] != ':' {
				host = ""
			} else if after != "" {
				port = after[1:]
			}
		} else if i := strings.LastIndex(text, ":"); i >= 0 {
			host, port = text[:i], text[i+1:]
		}
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 || host == "" {
		return "", "", updateError("%q is not a valid server (host, host:port or [ipv6]:port)", text)
	}
	return host, port, nil
}

func (u *updater) where() string { return u.host + ":" + u.port }

// exchange sends a message and returns the answer. It takes UDP, and TCP when
// that does not do.
func (u *updater) exchange(ctx context.Context, m []byte) (*message, error) {
	address := net.JoinHostPort(u.host, u.port)
	failure := "skipped, message too big"
	if len(m) <= 512 {
		answer, err := ask(ctx, "udp", address, m, u.udp)
		if err == nil && answer.flags&flagTruncated == 0 {
			return answer, nil
		}
		if failure = "truncated answer"; err != nil {
			failure = err.Error()
		}
	}
	answer, err := ask(ctx, "tcp", address, m, u.tcp)
	if err != nil {
		return nil, updateError("%s unreachable (udp: %s; tcp: %w)", u.where(), failure, err)
	}
	return answer, nil
}

func ask(ctx context.Context, network, address string, m []byte, longest time.Duration) (*message, error) {
	ctx, cancel := context.WithTimeout(ctx, longest)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	until, _ := ctx.Deadline()
	_ = conn.SetDeadline(until)
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	if network == "tcp" {
		m = append(u16(nil, len(m)), m...)
	}
	if _, err := conn.Write(m); err != nil {
		return nil, err
	}
	for {
		var raw []byte
		if network == "tcp" {
			var size [2]byte
			if _, err := io.ReadFull(conn, size[:]); err != nil {
				return nil, err
			}
			raw = make([]byte, be.Uint16(size[:]))
			if _, err := io.ReadFull(conn, raw); err != nil {
				return nil, err
			}
		} else {
			raw = make([]byte, 64<<10)
			n, err := conn.Read(raw)
			if err != nil {
				return nil, err
			}
			raw = raw[:n]
		}
		id := m
		if network == "tcp" {
			id = m[2:]
		}
		if len(raw) < 4 || raw[0] != id[0] || raw[1] != id[1] || be.Uint16(raw[2:])&flagAnswer == 0 {
			if network == "tcp" {
				return nil, errMalformed
			}
			continue // not the answer to this message
		}
		return read(raw)
	}
}

func newID() int {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return int(be.Uint16(b[:]))
}

// signed sends a message with a signature and checks the answer. It says
// whether the answer has a signature as well.
func (u *updater) signed(ctx context.Context, m []byte, zone, what string) (bool, error) {
	request, mac, err := u.key.sign(m, time.Now())
	if err != nil {
		return false, err
	}
	answer, err := u.exchange(ctx, request)
	if err != nil {
		return false, err
	}
	s, err := answer.signature()
	switch {
	case err != nil:
		return false, err
	case s != nil && s.err != 0:
		return false, updateError("%s", u.wordKey(s.err))
	case answer.code != 0:
		return false, updateError("%s", u.wordCode(answer.code, zone, what))
	case s == nil:
		return false, nil
	}
	body := slices.Clone(answer.raw[:s.start])
	be.PutUint16(body[10:], be.Uint16(body[10:])-1)
	if !hmac.Equal(s.mac, u.key.mac(body, *s, mac)) {
		return false, updateError("the answer of %s carries a TSIG signature that does not verify with key %q", u.where(), u.key.name)
	}
	return true, nil
}

func (u *updater) wordKey(code int) string {
	switch code {
	case 17:
		return fmt.Sprintf("the server does not know the key %q (BADKEY)", u.key.name)
	case 16:
		return fmt.Sprintf("the server rejected the signature made with key %q (BADSIG): the secret or the algorithm does not match", u.key.name)
	case 18:
		return fmt.Sprintf("the server rejected the signature time (BADTIME): its clock and this host's differ by more than %d s", fudge)
	case 22:
		return "the server rejected the TSIG signature (BADTRUNC)"
	}
	return fmt.Sprintf("the server rejected the TSIG signature (error %d)", code)
}

var codes = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE"}

func codeName(code int) string {
	if code < len(codes) {
		return codes[code]
	}
	return fmt.Sprintf("RCODE %d", code)
}

const (
	theUpdate = "the update of "
	theQuery  = "the signed SOA query for "
)

func (u *updater) wordCode(code int, zone, what string) string {
	where := u.where()
	switch code {
	case 1:
		return fmt.Sprintf("%s could not parse %s%s (FORMERR)", where, what, zone)
	case 2:
		return fmt.Sprintf("%s failed on %s%s (SERVFAIL): see its log (zone not writable, journal, or a frozen zone)", where, what, zone)
	case 4:
		return where + " does not implement dynamic updates (NOTIMP)"
	case 5:
		if what == theUpdate {
			return fmt.Sprintf("%s refused %s%s (REFUSED): key %q is not allowed to change TXT records there (allow-update / update-policy)", where, what, zone, u.key.name)
		}
		return fmt.Sprintf("%s refused %s%s (REFUSED): check allow-query for this key or this address", where, what, zone)
	case 9:
		return fmt.Sprintf("%s is not authoritative for %s (NOTAUTH): updates must go to the zone's primary", where, zone)
	case 10:
		return fmt.Sprintf("the name is outside the zone %s (NOTZONE): set the zone field to the zone that holds it", zone)
	}
	return fmt.Sprintf("%s answered %s to %s%s", where, codeName(code), what, zone)
}

// zoneOf returns the zone of a name: the longest one the server answers for
// itself.
func (u *updater) zoneOf(ctx context.Context, name string) (string, error) {
	if u.zone != "" {
		if name != u.zone && !strings.HasSuffix(name, "."+u.zone) {
			return "", fmt.Errorf("%s is not inside the zone %s", name, u.zone)
		}
		return u.zone, nil
	}
	if zone := u.zones[name]; zone != "" {
		return zone, nil
	}
	var seen []string
	for _, zone := range candidates(name) {
		q, err := question(newID(), zone)
		if err != nil {
			return "", err
		}
		answer, err := u.exchange(ctx, q)
		if err != nil {
			return "", err
		}
		own := answer.flags&flagAuthoritative != 0
		if own && slices.ContainsFunc(answer.answers, func(r record) bool { return r.kind == typeSOA && r.class == classIN && r.name == zone }) {
			u.zones[name] = zone
			return zone, nil
		}
		note := zone + ": " + codeName(answer.code)
		if !own {
			note += ", not authoritative"
		}
		seen = append(seen, note)
	}
	return "", updateError("%s serves no zone above %s (%s); fill in the zone field if it should", u.where(), name, cmp.Or(strings.Join(seen, "; "), "none"))
}

func (u *updater) update(ctx context.Context, name, value string, add bool) (bool, error) {
	zone, err := u.zoneOf(ctx, name)
	if err != nil {
		return false, err
	}
	m, err := change(newID(), zone, name, value, add)
	if err != nil {
		return false, err
	}
	return u.signed(ctx, m, zone, theUpdate)
}

func (u *updater) add(ctx context.Context, name, value string) error {
	signed, err := u.update(ctx, name, value, true)
	if err == nil && !signed {
		err = updateError("%s accepted the update without signing its answer; an unsigned answer to a signed update is not trusted", u.where())
	}
	return err
}

func (u *updater) remove(ctx context.Context, name, value string) error {
	_, err := u.update(ctx, name, value, false)
	return err
}

// check cannot tell whether the key may change the record: the first order
// does.
func (u *updater) check(ctx context.Context, name string) error {
	zone, err := u.zoneOf(ctx, name)
	if err != nil {
		return err
	}
	m, err := question(newID(), zone)
	if err != nil {
		return err
	}
	_, err = u.signed(ctx, m, zone, theQuery)
	return err
}
