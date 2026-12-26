package balancers

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// fixed is text of this program. Go makes one from a constant by itself, and from
// nothing else. So what somebody typed in cannot become part of a line, unless
// somebody converts it, and a test finds that.
type fixed string

// value is what can stand in a line besides that: one word of a kind that cannot
// say more than it should. What is wrong gives no word at all.
type value interface{ word() string }

type (
	number   int
	address  netip.Addr
	network  netip.Prefix
	digest   string // a SHA-256
	identity string // one that the server made
	location string // what a check asks for
	hostname string
	card     string // the name of a network card inside a machine
	proxy    string // for apt
)

// socket is an address with a port.
type socket struct {
	at   netip.Addr
	port int
}

var (
	digestForm   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	identityForm = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)
	locationForm = regexp.MustCompile(`^/[A-Za-z0-9/._~%?=&+,:@-]{0,199}$`)
	hostnameForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	cardForm     = regexp.MustCompile(`^[a-z][a-z0-9]{1,14}$`)
	wordForm     = regexp.MustCompile(`^[A-Za-z0-9/._~%?=&+,:@-]+$`)
)

const (
	longestName = 253 // of a host
	highestPort = 65535
)

func (n number) word() string {
	if n < 0 {
		return ""
	}
	return strconv.Itoa(int(n))
}

func (a address) word() string {
	ip := netip.Addr(a)
	if !ip.Is4() || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

func (n network) word() string {
	p := netip.Prefix(n)
	if !p.IsValid() || !p.Addr().Is4() {
		return ""
	}
	return p.String()
}

func (s socket) word() string {
	host := address(s.at).word()
	if host == "" || s.port < 1 || s.port > highestPort {
		return ""
	}
	return host + ":" + strconv.Itoa(s.port)
}

func (d digest) word() string   { return ifFits(digestForm, string(d)) }
func (i identity) word() string { return ifFits(identityForm, string(i)) }
func (l location) word() string { return ifFits(locationForm, string(l)) }
func (c card) word() string     { return ifFits(cardForm, string(c)) }
func (p proxy) word() string    { return ifFits(proxyForm, string(p)) }

func (h hostname) word() string {
	if len(h) > longestName {
		return ""
	}
	return ifFits(hostnameForm, string(h))
}

func ifFits(form *regexp.Regexp, text string) string {
	if !form.MatchString(text) {
		return ""
	}
	return text
}

// lines is a file that grows by whole lines.
type lines struct {
	text strings.Builder
	err  error
}

// add writes one line. Each %s in form is one value.
func (l *lines) add(form fixed, values ...value) {
	words := make([]any, len(values))
	for i, v := range values {
		word := v.word()
		if !wordForm.MatchString(word) && l.err == nil {
			l.err = fmt.Errorf("the configuration of a balancer cannot have this %T: %q", v, fmt.Sprint(v))
		}
		words[i] = word
	}
	l.text.WriteString(fmt.Sprintf(string(form), words...) + "\n")
}

// sumOf is the SHA-256 of a text, as sha256sum writes it.
func sumOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}
