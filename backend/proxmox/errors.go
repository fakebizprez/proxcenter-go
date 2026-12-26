package proxmox

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"syscall"
)

// StatusError is an answer Proxmox gave that is not a result: a status other
// than 2xx, or a body that is not JSON. The host works, so it is never a
// reason to try another node.
type StatusError struct {
	Status  int
	Message string // as Node words it, with the body Proxmox sent
}

func (e *StatusError) Error() string { return e.Message }

// MaybeDone reports whether Proxmox may have done, or may still do, what a
// request asked although it failed: it got no answer, or a proxy answered
// instead. pveproxy says 595 when it could not reach the node, so then nothing
// happened, and 596 to 599 when the node did not answer in time.
func MaybeDone(err error) bool {
	var lost *ConnError
	if errors.As(err, &lost) {
		return lost.Sent
	}
	var e *StatusError
	if !errors.As(err, &e) {
		return false
	}
	switch s := e.Status; {
	case s >= 200 && s < 300: // done, but the answer cannot be read
		return true
	case s == http.StatusBadGateway, s == http.StatusGatewayTimeout:
		return true
	default:
		return s >= 596 && s <= 599
	}
}

// Silent reports whether nobody can ask the node: there was no answer, or pveproxy could
// not reach it.
func Silent(err error) bool {
	var lost *ConnError
	var no *StatusError
	return errors.As(err, &lost) || errors.As(err, &no) && no.Status >= 595 && no.Status <= 599
}

// Class says what a failed request tells about the host.
type Class string

// Classes of failure.
const (
	Unreachable    Class = "hard-network"     // refused, reset, no route or unknown name
	ConnectTimeout Class = "connect-timeout"  // the connection was never made
	NoAnswer       Class = "response-timeout" // the time for the request ran out
	CallerLeft     Class = "caller-abort"     // the caller's context was cancelled
	Other          Class = "application"      // anything else, such as a refused certificate
)

// ConnError is a request that got no answer.
type ConnError struct {
	Class   Class
	Message string
	// Sent means Proxmox may have received the request, so a change must not
	// be sent again.
	Sent bool

	code  string
	cause error
}

func (e *ConnError) Error() string { return e.Message }
func (e *ConnError) Unwrap() error { return e.cause }

func classOf(err error) Class {
	var e *ConnError
	if errors.As(err, &e) {
		return e.Class
	}
	return Other
}

const timedOut = "The operation was aborted due to timeout"

var errnoNames = map[syscall.Errno]string{
	syscall.ECONNREFUSED: "ECONNREFUSED",
	syscall.EHOSTUNREACH: "EHOSTUNREACH",
	syscall.ECONNRESET:   "ECONNRESET",
	syscall.ENETUNREACH:  "ENETUNREACH",
	syscall.ETIMEDOUT:    "ETIMEDOUT",
	syscall.EHOSTDOWN:    "EHOSTDOWN",
	syscall.EPIPE:        "EPIPE",
}

// networkError words a failure of the socket as Node does. When a name has
// several addresses, Node's message is empty; here it names the first failure.
func networkError(err error) *ConnError {
	var known *ConnError
	if errors.As(err, &known) {
		return known
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		if !dns.IsNotFound && (dns.IsTemporary || dns.IsTimeout) {
			return &ConnError{Class: Other, code: "EAI_AGAIN", Message: "getaddrinfo EAI_AGAIN " + dns.Name, cause: err}
		}
		return &ConnError{Class: Unreachable, code: "ENOTFOUND", Message: "getaddrinfo ENOTFOUND " + dns.Name, cause: err}
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errnoNames[errno] != "" {
		e := &ConnError{Class: Unreachable, code: errnoNames[errno], cause: err}
		switch errno {
		case syscall.ETIMEDOUT:
			e.Class = ConnectTimeout
		case syscall.EHOSTDOWN, syscall.EPIPE:
			e.Class = Other
		}
		e.Message = "read " + e.code
		var op *net.OpError
		if errors.As(err, &op) {
			switch {
			case op.Op == "dial" && op.Addr != nil:
				e.Message = "connect " + e.code + " " + op.Addr.String()
			case op.Op == "write":
				e.Message = "write " + e.code
			}
		}
		return e
	}
	// The transport has no exported error for an idle connection that closed.
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || strings.Contains(err.Error(), "server closed idle connection") {
		return &ConnError{Class: Other, Message: "other side closed", cause: err}
	}
	return &ConnError{Class: Other, Message: err.Error(), cause: err}
}

// contextError is the failure of a request whose context has ended.
func contextError(err error) *ConnError {
	if errors.Is(err, context.DeadlineExceeded) {
		return &ConnError{Class: NoAnswer, Message: timedOut, cause: err}
	}
	return &ConnError{Class: CallerLeft, Message: "This operation was aborted", cause: err}
}

// isRefusal reports whether Proxmox refused in so many words, so that asking
// again gets the same answer.
func isRefusal(err error) bool {
	var e *StatusError
	return errors.As(err, &e) && e.Status >= http.StatusBadRequest && e.Status < http.StatusInternalServerError
}

// PBSErrorText is the part of a Proxmox Backup Server refusal that a user can
// read, without the status and path.
func PBSErrorText(err error) string {
	raw := err.Error()
	m := pbsRefusal.FindStringSubmatch(raw)
	if m == nil {
		return raw
	}
	body := strings.TrimSpace(m[1])
	if text := strings.TrimSpace(messageOf(body)); text != "" {
		return text
	}
	if body == "" {
		return raw
	}
	return body
}
