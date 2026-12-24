package console

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/socket"
)

const (
	// maxAnswer is the largest message Proxmox may send: a picture of a whole
	// screen is large.
	maxAnswer = 100 << 20
	// dialTime is how long Proxmox may take to accept a console.
	dialTime = 20 * time.Second
)

// Close codes a page knows from Node.
const (
	noSession     websocket.StatusCode = 4001
	proxmoxFailed websocket.StatusCode = 4003
)

// ending is how the WebSocket of the browser is closed.
type ending struct {
	code   websocket.StatusCode
	reason string
}

func (e *ending) Error() string { return e.reason }

// far is the end of a console at Proxmox. One goroutine receives while another
// sends. An error of receive that is an ending is told to the browser.
type far interface {
	send(ctx context.Context, kind websocket.MessageType, data []byte) error
	receive(ctx context.Context) (websocket.MessageType, []byte, error)
	close()
}

// connect answers the WebSocket of a console.
func (s *consoles) connect(k kind) func(*api.Call) error {
	return func(c *api.Call) error {
		browser := socket.Accept(c, socket.MaxFrame)
		if browser == nil {
			return nil
		}
		one := s.take(c, c.Param("session"), k)
		if one == nil {
			socket.Close(browser, noSession, "Session not found or expired")
			return nil
		}
		if !s.begin() {
			socket.Close(browser, websocket.StatusGoingAway, "")
			return nil
		}
		defer s.running.Done()
		s.carry(c, browser, one)
		return nil
	}
}

func (s *consoles) carry(c *api.Call, browser *websocket.Conn, one *pass) {
	look := one.look(c)
	if err := usual.Look(s.alive, look); err != nil {
		s.finish(c, browser, one, err)
		return
	}
	dialing, cancel := context.WithTimeout(s.alive, dialTime)
	there, err := one.dial(dialing, c.Proxmox)
	cancel()
	if err != nil {
		c.Log.Warn("a console cannot be opened", "connection", one.target.conn, "node", one.target.node, "error", hide(err, one))
		s.finish(c, browser, one, err)
		return
	}
	s.between(c, browser, there, one, look)
}

// between carries messages both ways until one side or the rights end.
func (s *consoles) between(c *api.Call, browser *websocket.Conn, there far, one *pass, look func(context.Context) error) {
	ctx, stop := context.WithCancel(s.alive)
	defer stop()
	ended := make(chan error, 3)
	go func() { ended <- toProxmox(ctx, browser, there) }()
	go func() { ended <- toBrowser(ctx, there, browser) }()
	go func() { ended <- usual.Until(ctx, look) }()
	err := <-ended
	// Nothing more gets through to Proxmox while the browser takes its time to
	// close.
	cut := make(chan struct{})
	go func() { there.close(); close(cut) }()
	s.finish(c, browser, one, err)
	<-cut
}

// usual says how often the rights are looked at. Tests change it.
var usual = socket.Usual

// finish closes the WebSocket of the browser with the reason err gives.
func (s *consoles) finish(c *api.Call, browser *websocket.Conn, one *pass, err error) {
	var end *ending
	var gone *socket.Withdrawn
	switch {
	case s.alive.Err() != nil:
		socket.Close(browser, websocket.StatusGoingAway, "")
	case errors.As(err, &gone):
		s.withdraw(c, one, gone)
		socket.Close(browser, socket.AccessWithdrawn, gone.Error())
	case errors.As(err, &end):
		socket.Close(browser, end.code, end.reason)
	case errors.Is(err, errBrowserLeft):
		_ = browser.CloseNow()
	default:
		socket.Close(browser, proxmoxFailed, "Proxmox connection error")
	}
}

var errBrowserLeft = errors.New("the browser left")

func toProxmox(ctx context.Context, browser *websocket.Conn, there far) error {
	for {
		kind, data, err := browser.Read(ctx)
		if err != nil {
			return errBrowserLeft
		}
		if err := there.send(ctx, kind, data); err != nil {
			return err
		}
	}
}

func toBrowser(ctx context.Context, there far, browser *websocket.Conn) error {
	for {
		kind, data, err := there.receive(ctx)
		if err != nil {
			return err
		}
		if err := browser.Write(ctx, kind, data); err != nil {
			return errBrowserLeft
		}
	}
}

func (one *pass) dial(ctx context.Context, p *proxmox.Client) (far, error) {
	switch one.kind {
	case spice:
		return dialSPICE(ctx, one.conn, one.spice)
	case shell:
		conn, err := one.dialSocket(ctx, p)
		if err != nil {
			return nil, err
		}
		return one.logIn(ctx, conn)
	}
	conn, err := one.dialSocket(ctx, p)
	if err != nil {
		return nil, err
	}
	return &screenEnd{conn}, nil
}

func (one *pass) dialSocket(ctx context.Context, p *proxmox.Client) (*websocket.Conn, error) {
	base := strings.TrimSuffix(one.conn.BaseURL, "/")
	conn, _, err := websocket.Dial(ctx, fmt.Sprintf("%s/api2/json%s/vncwebsocket?port=%s&vncticket=%s", base, one.target.path(), one.port, proxmox.Escape(one.secret)), &websocket.DialOptions{
		HTTPClient:      &http.Client{Transport: p.Transport(one.conn), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		HTTPHeader:      http.Header{"Origin": {origin(base)}, "Authorization": {"PVEAPIToken=" + string(one.conn.Token)}},
		Subprotocols:    []string{"binary"},
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	conn.SetReadLimit(maxAnswer)
	return conn, nil
}

// hide takes the ticket out of an error, which has the address with it.
func hide(err error, one *pass) string {
	text := err.Error()
	for _, secret := range []string{one.secret, proxmox.Escape(one.secret), url.QueryEscape(one.secret), one.spice.ticket} {
		if secret != "" {
			text = strings.ReplaceAll(text, secret, "***")
		}
	}
	return text
}

// screenEnd is a guest seen by VNC. As in Node, every message is binary.
type screenEnd struct{ conn *websocket.Conn }

func (e *screenEnd) send(ctx context.Context, _ websocket.MessageType, data []byte) error {
	return e.conn.Write(ctx, websocket.MessageBinary, data)
}

func (e *screenEnd) receive(ctx context.Context) (websocket.MessageType, []byte, error) {
	_, data, err := e.conn.Read(ctx)
	if err != nil && closed(err) {
		err = &ending{websocket.StatusNoStatusRcvd, ""}
	}
	return websocket.MessageBinary, data, err
}

func (e *screenEnd) close() { socket.Close(e.conn, websocket.StatusNoStatusRcvd, "") }

// closed reports whether Proxmox ended a WebSocket, as opposed to an error.
func closed(err error) bool { return websocket.CloseStatus(err) != -1 || errors.Is(err, io.EOF) }

// shellEnd is the shell of a node.
type shellEnd struct {
	conn  *websocket.Conn
	first []byte // what came together with the answer to the log in
	kind  websocket.MessageType
}

// logIn sends the ticket, which a shell wants before anything else.
func (one *pass) logIn(ctx context.Context, conn *websocket.Conn) (far, error) {
	account := one.account
	if account == "" {
		account, _, _ = strings.Cut(string(one.conn.Token), "!")
	}
	err := conn.Write(ctx, websocket.MessageText, []byte(account+":"+one.secret+"\n"))
	if err == nil {
		var kind websocket.MessageType
		var data []byte
		if kind, data, err = conn.Read(ctx); err == nil {
			if rest, ok := strings.CutPrefix(string(data), "OK"); ok {
				return &shellEnd{conn, []byte(rest), kind}, nil
			}
			err = &ending{proxmoxFailed, "Proxmox auth failed"}
		}
	}
	end := &shellEnd{conn: conn}
	err = end.told(err)
	end.close()
	return nil, err
}

func (e *shellEnd) send(ctx context.Context, kind websocket.MessageType, data []byte) error {
	return e.conn.Write(ctx, kind, data)
}

func (e *shellEnd) receive(ctx context.Context) (websocket.MessageType, []byte, error) {
	if first := e.first; len(first) > 0 {
		e.first = nil
		return e.kind, first, nil
	}
	kind, data, err := e.conn.Read(ctx)
	return kind, data, e.told(err)
}

// told passes on the code and reason with which Proxmox closed a shell, if it
// is a code that a page may see.
func (e *shellEnd) told(err error) error {
	if err == nil || !closed(err) {
		return err
	}
	var with websocket.CloseError
	errors.As(err, &with)
	if with.Code < 3000 || with.Code > 4999 {
		with.Code = websocket.StatusNormalClosure
	}
	return &ending{with.Code, with.Reason}
}

func (e *shellEnd) close() { socket.Close(e.conn, websocket.StatusNoStatusRcvd, "") }

// spiceConfig is what Proxmox gives a SPICE viewer.
type spiceConfig struct {
	ticket    string // stands where the host name would be
	proxy     string // the address of the service that takes the ticket
	port      int
	authority string // vouches for the certificate of the machine
	name      string // the common name in it, or empty
}

func readSPICE(answer map[string]any, base string) (spiceConfig, error) {
	number := answer["tls-port"]
	if number == nil {
		number = answer["port"]
	}
	port, _ := loose.Numeric(number)
	c := spiceConfig{ticket: loose.Text(answer["host"]), port: int(port)}
	if c.ticket == "" || strings.ContainsAny(c.ticket, " \r\n") || c.port < 1 || c.port > 65535 {
		return c, errSPICE
	}
	// The proxy Proxmox names is a node by a name that may not resolve here.
	// The ticket is good on any node, so only the port counts.
	through := "3128"
	if _, after, ok := cutLast(loose.Text(answer["proxy"]), ":"); ok && isPort(strings.TrimSpace(after)) {
		through = strings.TrimSpace(after)
	}
	c.proxy = net.JoinHostPort(proxmox.Hostname(base), through)
	c.authority = strings.ReplaceAll(loose.Text(answer["ca"]), `\n`, "\n")
	if _, name, ok := strings.Cut(loose.Text(answer["host-subject"]), "CN="); ok {
		c.name, _, _ = strings.Cut(name, ",")
	}
	return c, nil
}

var errSPICE = api.Refuse(http.StatusInternalServerError, "Invalid SPICE config: missing proxyticket or port")

func cutLast(s, sep string) (before, after string, ok bool) {
	i := strings.LastIndex(s, sep)
	if i < 0 {
		return s, "", false
	}
	return s[:i], s[i+len(sep):], true
}

// spiceEnd is one channel of a virtual machine seen by SPICE.
type spiceEnd struct {
	conn net.Conn
	buf  [64 << 10]byte
}

// dialSPICE goes through the SPICE proxy of a node to the machine, and speaks
// TLS with the machine itself.
func dialSPICE(ctx context.Context, conn proxmox.Connection, c spiceConfig) (far, error) {
	if !conn.InsecureTLS && (c.authority == "" || c.name == "") {
		return nil, &ending{proxmoxFailed, "TLS params missing"}
	}
	plain, err := new(net.Dialer).DialContext(ctx, "tcp", c.proxy)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", &ending{proxmoxFailed, "3128 unreachable"}, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = plain.Close() })
	secured, err := throughSPICE(ctx, plain, conn, c)
	if !stop() || err != nil {
		_ = plain.Close()
		if err == nil {
			err = ctx.Err()
		}
		return nil, err
	}
	return &spiceEnd{conn: secured}, nil
}

func throughSPICE(ctx context.Context, plain net.Conn, conn proxmox.Connection, c spiceConfig) (net.Conn, error) {
	// The proxy reads the ticket from the Host header.
	to := c.ticket + ":" + strconv.Itoa(c.port)
	if _, err := io.WriteString(plain, "CONNECT "+to+" HTTP/1.1\r\nHost: "+to+"\r\n\r\n"); err != nil {
		return nil, err
	}
	r := bufio.NewReader(plain)
	answer, err := http.ReadResponse(r, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if answer.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s", &ending{proxmoxFailed, "CONNECT rejected"}, answer.Status)
	}
	// Only the authority Proxmox has just named may vouch for the machine. Its
	// certificate is for the node, whatever address was dialed.
	trusted := proxmox.Connection{InsecureTLS: conn.InsecureTLS, Trust: &proxmox.Trust{Kind: proxmox.ClusterCA, PEM: c.authority}}
	settings := trusted.TLSConfig(proxmox.Hostname(conn.BaseURL))
	settings.NextProtos = nil // this is not HTTP
	if check := settings.VerifyConnection; check != nil {
		settings.VerifyConnection = func(state tls.ConnectionState) error {
			if err := check(state); err != nil {
				return err
			}
			if state.PeerCertificates[0].Subject.CommonName != c.name {
				return fmt.Errorf("the certificate is not for %s", c.name)
			}
			return nil
		}
	}
	secured := tls.Client(&buffered{plain, r}, settings)
	if err := secured.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", &ending{proxmoxFailed, "Upstream error"}, err)
	}
	return secured, nil
}

// buffered reads first what the answer of the proxy brought along.
type buffered struct {
	net.Conn
	r *bufio.Reader
}

func (b *buffered) Read(p []byte) (int, error) { return b.r.Read(p) }

func (e *spiceEnd) send(_ context.Context, _ websocket.MessageType, data []byte) error {
	_, err := e.conn.Write(data)
	return err
}

func (e *spiceEnd) receive(context.Context) (websocket.MessageType, []byte, error) {
	n, err := e.conn.Read(e.buf[:])
	if n > 0 {
		return websocket.MessageBinary, e.buf[:n], nil
	}
	if errors.Is(err, io.EOF) {
		return 0, nil, &ending{websocket.StatusNormalClosure, ""}
	}
	return 0, nil, fmt.Errorf("%w: %w", &ending{proxmoxFailed, "Upstream error"}, err)
}

func (e *spiceEnd) close() { _ = e.conn.Close() }
