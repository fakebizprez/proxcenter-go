package alerts

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// Messages tell people about alerts by e-mail and through web addresses.
// docs/alerts.md has the design.
const (
	messagesKey = "alert_messages"
	sendTime    = 20 * time.Second
	keepTrying  = time.Hour
	mostHooks   = 10
	mostPeople  = 50
	mostWaiting = 100 // messages that wait for one place
)

// mailer is how e-mail is sent. Password is sealed in the store.
type mailer struct {
	On       bool     `json:"enabled"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Security string   `json:"security"` // "tls", "starttls" or "none"
	User     string   `json:"user"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

// hook is a web address that gets a message. Its address often has a secret in
// it, so it is sealed in the store.
type hook struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

type messages struct {
	Mail  mailer `json:"email"`
	Hooks []hook `json:"webhooks"`
	Least string `json:"severity"` // the least severity that is sent
	Ended bool   `json:"resolved"` // tell the end of an alert too
}

func loadMessages(ctx context.Context, db settings.Querier) (messages, error) {
	m := messages{Mail: mailer{Port: 587, Security: "starttls", To: []string{}}, Hooks: []hook{}, Least: "warning", Ended: true}
	value, _, err := settings.Get(ctx, db, messagesKey, authz.DefaultTenant)
	if err != nil || value == nil {
		return m, err
	}
	raw, err := json.Marshal(value)
	if err == nil {
		err = json.Unmarshal(raw, &m)
	}
	if err != nil {
		return m, fmt.Errorf("read how alerts are sent: %w", err)
	}
	return m, nil
}

// shown is the setup without its secrets.
func (m messages) shown(k *api.Kit) map[string]any {
	hooks := []map[string]any{}
	for _, h := range m.Hooks {
		host := ""
		if plain, err := k.Keys.Decrypt(h.URL); err == nil {
			if u, err := url.Parse(plain); err == nil {
				host = u.Host
			}
		}
		hooks = append(hooks, map[string]any{"id": h.ID, "name": h.Name, "host": host})
	}
	mail := m.Mail
	mail.Password = ""
	return map[string]any{"email": mail, "hasPassword": m.Mail.Password != "", "webhooks": hooks, "severity": m.Least, "resolved": m.Ended}
}

func showMessages(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	m, err := loadMessages(c.Context(), c.DB)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": m.shown(c.Kit)})
}

func badRequest(text string) error { return api.Refuse(http.StatusBadRequest, text) }

// changeMessages stores the whole setup. A password and an address that are
// left out stay as they are, unless they would go to another server.
func changeMessages(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	var in messages
	d := json.NewDecoder(http.MaxBytesReader(c.W, c.R.Body, 1<<20))
	d.DisallowUnknownFields()
	if err := d.Decode(&in); err != nil {
		return badRequest("The request body is not a valid setup.")
	}
	var out messages
	err := c.Tx(func(tx pgx.Tx) error {
		if err := settings.Lock(c.Context(), tx, messagesKey, authz.DefaultTenant); err != nil {
			return err
		}
		was, err := loadMessages(c.Context(), tx)
		if err != nil {
			return err
		}
		if out, err = in.checked(was, c.Kit); err != nil {
			return err
		}
		return settings.Set(c.Context(), tx, messagesKey, authz.DefaultTenant, out)
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{"data": out.shown(c.Kit)})
}

func (m messages) checked(was messages, k *api.Kit) (messages, error) {
	if m.Least == "" {
		m.Least = "warning"
	}
	if !slices.Contains(severities, m.Least) {
		return m, badRequest("severity: info, warning or critical.")
	}
	p := &m.Mail
	p.Host, p.User, p.From = strings.TrimSpace(p.Host), strings.TrimSpace(p.User), strings.TrimSpace(p.From)
	p.Port, p.Security = cmp.Or(p.Port, 587), cmp.Or(p.Security, "starttls")
	if !slices.Contains([]string{"tls", "starttls", "none"}, p.Security) {
		return m, badRequest("security: tls, starttls or none.")
	}
	if p.Port < 1 || p.Port > 65535 {
		return m, badRequest("port: between 1 and 65535.")
	}
	if p.Host != "" && strings.ContainsAny(p.Host, "/:@ \r\n\t") && net.ParseIP(p.Host) == nil {
		return m, badRequest("host: the name or address of a mail server.")
	}
	if p.From != "" {
		if _, err := mail.ParseAddress(p.From); err != nil {
			return m, badRequest("from: an e-mail address.")
		}
	}
	to := []string{}
	for _, one := range p.To {
		if one = strings.TrimSpace(one); one == "" {
			continue
		}
		a, err := mail.ParseAddress(one)
		if err != nil {
			return m, badRequest(fmt.Sprintf("to: %q is not an e-mail address.", one))
		}
		if !slices.Contains(to, a.Address) {
			to = append(to, a.Address)
		}
	}
	if p.To = to; len(to) > mostPeople {
		return m, badRequest(fmt.Sprintf("to: at most %d addresses.", mostPeople))
	}
	if p.On && (p.Host == "" || p.From == "" || len(to) == 0) {
		return m, badRequest("E-mail needs a server, a sender and at least one recipient.")
	}
	switch {
	case p.User == "":
		p.Password = ""
	case p.Password != "":
		sealed, err := k.Keys.Encrypt(p.Password)
		if err != nil {
			return m, err
		}
		p.Password = sealed
	case p.Host == was.Mail.Host && p.User == was.Mail.User && (p.Security == was.Mail.Security || was.Mail.Security == "none"):
		p.Password = was.Mail.Password
	case was.Mail.Password != "":
		// A stored password must not reach another server or go unencrypted.
		return m, badRequest("password: enter it again for another server, user or security.")
	}

	if len(m.Hooks) > mostHooks {
		return m, badRequest(fmt.Sprintf("webhooks: at most %d.", mostHooks))
	}
	hooks := []hook{}
	for _, h := range m.Hooks {
		if h.Name = strings.TrimSpace(h.Name); h.Name == "" || len(h.Name) > 100 {
			return m, badRequest("webhooks: each needs a name of up to 100 letters.")
		}
		if h.ID != "" && slices.ContainsFunc(hooks, func(other hook) bool { return other.ID == h.ID }) {
			return m, badRequest("webhooks: each can be listed only once.")
		}
		i := slices.IndexFunc(was.Hooks, func(old hook) bool { return h.ID != "" && old.ID == h.ID })
		if h.URL == "" && i >= 0 {
			h.URL = was.Hooks[i].URL
			hooks = append(hooks, h)
			continue
		}
		u, err := url.Parse(strings.TrimSpace(h.URL))
		if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return m, badRequest("webhooks: " + h.Name + " needs an address that starts with http:// or https://.")
		}
		if h.URL, err = k.Keys.Encrypt(u.String()); err != nil {
			return m, err
		}
		if i < 0 {
			h.ID = ids.CUID()
		}
		hooks = append(hooks, h)
	}
	m.Hooks = hooks
	return m, nil
}

// place is somewhere a message goes.
type place struct {
	id, name string
	send     func(context.Context, *api.Kit, message) error
}

func (m messages) places() (out []place) {
	if m.Mail.On {
		out = append(out, place{"email", "e-mail", m.Mail.send})
	}
	for _, h := range m.Hooks {
		out = append(out, place{h.ID, h.Name, h.send})
	}
	return out
}

// message is what people read.
type message struct {
	Title, Text   string
	Opened, Ended []alert
	at            time.Time
	files         []File
}

var levels = map[string]int{"info": 0, "warn": 1, "crit": 2, "warning": 1, "critical": 2}

// compose writes a message about what opened and ended, or says ok false when
// nobody wants to know.
func (m messages) compose(opened, ended []alert, at time.Time) (out message, ok bool) {
	small := func(a alert) bool { return levels[a.Severity] < levels[m.Least] }
	opened, ended = slices.DeleteFunc(slices.Clone(opened), small), slices.DeleteFunc(slices.Clone(ended), small)
	if !m.Ended {
		ended = nil
	}
	if len(opened)+len(ended) == 0 {
		return out, false
	}
	var text strings.Builder
	list := func(heading string, all []alert) {
		if len(all) == 0 {
			return
		}
		text.WriteString(heading + "\n")
		for i, a := range all {
			if i == 50 {
				fmt.Fprintf(&text, "… and %d more\n", len(all)-i)
				break
			}
			word := map[string]string{"crit": "Critical", "warn": "Warning"}[a.Severity]
			fmt.Fprintf(&text, "- %s, %s: %s\n", cmp.Or(word, "Info"), oneLine(a.Source), oneLine(a.Message))
		}
		text.WriteString("\n")
	}
	list("New alerts:", opened)
	list("Alerts that ended:", ended)
	out = message{Text: strings.TrimSpace(text.String()), Opened: opened, Ended: ended, at: at}
	switch {
	case len(opened) == 1:
		out.Title = "ProxCenter: " + oneLine(opened[0].Message)
	case len(opened) > 1:
		out.Title = fmt.Sprintf("ProxCenter: %d new alerts", len(opened))
	case len(ended) == 1:
		out.Title = "ProxCenter: ended: " + oneLine(ended[0].Message)
	default:
		out.Title = fmt.Sprintf("ProxCenter: %d alerts ended", len(ended))
	}
	return out, true
}

// oneLine keeps names from Proxmox from writing lines of their own.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// send posts a message as JSON. Slack and Mattermost read text, Discord reads
// content, and Gotify reads title and message.
func (h hook) send(ctx context.Context, k *api.Kit, m message) error {
	address, err := k.Keys.Decrypt(h.URL)
	if err != nil {
		return errors.New("its address cannot be read")
	}
	brief := func(all []alert) []map[string]any {
		out := []map[string]any{}
		for _, a := range all {
			out = append(out, map[string]any{"severity": a.Severity, "message": a.Message, "source": a.Source, "entityType": a.EntityType, "entityId": a.EntityID, "entityName": a.EntityName,
				"metric": a.Metric, "value": a.Value, "threshold": a.Threshold})
		}
		return out
	}
	whole := m.Title + "\n\n" + m.Text
	short := whole
	if r := []rune(short); len(r) > 1900 { // Discord takes 2000
		short = string(r[:1900]) + "…"
	}
	body, err := json.Marshal(map[string]any{"title": m.Title, "message": m.Text, "text": whole, "content": short, "opened": brief(m.Opened), "resolved": brief(m.Ended)})
	if err != nil {
		return err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return errors.New("its address is not valid")
	}
	r.Header.Set("Content-Type", "application/json")
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r.Close = true
	answer, err := client.Do(r)
	if err != nil {
		var failed *url.Error // it names the whole address, with its secret
		if errors.As(err, &failed) {
			err = failed.Err
		}
		return err
	}
	defer answer.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(answer.Body, 1<<16))
	if answer.StatusCode < 200 || answer.StatusCode > 299 {
		return fmt.Errorf("it answered %d", answer.StatusCode)
	}
	return nil
}

// ErrNoMail says that no mail server is set up.
var ErrNoMail = errors.New("no mail server is set up under Alert rules")

// File goes with a letter.
type File struct {
	Name, Type string // Type is that of the content
	Content    []byte
}

// HasMail reports whether a mail server is set up, so that Mail can work.
func HasMail(ctx context.Context, k *api.Kit) (bool, error) {
	m, err := loadMessages(ctx, k.DB)
	return m.Mail.Host != "" && m.Mail.From != "", err
}

// Mail sends a letter over the mail server that alerts go through. Alerts need
// not be on for that.
func Mail(ctx context.Context, k *api.Kit, to []string, title, text string, files ...File) error {
	m, err := loadMessages(ctx, k.DB)
	if err != nil {
		return err
	}
	if m.Mail.Host == "" || m.Mail.From == "" {
		return ErrNoMail
	}
	m.Mail.To = to
	return m.Mail.send(ctx, k, message{Title: title, Text: text, at: now(), files: files})
}

// MailAny is Mail for people of whom one is enough. An address that the mail server
// does not take goes to the log, and keeps the letter from no other. It fails when
// nobody gets the letter.
func MailAny(ctx context.Context, k *api.Kit, to []string, title, text string) error {
	m, err := loadMessages(ctx, k.DB)
	if err != nil {
		return err
	}
	if m.Mail.Host == "" || m.Mail.From == "" {
		return ErrNoMail
	}
	m.Mail.To = to
	return m.Mail.mail(ctx, k, message{Title: title, Text: text, at: now()}, func(address string, err error) error {
		var answer *textproto.Error
		if !errors.As(err, &answer) {
			return err // the connection is gone
		}
		k.Log.Warn("the mail server does not take an address", "to", address, "error", err)
		return nil
	})
}

// Closed is an error of a mail server that lets nobody in: it is away, silent, or
// does not take the password. No other letter can go out then either.
type Closed struct{ error }

func (c Closed) Unwrap() error { return c.error }

// send mails a message to everyone, or to nobody.
func (p mailer) send(ctx context.Context, k *api.Kit, m message) error {
	return p.mail(ctx, k, m, func(_ string, err error) error { return err })
}

// connect opens a connection that is ready for a letter.
func (p mailer) connect(ctx context.Context, k *api.Kit) (*smtp.Client, error) {
	password := ""
	if p.Password != "" {
		var err error
		if password, err = k.Keys.Decrypt(p.Password); err != nil {
			return nil, errors.New("its password cannot be read")
		}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
	if err != nil {
		return nil, err
	}
	if end, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(end)
	}
	secure := &tls.Config{ServerName: p.Host, MinVersion: tls.VersionTLS12}
	if p.Security == "tls" {
		conn = tls.Client(conn, secure)
	}
	c, err := smtp.NewClient(conn, p.Host)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if err := p.enter(c, secure, password); err != nil {
		c.Close()
		return nil, err
	}
	return c, nil
}

func (p mailer) enter(c *smtp.Client, secure *tls.Config, password string) error {
	if p.Security == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errors.New("the mail server has no STARTTLS")
		}
		if err := c.StartTLS(secure); err != nil {
			return err
		}
	}
	if p.User == "" {
		return nil
	}
	// It refuses to send a password over a connection that is not encrypted.
	return c.Auth(smtp.PlainAuth("", p.User, password, p.Host))
}

// mail sends a letter. refused decides about an address that the server does not take:
// with an error, nobody gets it.
func (p mailer) mail(ctx context.Context, k *api.Kit, m message, refused func(address string, err error) error) error {
	from, err := mail.ParseAddress(p.From)
	if err != nil {
		return errors.New("the sender is not an e-mail address")
	}
	c, err := p.connect(ctx, k)
	if err != nil {
		return Closed{err}
	}
	defer c.Close()
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	var taken []string
	for _, to := range p.To {
		if err := c.Rcpt(to); err == nil {
			taken = append(taken, to)
		} else if err := refused(to, err); err != nil {
			return err
		}
	}
	if len(taken) == 0 {
		return errors.New("the mail server takes none of the addresses")
	}
	p.To = taken
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(p.letter(from, m)); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	_ = c.Quit() // the letter is accepted
	return nil
}

func (p mailer) letter(from *mail.Address, m message) []byte {
	var b bytes.Buffer
	_, host, _ := strings.Cut(from.Address, "@")
	head := func(all ...[2]string) {
		for _, h := range all {
			b.WriteString(h[0] + ": " + h[1] + "\r\n")
		}
	}
	text := func() {
		head([2]string{"Content-Type", "text/plain; charset=utf-8"}, [2]string{"Content-Transfer-Encoding", "quoted-printable"})
		b.WriteString("\r\n")
		q := quotedprintable.NewWriter(&b)
		_, _ = q.Write([]byte(strings.ReplaceAll(m.Text, "\n", "\r\n") + "\r\n")) // a buffer takes everything
		_ = q.Close()
	}
	head([][2]string{
		{"From", from.String()}, {"To", strings.Join(p.To, ", ")}, {"Subject", mime.QEncoding.Encode("utf-8", oneLine(m.Title))}, {"Date", m.at.Format(time.RFC1123Z)},
		{"Message-ID", "<" + ids.CUID() + "@" + host + ">"}, {"MIME-Version", "1.0"}, {"Auto-Submitted", "auto-generated"},
	}...)
	if len(m.files) == 0 {
		text()
		return b.Bytes()
	}
	between := "part-" + ids.CUID()
	head([2]string{"Content-Type", `multipart/mixed; boundary="` + between + `"`})
	b.WriteString("\r\n--" + between + "\r\n")
	text()
	for _, f := range m.files {
		b.WriteString("\r\n--" + between + "\r\n")
		head([2]string{"Content-Type", f.Type}, [2]string{"Content-Transfer-Encoding", "base64"},
			[2]string{"Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": oneLine(f.Name)})})
		b.WriteString("\r\n")
		for coded := base64.StdEncoding.EncodeToString(f.Content); coded != ""; {
			n := min(76, len(coded))
			b.WriteString(coded[:n] + "\r\n")
			coded = coded[n:]
		}
	}
	b.WriteString("\r\n--" + between + "--\r\n")
	return b.Bytes()
}

// tryMessages sends a message to every place, or to the one that is named.
func tryMessages(c *api.Call) error {
	if err := settings.ProviderSuperAdmin(c); err != nil {
		return err
	}
	m, err := loadMessages(c.Context(), c.DB)
	if err != nil {
		return err
	}
	test := message{Title: "ProxCenter: a test", Text: "This is a test. Alerts will arrive like this.", at: now()}
	var (
		all    = m.places()
		out    = make([]map[string]any, len(all))
		sender sync.WaitGroup
	)
	if len(all) == 0 {
		return badRequest("Nothing is set up to send a message.")
	}
	for i, p := range all {
		sender.Go(func() {
			ctx, cancel := context.WithTimeout(c.Context(), sendTime)
			defer cancel()
			out[i] = map[string]any{"id": p.id, "name": p.name, "success": true}
			if err := p.send(ctx, c.Kit, test); err != nil {
				out[i]["success"], out[i]["error"] = false, err.Error()
			}
		})
	}
	sender.Wait()
	return c.JSON(http.StatusOK, map[string]any{"data": out})
}

// post keeps messages until they are sent.
type post struct {
	kit     *api.Kit
	waiting map[string][]message // by place
}

// tell sends what happened in the provider's tenant, and what waits from before.
func (p *post) tell(ctx context.Context, tenant string, opened, ended []alert) {
	if tenant != authz.DefaultTenant || len(opened)+len(ended) == 0 {
		return
	}
	m, err := loadMessages(ctx, p.kit.DB)
	if err != nil {
		p.kit.Log.Error("cannot tell about alerts", "error", err)
		return
	}
	if text, ok := m.compose(opened, ended, now()); ok {
		for _, to := range m.places() {
			p.waiting[to.id] = append(p.waiting[to.id], text)
			if n := len(p.waiting[to.id]); n > mostWaiting {
				p.waiting[to.id] = p.waiting[to.id][n-mostWaiting:]
			}
		}
	}
}

// deliver sends what waits. What cannot be sent for an hour is dropped.
func (p *post) deliver(ctx context.Context, at time.Time) {
	if len(p.waiting) == 0 {
		return
	}
	m, err := loadMessages(ctx, p.kit.DB)
	if err != nil {
		p.kit.Log.Error("cannot tell about alerts", "error", err)
		return
	}
	var (
		mu     sync.Mutex
		sender sync.WaitGroup
		left   = map[string][]message{}
	)
	for _, to := range m.places() { // a place that is gone gets nothing any more
		all := p.waiting[to.id]
		if len(all) == 0 {
			continue
		}
		sender.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, sendTime)
			defer cancel()
			for i, one := range all {
				err := to.send(ctx, p.kit, one)
				if err == nil {
					continue
				}
				keep := slices.DeleteFunc(slices.Clone(all[i:]), func(m message) bool { return at.Sub(m.at) > keepTrying })
				p.kit.Log.Warn("a message about alerts was not sent", "to", to.name, "error", err, "dropped", len(all)-i-len(keep), "left", len(keep))
				mu.Lock()
				defer mu.Unlock()
				if len(keep) > 0 {
					left[to.id] = keep
				}
				return
			}
		})
	}
	sender.Wait()
	p.waiting = left
}
