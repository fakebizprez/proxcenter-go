package certs

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/certs/dns"
	"github.com/fakebizprez/proxcenter-go/backend/keyring"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
	s "github.com/fakebizprez/proxcenter-go/backend/settings/schema"
)

const settingKey = "tls"

// config is the stored setting. Its secrets are sealed.
type config struct {
	Enabled    bool   `json:"enabled"`
	Redirect   bool   `json:"redirectHttp"`
	MinVersion string `json:"minVersion"`
	Source     string `json:"source"`
	HSTS       struct {
		Enabled    bool `json:"enabled"`
		MaxAge     int  `json:"maxAge"`
		SubDomains bool `json:"includeSubDomains"`
		Preload    bool `json:"preload"`
	} `json:"hsts"`
	ACME acmeConfig `json:"acme"`
	orderState
}

type acmeConfig struct {
	Directory   string    `json:"directoryUrl"`
	Email       string    `json:"email"`
	Domains     []string  `json:"domains"`
	RenewBefore int       `json:"renewBeforeDays"`
	Binding     *binding  `json:"eab"`
	Challenge   string    `json:"challenge"`
	DNS         dnsConfig `json:"dns"`
}

// binding ties the account to one that the authority knows already.
type binding struct {
	KID string `json:"kid"`
	Key string `json:"hmacKey"`
}

type dnsConfig struct {
	Provider    *string           `json:"provider"`
	Credentials map[string]string `json:"credentials"`
	Delay       int               `json:"validationDelaySeconds"`
}

func (d dnsConfig) provider() string {
	if d.Provider == nil {
		return ""
	}
	return *d.Provider
}

// orderState is written by an order, and by nobody else.
type orderState struct {
	Order struct {
		Status   string  `json:"status"`
		Step     string  `json:"step"`
		Started  *string `json:"startedAt"`
		Finished *string `json:"finishedAt"`
		Message  *string `json:"message"`
	} `json:"order"`
	LastError *struct {
		At      string `json:"at"`
		Message string `json:"message"`
	} `json:"lastError"`
	Failures int     `json:"failureCount"`
	Next     *string `json:"nextAttemptAt"`
}

const letsEncrypt = "https://acme-v02.api.letsencrypt.org/directory"

func defaults() config {
	c := config{MinVersion: "TLSv1.2", Source: "self_signed"}
	c.HSTS.MaxAge = 15552000
	c.ACME = acmeConfig{Directory: letsEncrypt, Domains: []string{}, RenewBefore: 30, Challenge: "http-01", DNS: dnsConfig{Credentials: map[string]string{}, Delay: 30}}
	c.Order.Status = "idle"
	return c
}

var (
	hostName = regexp.MustCompile(`(?i)^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	email    = regexp.MustCompile(`^[A-Za-z0-9_'+\-.]*[A-Za-z0-9_+-]@([A-Za-z0-9][A-Za-z0-9\-]*\.)+[A-Za-z]{2,}$`)
)

func isEmail(v string) bool {
	return email.MatchString(v) && v[0] != '.' && !strings.Contains(v, "..")
}

// isURL reports whether a browser takes v for an address. It forgives a wrong
// number of slashes.
func isURL(v string) bool {
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return true
	}
	u, err = url.Parse(u.Scheme + "://" + strings.TrimLeft(v[len(u.Scheme)+1:], `/\`))
	if err != nil || u.Hostname() == "" {
		return false
	}
	n, err := strconv.Atoi(u.Port())
	return u.Port() == "" || err == nil && n < 65536
}

const anyNumber = 1<<53 - 1

var form = func() s.Type {
	var providers []string
	for _, p := range dns.Providers {
		providers = append(providers, p.ID)
	}
	return s.Object(
		s.Field{Name: "enabled", Type: s.Bool()},
		s.Field{Name: "redirectHttp", Type: s.Bool()},
		s.Field{Name: "minVersion", Type: s.Enum("TLSv1.2", "TLSv1.3")},
		s.Field{Name: "source", Type: s.Enum("self_signed", "uploaded", "acme")},
		s.Field{Name: "hsts", Type: s.Object(
			s.Field{Name: "enabled", Type: s.Bool()},
			s.Field{Name: "maxAge", Type: s.Int(3600, 63072000)},
			s.Field{Name: "includeSubDomains", Type: s.Bool()},
			s.Field{Name: "preload", Type: s.Bool()},
		)},
		s.Field{Name: "acme", Type: s.Object(
			s.Field{Name: "directoryUrl", Type: s.String().Trim().Check("url", "Invalid URL", isURL).
				Check("starts_with", "the ACME directory must be https", func(v string) bool { return strings.HasPrefix(v, "https://") })},
			s.Field{Name: "email", Type: s.String().Check("email", "Invalid email address", isEmail).OrEmpty()},
			s.Field{Name: "domains", Type: s.List(s.String().Trim().Min(1).Max(253).Check("regex", "invalid hostname", hostName.MatchString)).Max(20)},
			s.Field{Name: "renewBeforeDays", Type: s.Int(1, 85)},
			s.Field{Name: "eab", Type: s.Object(
				s.Field{Name: "kid", Type: s.String().Trim().Min(1).Max(256)},
				s.Field{Name: "hmacKey", Type: s.String().Trim().Min(1).Max(2048)},
			).Nullable()},
			s.Field{Name: "challenge", Type: s.Enum("http-01", "dns-01").Default("http-01")},
			s.Field{Name: "dns", Type: s.Object(
				s.Field{Name: "provider", Type: s.Enum(providers...).Nullable()},
				s.Field{Name: "credentials", Type: s.Map(s.String().Max(64), s.String().Max(8192))},
				s.Field{Name: "validationDelaySeconds", Type: s.Int(0, 600)},
			).Default(map[string]any{"provider": nil, "credentials": map[string]any{}, "validationDelaySeconds": 30})},
		)},
		s.Field{Name: "order", Type: s.Object(
			s.Field{Name: "status", Type: s.Enum("idle", "pending", "ok", "error")},
			s.Field{Name: "step", Type: s.String().Max(200)},
			s.Field{Name: "startedAt", Type: s.String().Nullable()},
			s.Field{Name: "finishedAt", Type: s.String().Nullable()},
			s.Field{Name: "message", Type: s.String().Max(2000).Nullable()},
		)},
		s.Field{Name: "lastError", Type: s.Object(
			s.Field{Name: "at", Type: s.String()},
			s.Field{Name: "message", Type: s.String().Max(2000)},
		).Nullable()},
		s.Field{Name: "failureCount", Type: s.Int(0, anyNumber)},
		s.Field{Name: "nextAttemptAt", Type: s.String().Nullable()},
	)
}()

// load reads the settings. The first time, it stores those the installer asked
// for in TLS_ENABLED, which counts only once.
func (m *Manager) load(ctx context.Context, db settings.Querier) (config, error) {
	stored, _, err := settings.Get(ctx, db, settingKey, authz.DefaultTenant)
	if err != nil {
		return config{}, err
	}
	if stored == nil {
		c := defaults()
		c.Enabled = m.kit.Getenv("TLS_ENABLED") == "true"
		// The installer also makes the cookies secure. A browser drops them on
		// plain HTTP, so it is sent to HTTPS.
		c.Redirect = c.Enabled && len(m.wrongURLs()) == 0
		if err := settings.Set(ctx, db, settingKey, authz.DefaultTenant, c); err != nil {
			return config{}, err
		}
		return c, nil
	}
	if all, ok := stored.(map[string]any); ok {
		if acme, ok := all["acme"].(map[string]any); ok {
			if d, ok := acme["dns"].(map[string]any); ok {
				if id, ok := d["provider"].(string); ok && dns.Find(id) == nil {
					m.kit.Log.Warn("a DNS provider is no longer available, DNS-01 needs a provider again", "provider", id)
					d["provider"], d["credentials"] = nil, map[string]any{}
				}
			}
		}
	}
	var c config
	issues, err := form.Decode(stored, &c)
	if err != nil {
		return config{}, err
	}
	if issues != nil {
		m.kit.Log.Error("the stored HTTPS settings make no sense, so the defaults count", "problems", s.Shorten(issues))
		return defaults(), nil
	}
	return c, nil
}

// change changes the settings as they are now. An order takes minutes, and
// must not undo what an administrator saved meanwhile.
func (m *Manager) change(ctx context.Context, f func(*config) error) (config, error) {
	var c config
	err := pgx.BeginFunc(ctx, m.kit.DB, func(tx pgx.Tx) error {
		err := settings.Lock(ctx, tx, settingKey, authz.DefaultTenant)
		if err != nil {
			return err
		}
		if c, err = m.load(ctx, tx); err != nil {
			return err
		}
		if err = f(&c); err != nil {
			return err
		}
		return settings.Set(ctx, tx, settingKey, authz.DefaultTenant, c)
	})
	return c, err
}

// seal turns the body of a change into what may be stored. A secret comes
// sealed, and an empty one means the one stored now. The rest is checked later.
func seal(keys *keyring.Keys, body any, now config) (any, error) {
	all, ok := body.(map[string]any)
	if !ok {
		return body, nil
	}
	acme, ok := all["acme"].(map[string]any)
	if !ok {
		return body, nil
	}
	if b, ok := acme["eab"].(map[string]any); ok {
		if key, ok := b["hmacKey"].(string); ok {
			if key == "" {
				if now.ACME.Binding != nil {
					b["hmacKey"] = now.ACME.Binding.Key
				}
			} else {
				sealed, err := keys.Encrypt(s.Trim(key))
				if err != nil {
					return nil, err
				}
				b["hmacKey"] = sealed
			}
		}
	}
	if d, ok := acme["dns"].(map[string]any); ok {
		id, _ := d["provider"].(string)
		incoming, _ := d["credentials"].(map[string]any)
		credentials := map[string]any{}
		if p := dns.Find(id); p != nil {
			for _, f := range p.Fields {
				value, _ := incoming[f.Key].(string)
				value = s.Trim(value)
				switch {
				case value != "" && f.Secret:
					sealed, err := keys.Encrypt(value)
					if err != nil {
						return nil, err
					}
					credentials[f.Key] = sealed
				case value != "":
					credentials[f.Key] = value
				case f.Secret && now.ACME.DNS.provider() == id && now.ACME.DNS.Credentials[f.Key] != "":
					credentials[f.Key] = now.ACME.DNS.Credentials[f.Key]
				}
			}
		}
		d["credentials"] = credentials
	}
	return body, nil
}

// shown is the settings without their secrets.
func (c config) shown() config {
	p := dns.Find(c.ACME.DNS.provider())
	credentials := map[string]string{}
	for key, value := range c.ACME.DNS.Credentials {
		if p.Secret(key) {
			value = ""
		}
		credentials[key] = value
	}
	c.ACME.DNS.Credentials = credentials
	if c.ACME.Binding != nil {
		c.ACME.Binding = &binding{KID: c.ACME.Binding.KID}
	}
	return c
}

// secretsSet names the secrets of the provider that are stored.
func (c config) secretsSet() []string {
	out := []string{}
	if p := dns.Find(c.ACME.DNS.provider()); p != nil {
		for _, f := range p.Fields {
			if f.Secret && c.ACME.DNS.Credentials[f.Key] != "" {
				out = append(out, f.Key)
			}
		}
	}
	return out
}

// open returns the credentials in clear.
func (c config) open(keys *keyring.Keys) (map[string]string, error) {
	p := dns.Find(c.ACME.DNS.provider())
	out := map[string]string{}
	for key, value := range c.ACME.DNS.Credentials {
		if p.Secret(key) {
			clear, err := keys.Decrypt(value)
			if err != nil {
				return nil, err
			}
			value = clear
		}
		out[key] = value
	}
	return out, nil
}

// wrongURLs says what keeps the public addresses of this server from being
// HTTPS. Signing in fails in a confusing way while they are not.
func (m *Manager) wrongURLs() []string {
	out := []string{}
	for _, name := range []string{"APP_URL", "NEXTAUTH_URL"} {
		value := m.kit.Getenv(name)
		u, err := url.Parse(value)
		switch {
		case value == "":
			out = append(out, name+" is not set")
		case err != nil || !isURL(value):
			out = append(out, name+" is not a valid URL")
		case u.Scheme != "https":
			out = append(out, name+" is still http://")
		}
	}
	return out
}

// port is where the listener is. It comes from the environment, because the
// port mapping of a container cannot follow a setting.
func port(k *api.Kit) int {
	if n, err := strconv.Atoi(k.Getenv("TLS_PORT")); err == nil && n > 0 && n < 65536 {
		return n
	}
	return 8443
}

func stamp(t time.Time) *string {
	text := t.UTC().Format("2006-01-02T15:04:05.000Z")
	return &text
}
