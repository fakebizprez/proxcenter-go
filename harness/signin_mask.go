package harness

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image/png"
	"regexp"
	"strings"
	"time"
)

// Random values of sign-in. Each is replaced only when it has the right form,
// and gets a name, so that the same value elsewhere must have the same name.
var (
	totpSecret   = regexp.MustCompile(`^[A-Z2-7]{32}$`)
	recoveryCode = regexp.MustCompile(`^[A-HJKMNP-Z2-9]{5}-[A-HJKMNP-Z2-9]{5}$`)
	signedToken  = regexp.MustCompile(`^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$`)
	randomParam  = regexp.MustCompile(`\b(state|code_challenge|secret)=([\w-]{43}|[A-Z2-7]{32})(&|$)`)
	tokenParam   = regexp.MustCompile(`\bid_token_hint=(eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+)`)
	formToken    = regexp.MustCompile(`name="csrfToken" value="([0-9a-f]{64})"`)
	grantID      = regexp.MustCompile(`^(oidc|ldap)_[\w-]{12}$`)
	pngData      = "data:image/png;base64,"
)

func (m *masker) named(kind, value string, number bool) string {
	if !number {
		return "<" + kind + ">"
	}
	return m.id(kind, value)
}

// random masks a whole text.
func (m *masker) random(s string, number bool) (string, bool) {
	switch {
	case totpSecret.MatchString(s):
		return m.named("second factor secret", s, number), true
	case grantID.MatchString(s) && s != "oidc_sub_mismatch":
		return m.named(s[:4]+" grant", s, number), true
	case recoveryCode.MatchString(s):
		return m.named("recovery code", s, number), true
	case signedToken.MatchString(s):
		return m.signed(s, number), true
	case strings.HasPrefix(s, pngData):
		picture, err := png.DecodeConfig(base64.NewDecoder(base64.StdEncoding, strings.NewReader(s[len(pngData):])))
		if err != nil {
			return "<broken picture>", true
		}
		return fmt.Sprintf("<picture, %d by %d>", picture.Width, picture.Height), true
	}
	return "", false
}

// opened masks what was sealed.
func (m *masker) opened(plain string, number bool) string {
	if name := m.fixed[plain]; name != "" {
		return name
	}
	if m.describe != nil {
		if name, ok := m.describe(plain, number); ok {
			return name
		}
	}
	if name, ok := m.random(plain, number); ok {
		return name
	}
	return plain
}

// inURL masks random parameters, also in the text of a URL.
func (m *masker) inURL(s string, number bool) string {
	s = randomParam.ReplaceAllStringFunc(s, func(found string) string {
		p := randomParam.FindStringSubmatch(found)
		return p[1] + "=" + m.named(p[1], p[2], number) + p[3]
	})
	return tokenParam.ReplaceAllStringFunc(s, func(found string) string {
		return "id_token_hint=" + m.signed(strings.TrimPrefix(found, "id_token_hint="), number)
	})
}

// page masks the form token in a page.
func (m *masker) page(s string) string {
	return formToken.ReplaceAllStringFunc(s, func(found string) string {
		return `name="csrfToken" value="` + m.id("hash", formToken.FindStringSubmatch(found)[1]) + `"`
	})
}

// signed shows what a signed token says. Its times are shown from now.
func (m *masker) signed(token string, number bool) string {
	siRaw, err := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if err != nil {
		return "<broken token>"
	}
	v, err := decode(siRaw)
	claims, ok := v.(map[string]any)
	if err != nil || !ok {
		return "<broken token>"
	}
	for _, name := range []string{"iat", "exp", "nbf"} {
		if n, ok := claims[name].(json.Number); ok {
			if at, err := n.Int64(); err == nil {
				if in := time.Until(time.Unix(at, 0)).Round(time.Minute); in.Abs() < 24*time.Hour {
					claims[name] = "now + " + in.String()
				}
			}
		}
	}
	return "<signed token " + encode(m.value(claims, number)) + ">"
}
