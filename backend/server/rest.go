package server

import (
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// page is what a browser gets to see that opens only the name of the server. The
// provider uses the app, and the people of tenants the portal.
var page = template.Must(template.New("").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width">
<title>ProxCenter</title>
<style>
:root { color-scheme: light dark }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 32rem; margin: 20vh auto; padding: 0 1.5rem }
</style>
</head>
<body>
<h1>ProxCenter</h1>
<p>This is the server. Open the ProxCenter app and enter the address <code>{{.Address}}</code>.</p>
<p>Your machines, networks and databases are also in the <a href="/portal">portal</a>.</p>
</body>
</html>
`))

// rest answers what no route does.
func rest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path := r.URL.Path
	switch reads := r.Method == http.MethodGet || r.Method == http.MethodHead; {
	case reads && path == "/":
	case reads && path == "/portal/":
		lead(w, "/portal")
		return
	case reads && (path == "/login" || strings.HasPrefix(path, "/login/")):
		lead(w, signIn(r))
		return
	default:
		web.Fail(w, http.StatusNotFound, "Not found")
		return
	}
	scheme := "http://"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https://"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	_ = page.Execute(w, map[string]any{"Address": scheme + r.Host})
}

func lead(w http.ResponseWriter, to string) {
	w.Header().Set("Location", to)
	w.WriteHeader(http.StatusSeeOther)
}

// signIn is where the old address of the sign-in leads. A failed single sign-on
// and a sign-out at an identity provider end there, at /login/{tenant} for the
// provider of a tenant. The page judges the values, which anyone can write.
func signIn(r *http.Request) string {
	to := url.Values{}
	if _, slug, ok := strings.Cut(r.URL.Path[1:], "/"); ok && slug != "" {
		to.Set("at", slug)
	}
	if reason := r.URL.Query().Get("error"); reason != "" {
		to.Set("error", reason)
	}
	if u, err := url.Parse(r.URL.Query().Get("callbackUrl")); err == nil && strings.HasPrefix(u.Path, "/portal") {
		to.Set("to", u.RequestURI())
	}
	if len(to) == 0 {
		return "/portal/sign-in"
	}
	return "/portal/sign-in?" + to.Encode()
}
