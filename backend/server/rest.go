package server

import (
	"html/template"
	"net/http"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/web"
)

// page is all that a browser gets to see. People use the desktop app.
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
{{if .Refused}}<p>The sign-in did not work. Close this window and try again in the app.</p>
{{else}}<p>This is the server. Open the ProxCenter app and enter the address <code>{{.Address}}</code>.</p>{{end}}
</body>
</html>
`))

// rest answers what no route does.
func rest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	path := r.URL.Path
	if r.Method != http.MethodGet && r.Method != http.MethodHead || path != "/" && path != "/login" && !strings.HasPrefix(path, "/login/") {
		web.Fail(w, http.StatusNotFound, "Not found")
		return
	}
	scheme := "http://"
	if r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https" {
		scheme = "https://"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'")
	_ = page.Execute(w, map[string]any{"Refused": r.URL.Query().Has("error"), "Address": scheme + r.Host})
}
