// Package portal is the web interface for the people of a tenant, see
// docs/portal.md. The server makes the pages itself. The parts they are built
// from are in ui, and the files they need in static.
package portal

import (
	"bytes"
	"net/http"

	"github.com/a-h/templ"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/portal/static"
)

// Register adds the paths of the portal.
func Register(k *api.Kit) {
	file := func(path string, serve func(*api.Call)) {
		k.Path(path, map[string]api.Route{"GET": {Public: "the page for signing in needs it", NoKeys: true, Do: func(c *api.Call) error {
			guard(c.W.Header())
			serve(c)
			return nil
		}}})
	}
	file(static.Folder+"{version}/{file...}", func(c *api.Call) { static.Serve(c.W, c.R, c.Param("version"), c.Param("file")) })
	file(static.ColorFolder+"{file}", func(c *api.Call) { static.ServeColor(c.W, c.R, c.Param("file")) })
}

// policy is what a browser may do on a page. There is no exception for scripts
// or styles inside of one.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// guard sets the headers of everything the portal answers. They are stricter
// than those of the API.
func guard(h http.Header) {
	h.Set("Content-Security-Policy", policy)
	h.Set("X-Frame-Options", "DENY")
	// With no-referrer a browser sends "Origin: null" with a form, and the
	// server refuses that over plain HTTP.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

// answer sends a page. It is made completely before anything is sent, so nobody
// gets half of one.
func answer(c *api.Call, status int, page templ.Component) error {
	guard(c.W.Header())
	var html bytes.Buffer
	if err := page.Render(c.Context(), &html); err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "text/html; charset=utf-8")
	c.W.WriteHeader(status)
	_, _ = html.WriteTo(c.W)
	return nil
}
