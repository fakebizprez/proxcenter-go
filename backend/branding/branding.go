// Package branding has the looks of a tenant: name, logos, colors and the
// picture behind the sign-in page.
//
// Intended differences from Node: Go cannot draw SVG, so an SVG logo has no
// copy for emails until Node next starts and makes it.
package branding

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// Register adds the routes, and takes in the pictures of older versions.
func Register(k *api.Kit) {
	k.Background(func(ctx context.Context) { takeIn(ctx, k) })
	const signIn = "the sign-in page has the looks of the installation"
	change := func(resource string) *audit.Route {
		return &audit.Route{Category: "settings", ResourceType: resource}
	}
	k.Path("/api/v1/settings/branding", map[string]api.Route{"GET": {Do: get}, "PUT": {Do: put, Audit: change("branding")}})
	k.Path("/api/v1/settings/branding/logo", map[string]api.Route{
		"POST":   {Do: uploadLogo, Audit: change("logo")},
		"DELETE": {Do: removeLogo, Audit: change("logo")},
	})
	k.Path("/api/v1/settings/branding/public", map[string]api.Route{"GET": {Do: getPublic, Public: signIn}})
	k.Path(uploads+"{filename}", map[string]api.Route{"GET": {Public: signIn, Do: serve("branding", "branding", map[string]string{
		"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "svg": "image/svg+xml", "webp": "image/webp", "ico": "image/x-icon",
	})}})
	k.Path("/api/v1/settings/login-background", map[string]api.Route{
		"GET":    {Do: getBackground, Public: signIn},
		"POST":   {Do: uploadBackground, Audit: change("login_background")},
		"DELETE": {Do: removeBackground, Audit: change("login_background")},
	})
	k.Path(backgrounds+"{filename}", map[string]api.Route{"GET": {Public: signIn, Do: serve("login-bg", "login-bg", map[string]string{
		"png": "image/png", "jpg": "image/jpeg", "jpeg": "image/jpeg", "webp": "image/webp", "gif": "image/gif",
	})}})
}

func defaults() map[string]any {
	return map[string]any{
		"enabled": false, "appName": "ProxCenter", "logoUrl": "", "faviconUrl": "", "loginLogoUrl": "", "primaryColor": "", "footerText": "", "browserTitle": "",
		"poweredByVisible": true, "loginTagline": "", "loginHighlights": []any{}, "docsUrl": "", "supportUrl": "", "changelogUrl": "", "hideVersion": false,
	}
}

func publicDefaults() map[string]any {
	d := defaults()
	delete(d, "footerText")
	return d
}

// truthy is what JavaScript takes for true in a condition.
func truthy(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case string:
		return v != ""
	case float64:
		return v != 0 && !math.IsNaN(v)
	}
	return true
}

var addresses = []string{"logoUrl", "faviconUrl", "loginLogoUrl"}

// load reads the looks of a tenant, with addresses and color ready to use.
func load(c *api.Call, tenant string) (map[string]any, error) {
	saved, owner, err := settings.Get(c.Context(), c.DB, "branding", tenant)
	if err != nil {
		return nil, err
	}
	if owner == "" {
		owner = tenant
	}
	looks := settings.Spread(defaults(), saved)
	for _, field := range addresses {
		if !truthy(looks[field]) {
			continue
		}
		address, ok := looks[field].(string)
		if !ok {
			return nil, fmt.Errorf("the stored %s is not text", field)
		}
		looks[field] = scoped(address, owner, tenant)
	}
	looks["primaryColor"], _ = settings.HexColor(looks["primaryColor"])
	return looks, nil
}

func get(c *api.Call) error {
	if err := settings.SuperAdmin(c); err != nil {
		return err
	}
	looks, err := load(c, c.Caller.Tenant)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, looks)
}

func put(c *api.Call) error {
	if err := settings.SuperAdmin(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	looks := settings.Spread(defaults(), body)
	color, ok := settings.HexColor(looks["primaryColor"])
	if !ok && truthy(looks["primaryColor"]) {
		return api.Refuse(http.StatusBadRequest, "Invalid primaryColor: expected a hex colour such as #00ECB2")
	}
	looks["primaryColor"] = color
	for _, field := range addresses {
		if address, ok := looks[field].(string); ok {
			looks[field] = bare(address)
		}
	}
	if err := settings.Set(c.Context(), c.DB, "branding", c.Caller.Tenant, looks); err != nil {
		return err
	}
	looks["success"] = true
	return c.JSON(http.StatusOK, looks)
}

// getPublic answers everyone, with what the pages need before sign-in.
func getPublic(c *api.Call) error {
	h := c.W.Header()
	h.Set("Cache-Control", "private, no-store")
	h.Set("Vary", "Cookie, Authorization")
	looks, err := load(c, tenantOf(c))
	if err != nil {
		c.Log.Error("cannot read the branding", "error", err)
	}
	if err != nil || !truthy(looks["enabled"]) {
		return c.JSON(http.StatusOK, publicDefaults())
	}
	out := map[string]any{"enabled": true, "hideVersion": truthy(looks["hideVersion"]), "loginHighlights": highlights(looks["loginHighlights"])}
	for _, field := range []string{"appName", "logoUrl", "faviconUrl", "loginLogoUrl", "primaryColor", "browserTitle", "poweredByVisible", "showGithubStars", "showDocs", "showWhatsNew", "showSubscription"} {
		if v, ok := looks[field]; ok {
			out[field] = v
		}
	}
	for _, field := range []string{"loginTagline", "docsUrl", "supportUrl", "changelogUrl"} {
		out[field], _ = looks[field].(string)
	}
	return c.JSON(http.StatusOK, out)
}

// highlights keeps the first three that are complete.
func highlights(raw any) []any {
	list, _ := raw.([]any)
	out := slices.DeleteFunc(slices.Clone(list), func(v any) bool {
		h, _ := v.(map[string]any)
		_, icon := h["icon"].(string)
		_, text := h["text"].(string)
		return !icon || !text
	})
	return append([]any{}, out[:min(3, len(out))]...)
}

var (
	slots     = []string{"logo", "favicon", "loginLogo"}
	logoTypes = []string{"image/png", "image/jpeg", "image/svg+xml", "image/webp", "image/x-icon", "image/vnd.microsoft.icon"}
)

const (
	emailSlot     = "logo-email" // the copy of the logo for emails
	maxLogo       = 5 << 20
	maxBackground = 10 << 20
)

type uploaded struct {
	Success bool   `json:"success"`
	URL     string `json:"imageUrl"`
}

func uploadLogo(c *api.Call) error {
	if err := settings.SuperAdmin(c); err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	file, slot, err := readForm(c.R, maxLogo)
	switch {
	case err != nil:
		return api.Refuse(http.StatusInternalServerError, "The request body is not a form")
	case file == nil:
		return bad("No file provided")
	case !slices.Contains(slots, slot):
		return bad("Invalid type. Must be logo, favicon, or loginLogo")
	case !slices.Contains(logoTypes, file.Type):
		return bad("Invalid file type")
	case len(file.Data) > maxLogo:
		return bad("File too large (max 5MB)")
	}
	file.Ext = strings.ToLower(file.Name[strings.LastIndexByte(file.Name, '.')+1:])
	if file.Ext == "" {
		file.Ext = "png"
	}
	var small []byte
	if slot == "logo" {
		small = emailLogo(file.Data)
	}
	tenant := c.Caller.Tenant
	err = c.Tx(func(tx pgx.Tx) error {
		if err := storeAsset(c.Context(), tx, tenant, "branding", slot, file.asset); err != nil || slot != "logo" {
			return err
		}
		if small != nil {
			return storeAsset(c.Context(), tx, tenant, "branding", emailSlot, asset{"png", "image/png", small})
		}
		return removeAsset(c.Context(), tx, tenant, "branding", emailSlot) // it shows the logo before this one
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, uploaded{true, scoped(fmt.Sprintf("%s%s.%s?t=%d", uploads, slot, file.Ext, time.Now().UnixMilli()), tenant, tenant)})
}

func removeLogo(c *api.Call) error {
	if err := settings.SuperAdmin(c); err != nil {
		return err
	}
	body, err := settings.Body(c)
	if err != nil {
		return err
	}
	if body == nil {
		return api.Refuse(http.StatusInternalServerError, "The request body is not an object")
	}
	fields, _ := body.(map[string]any)
	slot, _ := fields["type"].(string)
	if !slices.Contains(slots, slot) {
		return api.Refuse(http.StatusBadRequest, "Invalid type")
	}
	err = c.Tx(func(tx pgx.Tx) error {
		if err := removeAsset(c.Context(), tx, c.Caller.Tenant, "branding", slot); err != nil || slot != "logo" {
			return err
		}
		return removeAsset(c.Context(), tx, c.Caller.Tenant, "branding", emailSlot)
	})
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}

const backgrounds = "/api/v1/settings/login-background/serve/"

func backgroundURL(ext string) string {
	return fmt.Sprintf("%sbackground.%s?t=%d", backgrounds, ext, time.Now().UnixMilli())
}

func getBackground(c *api.Call) error {
	var address *string
	a, err := loadAsset(c.Context(), c.DB, tenantOf(c), "login-bg", "background")
	if err != nil {
		c.Log.Error("cannot read the picture of the sign-in page", "error", err)
	}
	if a != nil {
		s := backgroundURL(a.Ext)
		address = &s
	}
	return c.JSON(http.StatusOK, map[string]*string{"imageUrl": address})
}

var backgroundTypes = map[string]string{"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp", "image/gif": "gif"}

func uploadBackground(c *api.Call) error {
	if err := c.CanGlobally(settings.Permission); err != nil {
		return err
	}
	bad := func(message string) error { return api.Refuse(http.StatusBadRequest, message) }
	file, _, err := readForm(c.R, maxBackground)
	switch {
	case err != nil:
		return api.Refuse(http.StatusInternalServerError, "Upload failed")
	case file == nil:
		return bad("No file provided")
	case backgroundTypes[file.Type] == "":
		return bad("Invalid file type")
	case len(file.Data) > maxBackground:
		return bad("File too large")
	}
	file.Ext = backgroundTypes[file.Type]
	if err := storeAsset(c.Context(), c.DB, c.Caller.Tenant, "login-bg", "background", file.asset); err != nil {
		c.Log.Error("cannot store the picture of the sign-in page", "error", err)
		return api.Refuse(http.StatusInternalServerError, "Upload failed")
	}
	return c.JSON(http.StatusOK, uploaded{true, backgroundURL(file.Ext)})
}

func removeBackground(c *api.Call) error {
	if err := c.CanGlobally(settings.Permission); err != nil {
		return err
	}
	if err := removeAsset(c.Context(), c.DB, c.Caller.Tenant, "login-bg", "background"); err != nil {
		c.Log.Error("cannot remove the picture of the sign-in page", "error", err)
		return api.Refuse(http.StatusInternalServerError, "Delete failed")
	}
	return c.JSON(http.StatusOK, map[string]bool{"success": true})
}
