package branding

import (
	_ "embed"
	"encoding/base64"
	"path"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/loose"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

//go:embed proxcenter.png
var ownLogo []byte

// ReportLooks is what a report shows of the caller's tenant.
type ReportLooks struct {
	Color string
	Logo  string // the picture itself, as a data address
	Name  string // of the application, empty for ProxCenter
}

// ForReport returns the looks of a report. The program that makes the PDF
// loads nothing, so the logo is part of the page.
func ForReport(c *api.Call) (ReportLooks, error) {
	looks := ReportLooks{Color: "#E57000", Logo: dataAddress("image/png", ownLogo)}
	saved, owner, err := settings.Get(c.Context(), c.DB, "branding", c.Caller.Tenant)
	if err != nil {
		return looks, err
	}
	stored, _ := saved.(map[string]any)
	if !truthy(stored["enabled"]) {
		return looks, nil
	}
	if color, ok := settings.HexColor(stored["primaryColor"]); ok && color != "" {
		looks.Color = color
	}
	looks.Name = loose.Text(stored["appName"])
	address, _ := stored["logoUrl"].(string)
	if address == "" {
		return looks, nil
	}
	address, _, _ = strings.Cut(address, "?")
	slot := path.Base(address)
	if dot := strings.LastIndexByte(slot, '.'); dot > 0 {
		slot = slot[:dot]
	}
	logo, err := loadAsset(c.Context(), c.DB, owner, "branding", slot)
	if err == nil && logo != nil {
		looks.Logo = dataAddress(logo.Type, logo.Data)
	}
	return looks, err
}

func dataAddress(kind string, data []byte) string {
	return "data:" + kind + ";base64," + base64.StdEncoding.EncodeToString(data)
}
