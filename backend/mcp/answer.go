package mcp

import (
	"encoding/json"
	"net/http"
	"unicode"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

const brokeOff = "HTTP 500: Server error"

// answer makes the answer of a route into that of the tool.
func (t *tool) answer(g given, a *api.Answered) *sdk.CallToolResult {
	if a.Status >= http.StatusBadRequest {
		var said struct{ Error string }
		_ = json.Unmarshal(a.Body, &said)
		return failed("HTTP %d: %s", a.Status, said.Error)
	}
	return said(string(a.Body))
}

// invisible reports whether a character cannot be seen, and so could hide
// something from a person.
func invisible(r rune) bool {
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}
