package firewall

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/authz"
	"github.com/fakebizprez/proxcenter-go/backend/publicips/held"
)

// A guest with a public address has rules that say what comes in there. They are changed
// on the page of the address, and by nobody here. See docs/public-addresses.md.

func ofAddress(comment string) bool { return strings.HasPrefix(trimmed(comment), held.Mark) }

var errMarked = &api.Refusal{Status: http.StatusBadRequest, Body: object{"error": "A rule marked for a public address cannot be written here", "code": "INVALID"}}

const ofAnAddress = "This rule belongs to the public address "

// keptFor returns the address that a rule of a guest belongs to, or "". One that is left
// behind, such as in a copy, belongs to nobody.
func keptFor(ctx context.Context, db authz.Querier, connection, vmid string, rule object) (string, error) {
	number, err := strconv.Atoi(vmid)
	if err != nil || !ofAddress(field(rule, "comment")) {
		return "", nil
	}
	card, err := held.On(ctx, db, connection, number)
	if card == nil || err != nil {
		return "", err
	}
	return card.Address, nil
}

// keepOurs refuses to change a rule of a public address. The change is bound to the list
// that was looked at, or it could hit the next rule.
func keepOurs(do func(*request) error) func(*request) error {
	return func(r *request) error {
		vmid, _ := strconv.Atoi(r.Param("vmid"))
		card, err := held.On(r.Context(), r.DB, r.conn.ID, vmid)
		if err != nil {
			return err
		}
		if card == nil {
			return do(r)
		}
		rules, err := r.source().rows(r.Context(), guestPath(r)+"/rules")
		if err != nil {
			return err
		}
		if at, _ := strconv.Atoi(r.Param("pos")); at < len(rules) && ofAddress(field(rules[at], "comment")) {
			return &api.Refusal{Status: http.StatusConflict, Body: object{"error": ofAnAddress + card.Address + ". Change what it lets in on the page of the address.", "code": "MANAGED_RULE"}}
		}
		if len(rules) > 0 {
			r.digest = field(rules[0], "digest")
		}
		return do(r)
	}
}
