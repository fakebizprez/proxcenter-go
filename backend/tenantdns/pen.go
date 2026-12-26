package tenantdns

import (
	"context"
	"errors"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// pen writes one set of records. Whoever has it has the turn of the zone.
type pen struct {
	kit    *api.Kit
	server server
	client *client
	at     string // the zone
	place  string // the name in the workshop, for a request without an answer
}

// put writes a set in the place of the one before, and returns the one that is there
// then. Without records it deletes it. errUnsure says that nobody knows whether it was
// done. After any other error it was not.
func (p pen) put(ctx context.Context, before, want rrset) (rrset, error) {
	if want.seen() == before.seen() {
		return before, nil
	}
	change := map[string]any{"name": want.Name, "type": want.Type, "changetype": "REPLACE", "ttl": want.TTL, "records": want.Records}
	if len(want.Records) == 0 {
		change = map[string]any{"name": want.Name, "type": want.Type, "changetype": "DELETE"}
	}
	err := p.client.send(ctx, http.MethodPatch, p.client.at(p.at), map[string]any{"rrsets": []any{change}}, nil)
	after, looked := p.client.zone(ctx, p.at)
	switch {
	case err == nil:
	case maybeDone(err):
		if looked != nil || after == nil || after.set(canon(want.Name), want.Type).seen() != want.seen() {
			p.kit.Log.Warn("nobody knows whether a record was written", "zone", p.at, "name", want.Name, "error", err)
			workshopOf(p.kit).setUnsure(p.place)
			return before, errUnsure
		}
	case answered(err) == http.StatusUnprocessableEntity:
		var f *failure
		_ = errors.As(err, &f)
		return before, coded(http.StatusBadRequest, "DNS_REFUSED", "The DNS server refuses this: "+f.said)
	default:
		return before, away(p.kit, p.server, err)
	}
	if looked == nil && after != nil {
		return after.set(canon(want.Name), want.Type), nil
	}
	return want, nil
}
