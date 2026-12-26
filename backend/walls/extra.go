package walls

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/guests"
	"github.com/fakebizprez/proxcenter-go/backend/ids"
	"github.com/fakebizprez/proxcenter-go/backend/marked"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// This file is about extra addresses: those that a person allows a card besides
// its own, such as one that two guests share. Nobody else gets them any more.

// extra is an address that a card may use besides its own.
type extra struct {
	Card    string `json:"card"`
	Address string `json:"address"`
	Note    string `json:"note"`
}

const (
	mostExtra = 32  // for a card
	longest   = 200 // characters of a note
)

func bad(format string, args ...any) error {
	return api.Refuse(http.StatusBadRequest, fmt.Sprintf(format, args...))
}

// at says which value of a request a refusal is about, so that a form can show it there.
func at(err error, field string, args ...any) error {
	var no *api.Refusal
	if !errors.As(err, &no) {
		return err
	}
	body, coded := no.Body.(map[string]any)
	if !coded {
		body = map[string]any{"error": no.Error()}
	}
	text, _ := body["error"].(string)
	body["details"] = map[string]any{"formErrors": []string{}, "fieldErrors": map[string][]string{fmt.Sprintf(field, args...): {text}}}
	return &api.Refusal{Status: no.Status, Body: body}
}

func checkNote(note string) error {
	if utf8.RuneCountInString(note) > longest || strings.ContainsFunc(note, unicode.IsControl) {
		return bad("A note has at most %d characters, all in one line", longest)
	}
	return nil
}

// address reads a single address, also one with the prefix of a single one.
func address(text string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(text)
	if p, isNet := netip.ParsePrefix(text); isNet == nil && p.IsSingleIP() {
		ip, err = p.Addr(), nil
	}
	if err != nil || ip.Zone() != "" || ip.Is4In6() {
		return ip, bad("%s is no address", text)
	}
	return ip, nil
}

// wanted turns what a person asks for into what the cards need, and refuses what a
// card cannot have.
func (w *work) wanted(ctx context.Context, c *api.Call, all []extra) (out []claim, err error) {
	per := map[string]int{}
	const field = "spoofing.extra.%d."
	for i, e := range all {
		if err := checkNote(e.Note); err != nil {
			return nil, at(err, field+"note", i)
		}
		ip, err := address(e.Address)
		if err != nil {
			return nil, at(err, field+"address", i)
		}
		if !slices.Contains(marked.Cards(w.Config), e.Card) {
			return nil, at(bad("This guest has no card %s", e.Card), field+"card", i)
		}
		n := w.nets[bridgeOf(w.Config, e.Card)]
		if n == nil || n.Public {
			return nil, at(bad("The addresses of the network of %s are not managed here, so it needs no extra ones", e.Card), field+"card", i)
		}
		one := claim{Connection: w.g.Conn.ID, VMID: w.g.VMID, Card: e.Card, Subnet: n.Subnet, Who: For{Kind: Person}, Net: only(ip), Note: e.Note}
		if slices.ContainsFunc(out, one.like) {
			continue
		}
		if err := w.free(one); err != nil {
			return nil, at(err, field+"address", i)
		}
		if err := w.mayShare(ctx, c, one); err != nil {
			return nil, at(err, field+"address", i)
		}
		if per[e.Card]++; per[e.Card] > mostExtra {
			return nil, bad("A card has at most %d extra addresses", mostExtra)
		}
		out = append(out, one)
	}
	return out, nil
}

// like reports whether two claims of one guest are for the same address at the same
// card.
func (c claim) like(o claim) bool { return c.Card == o.Card && c.Net == o.Net }

// mayShare refuses an extra address that another guest has, unless the caller may change
// the wall of that one too. One that the guest has already stays.
func (w *work) mayShare(ctx context.Context, c *api.Call, one claim) error {
	if slices.ContainsFunc(w.extras(), one.like) {
		return nil
	}
	for _, o := range w.claims {
		if o.of(w.g) || o.Who.Kind != Person || o.Net != one.Net || o.Subnet != one.Subnet {
			continue
		}
		if may, err := w.mayChange(ctx, c, o); err != nil {
			return err
		} else if !may {
			return taken(one)
		}
	}
	return nil
}

// mayChange reports whether the caller may change the wall of the guest that has a claim.
func (w *work) mayChange(ctx context.Context, c *api.Call, of claim) (bool, error) {
	conn, err := c.PVE(of.Connection)
	if err == nil {
		var r *row
		if r, err = rowOf(ctx, w.k.DB, Guest{Conn: conn, VMID: of.VMID}); err == nil && r != nil {
			number := strconv.Itoa(of.VMID)
			var node string
			if node, err = guests.Locate(ctx, w.k.Proxmox, conn, r.Kind, number); err == nil && node != "" {
				_, err = w.allowed(c, manage, conn.ID, r.Kind, node, number)
				return err == nil, notRefused(err)
			}
		}
	}
	return false, notRefused(err)
}

func notRefused(err error) error {
	if api.IsRefusal(err) || errors.Is(err, proxmox.ErrNotFound) {
		return nil
	}
	return err
}

// free refuses an extra address that somebody else has, or that is not one for
// guests. It names no guest, because the caller may not see it.
func (w *work) free(c claim) error {
	n := w.nets[bridgeOf(w.Config, c.Card)]
	if n == nil {
		return nil
	}
	switch why := w.g.refusal(n, w.claims, c.Net.Addr(), c.Who); why {
	case "":
		return nil
	case "taken":
		return taken(c)
	default:
		return bad("%s cannot have %s, because %s", c.Card, c.Net.Addr(), because[why])
	}
}

func taken(c claim) error {
	return conflict("ADDRESS_TAKEN", fmt.Sprintf("%s cannot have %s, because %s", c.Card, c.Net.Addr(), because["taken"]), nil)
}

func (w *work) isExtra(c claim) bool { return c.of(w.g) && c.Who.Kind == Person }

// extras returns the extra addresses of the guest as they are now.
func (w *work) extras() []claim {
	return slices.DeleteFunc(slices.Clone(w.claims), func(c claim) bool { return !w.isExtra(c) })
}

// swap goes on as if the guest had other extra addresses. Those that a person takes
// away stop at once, and not only after the next start.
func (w *work) swap(next []claim) {
	for _, had := range w.extras() {
		if !slices.ContainsFunc(next, had.like) {
			w.dropped = append(w.dropped, had.Net)
		}
	}
	w.claims = append(slices.DeleteFunc(slices.Clone(w.claims), w.isExtra), next...)
}

// setExtras stores other extra addresses, and takes them from all who may use what
// is free. After an error nothing is stored. The caller holds the networks.
func (w *work) setExtras(ctx context.Context, next []claim) error {
	had := w.extras()
	err := w.storeExtras(ctx, next)
	for _, c := range next {
		if err == nil {
			err = w.free(c) // somebody may have got it meanwhile
		}
		if err == nil && c.Net.Addr().Is4() {
			err = w.makeRoom(ctx, c.Subnet, c.Net.Addr(), w.g, c.Who)
		}
	}
	if err != nil {
		return errors.Join(err, w.storeExtras(context.WithoutCancel(ctx), had))
	}
	return nil
}

func (w *work) storeExtras(ctx context.Context, all []claim) error {
	tx, err := w.k.DB.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store the extra addresses of a guest: %w", err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx)) //nolint:errcheck // nothing to do after a commit
	_, err = tx.Exec(ctx, `DELETE FROM guest_wall_addresses WHERE connection_id = $1 AND vmid = $2 AND who_kind = $3`, w.g.Conn.ID, w.g.VMID, Person)
	for _, c := range all {
		if err == nil {
			_, err = tx.Exec(ctx, `INSERT INTO guest_wall_addresses (id, connection_id, vmid, card, address, subnet_id, who_kind, note, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
				ids.UUID(), w.g.Conn.ID, w.g.VMID, c.Card, c.Net.String(), c.Subnet, Person, c.Note, now())
		}
	}
	if err == nil {
		err = tx.Commit(ctx)
	}
	if err != nil {
		return fmt.Errorf("store the extra addresses of a guest: %w", err)
	}
	return w.stored(ctx)
}

// shown writes the extra addresses of a guest for people.
func shown(g Guest, claims []claim) []extra {
	out := []extra{}
	for _, c := range claims {
		if c.of(g) && c.Who.Kind == Person {
			out = append(out, extra{c.Card, text(c.Net), c.Note})
		}
	}
	slices.SortFunc(out, func(a, b extra) int { return cmp.Or(cmp.Compare(a.Card, b.Card), cmp.Compare(a.Address, b.Address)) })
	return out
}
