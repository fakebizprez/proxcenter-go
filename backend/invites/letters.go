package invites

import (
	"cmp"
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/alerts"
	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/signin"
)

const (
	sendTime    = 20 * time.Second
	mostLetters = 50 // of a tenant in an hour
	mostToOne   = 5  // of them to one mailbox
	invitePath  = "/portal/invite#"
	dayAndTime  = "2 January 2006, 15:04 UTC"

	closedToNewOnes = "The identity provider of this tenant makes no accounts by itself, so nobody new can sign in through it"
)

// canMail reports whether a letter with a link can go out: there is a mail
// server, and the link would start with https://.
func canMail(ctx context.Context, k *api.Kit) (bool, error) {
	if !strings.HasPrefix(signin.PublicAddress(k), "https://") {
		return false, nil
	}
	return alerts.HasMail(ctx, k)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// letter says what an invitation is for. It has nothing that the inviter could
// write: not their name, not an address that is no plain one, and not the name of
// a role that a tenant made.
func (p prepared) letter(link string, ends time.Time) (title, text string) {
	tenant, role, who := oneLine(p.tenant), "as "+oneLine(p.role.Name), cmp.Or(shown(p.inviter), "An administrator")
	if p.role.OfTenant {
		role = "with a role that " + tenant + " made"
	}
	return "Invitation to " + tenant, fmt.Sprintf(`%s invites you to %s on ProxCenter, %s.

Open this link to join. It works once, until %s:

%s

Whoever has the link can use it, so do not pass it on. If you did not expect this letter, do nothing.
`, who, tenant, role, ends.UTC().Format(dayAndTime), link)
}

// sent is what the inviter learns.
type sent struct {
	Data    invite `json:"data"`
	Mail    string `json:"mail"`              // sent, off or failed
	Link    string `json:"link,omitempty"`    // to pass on, only when no letter went out
	Warning string `json:"warning,omitempty"` // why the link may not help
}

// deliver mails the link of an invitation that is stored, or gives it to the
// inviter. The error of the mail server goes only to the log, because it can
// name the network of the provider.
func (o *office) deliver(c *api.Call, status int, id, token string, p prepared, to string, ends time.Time) error {
	ctx, out := c.Context(), sent{Mail: "off"}
	link := signin.PublicAddress(c.Kit) + invitePath + token
	if p.mail {
		out.Mail = "sent"
		title, text := p.letter(link, ends)
		short, cancel := context.WithTimeout(ctx, sendTime)
		defer cancel()
		if err := alerts.Mail(short, c.Kit, []string{to}, title, text); err != nil {
			c.Log.Warn("an invitation could not be mailed", "invitation", id, "error", err)
			out.Mail = "failed"
		}
	}
	if out.Mail != "sent" {
		out.Link = link
	}
	// Not when it was sent again meanwhile.
	if _, err := c.DB.Exec(ctx, `UPDATE invites SET by_hand = $3, sent_at = CASE WHEN $3 THEN NULL ELSE $4::timestamp END WHERE id = $1 AND token_hash = $2`, id, hashOf(token), out.Mail != "sent", now()); err != nil {
		return fmt.Errorf("note how an invitation went out: %w", err)
	}
	if p.way.Closed() {
		out.Warning = closedToNewOnes
	}
	var err error
	if out.Data, err = read(c, id); err != nil {
		return err
	}
	return c.JSON(status, out)
}

// stamp counts the letter of an invitation, if one goes out.
func (o *office) stamp(c *api.Call, of offer, p prepared) error {
	if !p.mail {
		return nil
	}
	if wait, ok := o.letters.use(o.clock(), limit{of.Tenant, mostLetters}, limit{of.Tenant + " " + mailbox(of.Email), mostToOne}); !ok {
		return tooOften(c, wait, "Too many letters were sent. Try again later.")
	}
	return nil
}
