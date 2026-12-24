package console

import (
	"context"
	"errors"
	"math"
	"net/http"
	"time"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
	"github.com/fakebizprez/proxcenter-go/backend/socket"
	"github.com/fakebizprez/proxcenter-go/backend/tenant"
)

// look returns the check of the rights behind a console: the same as when it
// was opened, except that the guest may have moved to another node.
func (one *pass) look(c *api.Call) func(context.Context) error {
	return func(ctx context.Context) error {
		now, err := (&api.Call{Kit: c.Kit, W: c.W, R: c.R.WithContext(ctx), Caller: c.Caller}).Renew()
		if err != nil {
			return socket.SessionEnded(ctx, c, err)
		}
		if _, err = one.target.check(now, true); err == nil {
			return nil
		}
		return why(one.target, err)
	}
}

// why turns a refusal of check into the reason to close a console. Any other
// error stays what it is: nobody could tell.
func why(t target, err error) error {
	var permission *api.Refusal
	var scope *tenant.Refusal
	switch {
	case errors.Is(err, proxmox.ErrNotFound):
		return &socket.Withdrawn{Cause: "connection_removed"}
	case errors.As(err, &permission) && permission.Status == http.StatusForbidden:
		return &socket.Withdrawn{Cause: "permission_removed"}
	case errors.As(err, &scope) && scope.Unwrap() == nil && (scope.Status == http.StatusForbidden || scope.Status == http.StatusNotFound):
		if t.guest == "" {
			return &socket.Withdrawn{Cause: "permission_removed"}
		}
		return &socket.Withdrawn{Cause: "guest_out_of_scope"}
	}
	return err
}

// withdraw records that a console was closed because its rights are gone. A
// console leaves one row, however many WebSockets it has.
func (s *consoles) withdraw(c *api.Call, one *pass, gone *socket.Withdrawn) {
	s.forget(one)
	one.ended.Do(func() {
		t := one.target
		row := audit.Entry{Action: "console.close", Category: t.category(), ResourceType: t.guest, ResourceID: t.vmid, UserID: one.user, Email: c.Caller.Email, Tenant: one.tenant,
			Details: map[string]any{"connectionId": t.conn, "node": t.node, "reason": "revoked", "cause": gone.Cause, "durationSeconds": int(math.Round(time.Since(one.opened).Seconds()))}}
		if t.guest == "" {
			row.ResourceType, row.ResourceID = "node", t.node
		}
		if _, err := c.Audit.Record(context.WithoutCancel(c.Context()), row); err != nil {
			c.Log.Error("cannot record that a console was closed", "error", err)
		}
	})
}
