package marked

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/proxmox"
)

// Number is what a cluster says about the number of a guest.
type Number string

const (
	Taken  Number = "taken"  // a guest has it, also one that the account may not see
	Vacant Number = "vacant" // no guest has it

	// No guest has these either, but a new one cannot get them. The datacenter option
	// next-id of Proxmox VE 9 says so: it can keep new guests to a range, and give no
	// number twice.
	Retired Number = "retired"
	Outside Number = "outside"
)

// Free reports whether no guest has the number.
func (n Number) Free() bool { return n == Vacant || n == Retired || n == Outside }

// Ask asks a cluster about a number. A list of guests is no proof, because it has only
// those that the account may see. Proxmox looks for a guest first, and at its option only
// when there is none. An answer that nobody knows is an error, as one that did not come.
func Ask(ctx context.Context, p *proxmox.Client, conn proxmox.Connection, number int) (Number, error) {
	_, err := proxmox.Get[any](ctx, p, conn, "/cluster/nextid?vmid="+strconv.Itoa(number))
	var no *proxmox.StatusError
	if err == nil {
		return Vacant, nil
	}
	if !errors.As(err, &no) || no.Status != http.StatusBadRequest {
		return "", err
	}
	says := func(words string) bool { return strings.Contains(no.Message, words) }
	switch {
	case taken(err):
		return Taken, nil
	case says("was used before"):
		return Retired, nil
	case says("below the lower boundary"), says("not below the upper boundary"):
		return Outside, nil
	}
	return "", err
}
