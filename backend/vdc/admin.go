package vdc

import (
	"errors"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Refresh counts what the guests of a vDC use and returns it with the new
// figures, or with those of before when its cluster does not answer. The caller
// must check who may see it.
func Refresh(c *api.Call, v Details) (Details, error) {
	if err := refreshUsage(c.Context(), c.Kit, v); err != nil && !errors.Is(err, errAway) {
		return v, err
	}
	found, err := List(c.Context(), c.DB, `v.id = $1`, v.ID)
	if err == nil && len(found) == 0 {
		err = errNoVDC
	}
	if err != nil {
		return v, err
	}
	return found[0], nil
}

// Counted reports whether the use of a vDC was ever counted.
func (d Details) Counted() bool { return d.counted != nil }

// AnyHistory answers with the usage history of any vDC, also one that was
// deleted. The caller must be an administrator of the provider.
func AnyHistory(c *api.Call) error {
	p, err := ByID(c.Context(), c.DB, c.Param("id"))
	if err != nil {
		return err
	}
	return answerHistory(c, p)
}
