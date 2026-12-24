package vdc

import (
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// Refresh counts what the guests of a vDC use and returns it with the new
// figures. The caller must check who may see it.
func Refresh(c *api.Call, v Details) (Details, error) {
	if err := refreshUsage(c.Context(), c.Kit, v, false); err != nil {
		return v, err
	}
	found, err := List(c.Context(), c.DB, `v.id = $1`, v.ID)
	if err == nil && len(found) == 0 {
		err = api.Refuse(http.StatusNotFound, "vDC not found")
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
	for _, q := range []string{livePlace, gonePlace} {
		rows, _ := c.DB.Query(c.Context(), q, c.Param("id"))
		found, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Place])
		if err != nil {
			return err
		}
		if len(found) > 0 {
			return answerHistory(c, found[0])
		}
	}
	return api.Refuse(http.StatusNotFound, "vDC not found")
}
