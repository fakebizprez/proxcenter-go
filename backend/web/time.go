package web

import (
	"fmt"
	"time"
)

// Time is a time that JSON shows the way JavaScript does: in UTC, always with
// three decimals.
type Time struct{ time.Time }

// MarshalJSON implements json.Marshaler.
func (t Time) MarshalJSON() ([]byte, error) {
	return []byte(t.UTC().Format(`"2006-01-02T15:04:05.000Z"`)), nil
}

// Scan implements sql.Scanner.
func (t *Time) Scan(v any) error {
	at, ok := v.(time.Time)
	if !ok {
		return fmt.Errorf("cannot read %T as a time", v)
	}
	t.Time = at
	return nil
}
