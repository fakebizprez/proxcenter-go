package session

import (
	"errors"
	"testing"
)

func TestSignedOut(t *testing.T) {
	for err, want := range map[error]bool{errNotAuthenticated: true, errEnroll: true, errTenant: false, errAPIToken: false, errors.New("no database"): false, nil: false} {
		if SignedOut(err) != want {
			t.Errorf("%v: %v", err, !want)
		}
	}
}
