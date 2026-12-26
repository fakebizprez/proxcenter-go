package users

import (
	"net/http"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// TestLongNames has names that are too long for a session cookie.
func TestLongNames(t *testing.T) {
	k := apitest.New(t)
	Register(k)
	long, longest := strings.Repeat("ä", 201), strings.Repeat("ä", 200)
	add := func(email, name string) int {
		return apitest.Ask(t, k, "root", "POST", "/api/v1/users", `{"email":"`+email+`","password":"long enough","name":"`+name+`"}`).Code
	}
	if got := add("one@example.test", long); got != http.StatusBadRequest {
		t.Errorf("a new account with a long name: %d", got)
	}
	if got := add("two@example.test", longest); got != http.StatusOK && got != http.StatusCreated {
		t.Errorf("a new account with 200 characters: %d", got)
	}
	change := func(body string) int {
		return apitest.Ask(t, k, "root", "PATCH", "/api/v1/users/root", body).Code
	}
	if got := change(`{"name":"` + long + `"}`); got != http.StatusBadRequest {
		t.Errorf("a long name: %d", got)
	}
	if got := change(`{"name":"` + longest + `"}`); got != http.StatusOK {
		t.Errorf("200 characters: %d", got)
	}
	// Who has one from before can still change everything else.
	apitest.Exec(t, k, `UPDATE users SET name = '`+long+`' WHERE id = 'root'`)
	if got := change(`{"name":"` + long + `"}`); got != http.StatusOK {
		t.Errorf("a name that stays as it is: %d", got)
	}
}
