package signin

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
	"github.com/fakebizprez/proxcenter-go/backend/users"
)

func TestPasswordRule(t *testing.T) {
	k := apitest.New(t)
	apitest.Exec(t, k, `INSERT INTO security_policies (id, tenant_id, updated_at) VALUES ('default', 'default', now()) ON CONFLICT DO NOTHING`)
	for _, tc := range []struct {
		policy, password string
		missing          string // a part of the sentence, or "" when it is allowed
	}{
		{"", "1234567", "at least 8 characters"},
		{"", "12345678", ""},
		{"", "pässwör", "at least 8 characters"}, // seven letters, nine bytes
		{"password_min_length = 4", "12345", "at least 8 characters"},
		{"password_min_length = -1", "12345", "at least 8 characters"},
		{"password_min_length = 12", "12345678901", "at least 12 characters"},
		{"password_min_length = 12", "123456789012", ""},
		{"password_require_uppercase = true", "abcdefgh", "a capital letter"},
		{"password_require_uppercase = true", "Äbcdefgh", ""},
		{"password_require_lowercase = true", "ABCDEFGH", "a small letter"},
		{"password_require_lowercase = true", "aBCDEFGH", ""},
		{"password_require_numbers = true", "abcdefgh", "a number"},
		{"password_require_numbers = true", "abcdefg1", ""},
		{"password_require_special = true", "abcdefg1", "a special character"},
		{"password_require_special = true", "abcdefg 1", ""},
		{"password_require_numbers = true, password_require_special = true", "abc", "at least 8 characters, a number and a special character"},
	} {
		apitest.Exec(t, k, `UPDATE security_policies SET password_min_length = 8, password_require_uppercase = false, password_require_lowercase = false, password_require_numbers = false, password_require_special = false`)
		if tc.policy != "" {
			apitest.Exec(t, k, `UPDATE security_policies SET `+tc.policy)
		}
		err := CheckNewPassword(t.Context(), k.DB, "password", tc.password)
		if tc.missing == "" {
			if err != nil {
				t.Errorf("%+v: %v", tc, err)
			}
			continue
		}
		var no *api.Refusal
		if !errors.As(err, &no) || no.Status != http.StatusBadRequest {
			t.Errorf("%+v: %v", tc, err)
			continue
		}
		text, _ := json.Marshal(no.Body)
		if !strings.Contains(string(text), "needs "+tc.missing+`."`) || !strings.Contains(string(text), `"fieldErrors":{"password":["`) || !strings.Contains(string(text), `"code":"PASSWORD_RULE"`) || strings.Contains(string(text), tc.password) {
			t.Errorf("%+v: %s", tc, text)
		}
	}
	// Without a row there is still a rule.
	apitest.Exec(t, k, `DELETE FROM security_policies`)
	if err := CheckNewPassword(t.Context(), k.DB, "password", "1234567"); err == nil {
		t.Error("seven characters without a policy")
	}
}

// ownStage has ann with a password in the form of old versions, and says whether
// it counts as one that she set herself.
func ownStage(t *testing.T) (k *api.Kit, own func(user string) bool) {
	k = apitest.New(t)
	users.Register(k)
	if err := k.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	apitest.Exec(t, k, `INSERT INTO users (id, email, role, auth_provider, password, enabled, created_at, updated_at) VALUES ('ann', 'ann@example.test', 'user', 'credentials', '00:`+saltedHash("old password", "00", 100000)+`', true, now(), now())`,
		`INSERT INTO user_tenants (user_id, tenant_id, is_default, joined_at) VALUES ('ann', 'default', true, now())`)
	return k, func(user string) bool {
		t.Helper()
		var hash string
		if err := k.DB.QueryRow(t.Context(), `SELECT password FROM users WHERE id = $1`, user).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		yes, err := IsOwnPassword(t.Context(), k.DB, user, hash, false)
		if err != nil {
			t.Fatal(err)
		}
		return yes
	}
}

// mailedPassword says whether the password of a user goes back to a letter.
func mailedPassword(t *testing.T, k *api.Kit, user string) bool {
	t.Helper()
	yes, err := IsOwnPassword(t.Context(), k.DB, user, hashOfUser(t, k, user), true)
	if err != nil {
		t.Fatal(err)
	}
	return yes
}

func hashOfUser(t *testing.T, k *api.Kit, user string) (hash string) {
	t.Helper()
	if err := k.DB.QueryRow(t.Context(), `SELECT password FROM users WHERE id = $1`, user).Scan(&hash); err != nil {
		t.Fatal(err)
	}
	return hash
}

func TestOwnPassword(t *testing.T) {
	k, own := ownStage(t)
	keepAs := func(hash string, mailed bool) {
		t.Helper()
		if err := pgx.BeginFunc(t.Context(), k.DB, func(tx pgx.Tx) error { return KeepOwnPassword(t.Context(), tx, "ann", hash, mailed) }); err != nil {
			t.Fatal(err)
		}
	}
	keep := func(hash string) { t.Helper(); keepAs(hash, false) }
	signIn := func(password string) {
		t.Helper()
		if _, err := withPassword(apitest.Call(t, k, ""), "ann@example.test", password, ""); err != nil {
			t.Fatal(err)
		}
	}
	if own("ann") {
		t.Error("nobody said that she set it")
	}
	old := hashOfUser(t, k, "ann")
	signIn("old password") // stores a stronger hash
	if hashOfUser(t, k, "ann") == old || own("ann") {
		t.Error("a new hash of the same password made it her own")
	}

	apitest.Exec(t, k, `UPDATE users SET password = '`+old+`' WHERE id = 'ann'`)
	keep(old)
	if !own("ann") {
		t.Error("a row that fits does not count")
	}
	signIn("old password")
	if hashOfUser(t, k, "ann") == old || !own("ann") {
		t.Error("a new hash of the same password lost it")
	}
	signIn("old password")
	if !own("ann") {
		t.Error("a sign-in that changes nothing lost it")
	}
	if mailedPassword(t, k, "ann") {
		t.Error("it came with no letter")
	}
	for _, mailed := range []bool{true, false} { // the last one counts
		apitest.Exec(t, k, `UPDATE users SET password = '`+old+`' WHERE id = 'ann'`)
		keepAs(old, mailed)
		signIn("old password")
		if !own("ann") || mailedPassword(t, k, "ann") != mailed {
			t.Errorf("set with a letter: %v, and after a new hash it is %v", mailed, mailedPassword(t, k, "ann"))
		}
	}

	send := func(by, method, path, body string) {
		t.Helper()
		r := httptest.NewRequest(method, "/api/v1/users"+path, strings.NewReader(body))
		r.AddCookie(apitest.SignIn(t, k, by))
		w := httptest.NewRecorder()
		if k.Answer(w, r); w.Code != http.StatusOK {
			t.Fatalf("%s %s by %s: %d %s", method, path, by, w.Code, w.Body)
		}
	}
	// A change under "Users" is not one: nobody asks there for the old password.
	for _, by := range []string{"root", "ann"} {
		keep(hashOfUser(t, k, "ann"))
		send(by, "PATCH", "/ann", `{"password":"set by `+by+`"}`)
		if own("ann") {
			t.Errorf("after a change by %s", by)
		}
	}
	send("root", "POST", "", `{"email":"bob@example.test","password":"set by root"}`)
	var bob string
	if err := k.DB.QueryRow(t.Context(), `SELECT id FROM users WHERE email = 'bob@example.test'`).Scan(&bob); err != nil || own(bob) {
		t.Errorf("an account that somebody made: %v", err)
	}
	// It goes with its user.
	keep("x")
	apitest.Exec(t, k, `DELETE FROM users WHERE id = 'ann'`)
	var left int
	if err := k.DB.QueryRow(t.Context(), `SELECT count(*) FROM own_passwords`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d left, %v", left, err)
	}
}
