package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/harness/pgtest"
)

// The whole server answers these, also to somebody who is not signed in.
func TestInvitesAreThere(t *testing.T) {
	s := signinServer(t, pgtest.New(t))
	if err := s.kit.Keys.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, body string
		status             int
		code               string
	}{
		{"GET", "/api/v1/invites", "", 401, ""},
		{"POST", "/api/v1/invites", "{}", 401, ""},
		{"POST", "/api/v1/invites/x/resend", "", 401, ""},
		{"DELETE", "/api/v1/invites/x", "", 401, ""},
		{"GET", "/api/v1/invites/accept", "", 404, "LINK_UNUSABLE"},
		{"POST", "/api/v1/invites/accept", `{"token":"x"}`, 404, "LINK_UNUSABLE"},
		{"POST", "/api/v1/auth/password", "{}", 401, ""},
		{"POST", "/api/v1/auth/password/forgot", `{"email":"a@x.test"}`, 409, "NO_MAIL"},
		{"GET", "/api/v1/auth/password/reset", "", 404, "LINK_UNUSABLE"},
		{"POST", "/api/v1/auth/password/reset", `{"token":"x","password":"y"}`, 404, "LINK_UNUSABLE"},
	} {
		res := ask(s, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		var got struct{ Code string }
		if err := json.NewDecoder(res.Body).Decode(&got); err != nil || res.StatusCode != tc.status || got.Code != tc.code {
			t.Errorf("%s %s: %d %q %v", tc.method, tc.path, res.StatusCode, got.Code, err)
		}
	}
}
