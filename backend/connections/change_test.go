package connections

import (
	"errors"
	"net/http"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/api/apitest"
)

// addStored adds a connection with a secret and returns a way to read both its
// address and its secret.
func addStored(t *testing.T, k *api.Kit, id, kind, secret string) func() (string, string) {
	t.Helper()
	sealed, err := k.Keys.Encrypt(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.DB.Exec(t.Context(), `INSERT INTO "Connection" (id, tenant_id, name, type, "baseUrl", "insecureTLS", "apiTokenEnc", "updatedAt") VALUES ($1, 'default', $1, $2, 'https://127.0.0.1:1', true, $3, now())`, id, kind, sealed); err != nil {
		t.Fatal(err)
	}
	return func() (address, stored string) {
		t.Helper()
		if err := k.DB.QueryRow(t.Context(), `SELECT "baseUrl", "apiTokenEnc" FROM "Connection" WHERE id = $1`, id).Scan(&address, &stored); err != nil {
			t.Fatal(err)
		}
		if stored, err = k.Keys.Decrypt(stored); err != nil {
			t.Fatal(err)
		}
		return address, stored
	}
}

func statusOf(err error) int {
	if r := (*api.Refusal)(nil); errors.As(err, &r) {
		return r.Status
	}
	return 0
}

func TestTheLoginOfAHypervisorStaysOutOfATokenOfAServer(t *testing.T) {
	k := apitest.New(t)
	read := addStored(t, k, "pbs", "pbs", "root@pam!x:stored-secret")
	// The token given is not kept, so the stored secret would go to the new address.
	if err := change(apitest.Call(t, k, `{"baseUrl": "https://127.0.0.1:2", "apiToken": "new@pam!y:z", "vmwareUser": "u"}`, "id", "pbs")); err != nil {
		t.Fatal(err)
	}
	if address, secret := read(); address != "https://127.0.0.1:2" || secret != "new@pam!y:z" {
		t.Errorf("%s now gets %s", address, secret)
	}
}

func TestANewAddressNeedsThePasswordAgain(t *testing.T) {
	k := apitest.New(t)
	read := addStored(t, k, "esxi", "vmware", "root:pw")
	for body, want := range map[string]int{
		`{"baseUrl": "https://127.0.0.1:2"}`:                                               http.StatusBadRequest,
		`{"baseUrl": "https://127.0.0.1:2", "vmwareUser": "root", "vmwarePassword": ""}`:   http.StatusBadRequest,
		`{"baseUrl": "https://127.0.0.1:2", "apiToken": "root:guess", "vmwareUser": "me"}`: http.StatusBadRequest,
		`{"baseUrl": "https://127.0.0.1:1/sdk", "name": "same server"}`:                    0,
	} {
		if err := change(apitest.Call(t, k, body, "id", "esxi")); statusOf(err) != want || want == 0 && err != nil {
			t.Errorf("%s: %v", body, err)
		}
	}
	if err := change(apitest.Call(t, k, `{"baseUrl": "https://127.0.0.1:2", "vmwarePassword": "new"}`, "id", "esxi")); err != nil {
		t.Fatal(err)
	}
	if address, secret := read(); address != "https://127.0.0.1:2" || secret != "root:new" {
		t.Errorf("%s now gets %s", address, secret)
	}
}

func TestAnUncheckedCertificateNeedsThePasswordAgain(t *testing.T) {
	k := apitest.New(t)
	addStored(t, k, "esxi", "vmware", "root:pw")
	apitest.Exec(t, k, `UPDATE "Connection" SET "insecureTLS" = false`)
	for _, step := range []struct {
		body string
		want int
	}{
		{`{"insecureTLS": true}`, http.StatusBadRequest},
		{`{"insecureTLS": true, "vmwareUser": "root"}`, http.StatusBadRequest},
		{`{"insecureTLS": false}`, 0},
		{`{"insecureTLS": true, "vmwarePassword": "pw"}`, 0},
		{`{"insecureTLS": true}`, 0}, // it is off already
	} {
		if err := change(apitest.Call(t, k, step.body, "id", "esxi")); statusOf(err) != step.want || step.want == 0 && err != nil {
			t.Errorf("%s: %v", step.body, err)
		}
	}
}

func TestASecretNeverMeetsAnAddressOfAnotherChange(t *testing.T) {
	k := apitest.New(t)
	read := addStored(t, k, "esxi", "vmware", "root:pw")
	other, err := k.Keys.Encrypt("other:pw2")
	if err != nil {
		t.Fatal(err)
	}
	moved := `UPDATE "Connection" SET "baseUrl" = 'https://127.0.0.1:2', "apiTokenEnc" = '` + other + `' WHERE id = 'esxi'`
	err = apitest.Behind(t, k, []string{moved}, func() error {
		return change(apitest.Call(t, k, `{"vmwareUser": "boss"}`, "id", "esxi"))
	})
	if statusOf(err) != http.StatusConflict {
		t.Errorf("got %v", err)
	}
	if address, secret := read(); address != "https://127.0.0.1:2" || secret != "other:pw2" {
		t.Errorf("%s now gets %s", address, secret)
	}
}
