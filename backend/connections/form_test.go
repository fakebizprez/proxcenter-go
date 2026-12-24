package connections

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/api"
)

// wrong returns the fields a form refuses.
func wrong(t *testing.T, body string, create bool) []string {
	t.Helper()
	r, err := readBody(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
	if err != nil {
		t.Fatal(err)
	}
	readForm(r, create)
	out := []string{}
	for name := range r.wrong {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

func TestReadForm(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		create     bool
		want       []string
	}{
		{"an empty change", `{}`, false, []string{}},
		{"a network while SSH stays as it is", `{"replicationNetwork": "x"}`, false, []string{"replicationNetwork"}},
		{"a network while SSH is turned off", `{"sshEnabled": false, "replicationNetwork": "x"}`, false, []string{}},
		{"a network of a new connection without SSH", `{"name": "a", "baseUrl": "b", "apiToken": "c", "replicationNetwork": "x"}`, true, []string{}},
		{"a wrong type hides the joined rules", `{"name": "a", "baseUrl": "b", "sshEnabled": true, "sshPort": "1"}`, true, []string{"sshPort"}},
		{"a wrong size does not", `{"name": "a", "baseUrl": "b", "sshEnabled": true, "sshPort": 0}`, true, []string{"apiToken", "sshAuthMethod", "sshPort"}},
		{"null clears a field in a change", `{"subType": null, "vmwareDatacenter": null}`, false, []string{}},
		{"null is wrong in a new one", `{"name": "a", "baseUrl": "b", "subType": null, "vmwareDatacenter": null}`, true, []string{"subType", "vmwareDatacenter"}},
	} {
		if got := wrong(t, tc.body, tc.create); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestReadBodyRefusesWhatIsNotAnObject(t *testing.T) {
	for body, want := range map[string]string{
		`{`: "Invalid JSON", `false`: "Invalid JSON", `""`: "Invalid JSON", ``: "Invalid JSON", `[1]`: "Invalid input", `true`: "Invalid input",
	} {
		_, err := readBody(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body)))
		var refusal *api.Refusal
		if !errors.As(err, &refusal) {
			t.Fatalf("%q: %v", body, err)
		}
		if answer, _ := json.Marshal(refusal.Body); refusal.Status != 400 || !strings.Contains(string(answer), want) {
			t.Errorf("%q: %d %s", body, refusal.Status, answer)
		}
	}
}

func TestPoolURL(t *testing.T) {
	for address, want := range map[string]string{
		"10.0.0.5": "https://10.0.0.5", " xcp1.lan/ ": "https://xcp1.lan", "HTTP://x": "https://x", "https://x:8443//": "https://x:8443",
	} {
		if got := poolURL(address); got != want {
			t.Errorf("%q: %q, want %q", address, got, want)
		}
	}
}

func TestByNumber(t *testing.T) {
	names := []string{"pve10", "pve2", "alpha", "pve1b", "pve1"}
	slices.SortFunc(names, byNumber)
	if want := []string{"alpha", "pve1", "pve1b", "pve2", "pve10"}; !reflect.DeepEqual(names, want) {
		t.Errorf("%v, want %v", names, want)
	}
}

func TestJournalKeepsNoSecret(t *testing.T) {
	got := journal(object{"name": "x", "apiTokenEnc": "sealed", "sshKeyEnc": nil, "sshPassEnc": "sealed", "tlsTrustPem": "PEM"})
	if want := (object{"name": "x", "apiTokenChanged": true, "sshKeyEnc": nil, "sshPassChanged": true}); !reflect.DeepEqual(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
}
