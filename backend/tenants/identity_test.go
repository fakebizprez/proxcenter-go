package tenants

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseMapping(t *testing.T) {
	for in, want := range map[string]string{
		`null`:              `[]`,
		`"{"`:               `[]`,
		`5`:                 `[]`,
		`{" a ": "viewer"}`: `[{"group":"a","tenantId":"default","vdcId":null,"role":"viewer"}]`,
		`"{\"a\": null}"`:   `[]`,
		`[{"group": 7, "tenantId": "t", "vdcId": "v", "role": "r"}, {"group": "__proto__", "role": "r"}, {"group": "a"}, [], null]`: `[{"group":"7","tenantId":"t","vdcId":"v","role":"r"}]`,
		`[{"group": "a", "tenant": "t", "tenantId": "u", "vdc": "", "vdcId": "v", "role": "r"}]`:                                    `[{"group":"a","tenantId":"t","vdcId":null,"role":"r"}]`,
	} {
		var v any
		if err := json.Unmarshal([]byte(in), &v); err != nil {
			t.Fatal(err)
		}
		if got, _ := json.Marshal(parseMapping(v)); string(got) != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

func TestParseDomains(t *testing.T) {
	in := []any{"@@Acme.Example", "acme.example", "one", "-a.example", "a..b", strings.Repeat("a", 64) + ".example", 5.0, nil, " sub.acme.example "}
	if got := strings.Join(parseDomains(in), " "); got != "acme.example sub.acme.example" {
		t.Errorf("%q", got)
	}
}
