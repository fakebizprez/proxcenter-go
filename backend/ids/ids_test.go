package ids

import (
	"regexp"
	"testing"
)

func TestForms(t *testing.T) {
	for name, tt := range map[string]struct {
		make func() string
		form string
	}{
		"UUID": {UUID, `^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`},
		"CUID": {CUID, `^c[0-9a-z]{24}$`},
	} {
		a, b := tt.make(), tt.make()
		if a == b || !regexp.MustCompile(tt.form).MatchString(a) {
			t.Errorf("%s: %s, %s", name, a, b)
		}
	}
}
