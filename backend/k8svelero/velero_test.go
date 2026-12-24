package k8svelero

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"

	"github.com/fakebizprez/proxcenter-go/backend/k8s"
)

func TestScheduleName(t *testing.T) {
	for label, want := range map[string]string{
		"Shop daily": "pxc-shop-daily", "  Été / nuit ": "pxc-ete-nuit", "pxc-shop": "pxc-shop", "pxc-Shop": "pxc-pxc-shop", "": "", "日本": "",
		strings.Repeat("a", 58) + " b": "pxc-" + strings.Repeat("a", 58),
	} {
		if got := scheduleName(label); got != want {
			t.Errorf("scheduleName(%q) = %q, want %q", label, got, want)
		}
	}
}

func TestCronOf(t *testing.T) {
	for given, want := range map[any]string{" 0  3 * * * ": "0 3 * * *", "*/5 1,2 1-5 * 0": "*/5 1,2 1-5 * 0", "0 3 * *": "", "0 3 * * MON": "", "0 3 * * `x`": "", nil: ""} {
		if got := cronOf(given); got != want {
			t.Errorf("cronOf(%v) = %q, want %q", given, got, want)
		}
	}
}

func TestDays(t *testing.T) {
	for given, want := range map[string]int{"1": 1, "365": 365, "30.0": 30, "0": 0, "366": 0, "1.5": 0, "-1": 0, "1e400": 0} {
		n, ok := days(k8s.Object{"retentionDays": json.Number(given)})
		if ok != (want > 0) || ok && n != want {
			t.Errorf("days(%s) = %d, %v", given, n, ok)
		}
	}
	if _, ok := days(k8s.Object{"retentionDays": "30"}); ok {
		t.Error("a text is not a number of days")
	}
}

// The harness masks the times by which backups are sorted.
func TestNewest(t *testing.T) {
	if newest("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", "b", "a") >= 0 || newest(nil, "2026-01-01T00:00:00Z", "a", "b") <= 0 || newest(nil, nil, "a", "b") >= 0 {
		t.Error("the newest must come first, then by name")
	}
}

func TestName(t *testing.T) {
	if n := name("pxc-restore"); !regexp.MustCompile(`^pxc-restore-\d{8}-\d{6}-[a-z2-7]{4}$`).MatchString(n) {
		t.Error(n)
	}
}
