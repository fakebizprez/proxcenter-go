package weaknesses

import "testing"

func TestCompare(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0", "1.0", 0}, {"1.0-1", "1.0-1", 0}, {"1.0", "1.0-0", 0}, {"0:1.0", "1.0", 0}, {"1.00", "1.0", 0},
		{"1.9", "1.10", -1}, {"1:0.1", "9.9", 1}, {"1.0-1", "1.0-2", -1}, {"1.0-1", "1.0-1+deb13u1", -1}, {"1.0-1+deb13u2", "1.0-1+deb13u10", -1},
		{"1.0~rc1", "1.0", -1}, {"1.0~~", "1.0~", -1}, {"1.0~rc1-1", "1.0-1", -1}, {"1.0a", "1.0", 1}, {"1.0a", "1.0+", -1}, {"1.0", "1.0+dfsg", -1},
		{"3.5.4-1~deb13u1", "3.5.4-1", -1}, {"1.2-3-4", "1.2-3-5", -1}, {"2.41-12", "2.41-12+deb13u1", -1}, {"20250101", "9", 1},
		{"99999999999999999999999", "99999999999999999999998", 1}, {"", "", 0}, {"1.0-1~bpo13+1", "1.0-1", -1},
	} {
		if got := compare(tc.a, tc.b); got != tc.want {
			t.Errorf("%q and %q: %d, not %d", tc.a, tc.b, got, tc.want)
		}
		if got := compare(tc.b, tc.a); got != -tc.want {
			t.Errorf("%q and %q: %d, not %d", tc.b, tc.a, got, -tc.want)
		}
	}
}

func FuzzCompare(f *testing.F) {
	f.Add("1:1.0~rc1-1", "1.0+dfsg-2")
	f.Fuzz(func(t *testing.T, a, b string) {
		if compare(a, b) != -compare(b, a) || compare(a, a) != 0 {
			t.Errorf("%q and %q have no order", a, b)
		}
	})
}
