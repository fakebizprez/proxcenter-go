package loose

import "testing"

func TestNumeric(t *testing.T) {
	for _, tt := range []struct {
		in    any
		want  int
		whole bool
	}{
		{5.0, 5, true}, {5.5, 0, false}, {" 12 ", 12, true}, {"", 0, true}, {"1e3", 1000, true}, {"0x10", 16, true}, {"-4", -4, true},
		{"many", 0, false}, {"inf", 0, false}, {"1_000", 0, false}, {"0x1_0", 0, false}, {true, 1, true}, {false, 0, true}, {nil, 0, false}, {[]any{1.0}, 0, false},
	} {
		if n, ok := Whole(tt.in); ok != tt.whole || ok && n != tt.want {
			t.Errorf("Whole(%#v) = %v, %v", tt.in, n, ok)
		}
	}
}

func TestText(t *testing.T) {
	for in, want := range map[any]string{"a": "a", 1.5: "1.5", 200.0: "200", true: "true", nil: ""} {
		if got := Text(in); got != want {
			t.Errorf("Text(%#v) = %q", in, got)
		}
	}
}

func TestFixed(t *testing.T) {
	for want, x := range map[string]float64{"1.13": 1.125, "1.00": 1.005, "-1.13": -1.125, "0.00": 0, "2.50": 2.5, "1.38": 1.375} {
		if got := Fixed(x, 2); got != want {
			t.Errorf("%v: got %s, want %s", x, got, want)
		}
	}
	if got := Fixed(2.5, 0); got != "3" {
		t.Errorf("got %s, want 3", got)
	}
}

func TestBytes(t *testing.T) {
	for want, n := range map[string]float64{"0 B": 0, "1000 B": 1000, "1.13 KiB": 1152, "1 GiB": 1 << 30, "1.5 GiB": 1.5 * (1 << 30), "2048 PiB": 1 << 61} {
		if got := Bytes(n); got != want {
			t.Errorf("%v: got %s, want %s", n, got, want)
		}
	}
}
