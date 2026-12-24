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
