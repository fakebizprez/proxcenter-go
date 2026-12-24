package auditlog

import "testing"

func TestLimit(t *testing.T) {
	for in, want := range map[string]int{
		"": 100, "x": 100, "0": 100, "-5": 100, "25": 25, " 7rows": 7, "+3": 3, "2.9": 2, "501": 500, "99999999999999999999999": 500,
	} {
		if got := limit(in); got != want {
			t.Errorf("limit(%q) = %d, want %d", in, got, want)
		}
	}
	if got := leadingInt("-12abc"); got != -12 {
		t.Errorf("got %d", got)
	}
}
