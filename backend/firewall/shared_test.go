package firewall

import "testing"

// A new rule goes between those of the zones at the top and at the end.
func TestFreePlaces(t *testing.T) {
	ours, mine := object{"comment": Mark + " rest pcz-a"}, object{"comment": "mine"}
	for name, tt := range map[string]struct {
		rules     []object
		low, high int
	}{
		"none":        {nil, 0, 0},
		"only mine":   {[]object{mine, mine}, 0, 2},
		"at the end":  {[]object{mine, ours, ours}, 0, 1},
		"at both":     {[]object{ours, mine, ours}, 1, 2},
		"only theirs": {[]object{ours, ours}, 0, 0},
	} {
		if low, high := freePlaces(tt.rules); low != tt.low || high != tt.high {
			t.Errorf("%s: %d to %d, want %d to %d", name, low, high, tt.low, tt.high)
		}
	}
}
