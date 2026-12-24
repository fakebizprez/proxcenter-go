package encryption

import (
	"strconv"
	"testing"
	"time"
)

func TestTries(t *testing.T) {
	var limit tries
	now := time.Date(2026, 12, 24, 10, 0, 30, 0, time.UTC)
	count := func(address string, n int) (allowed int) {
		for range n {
			if limit.allowAt(address, now) {
				allowed++
			}
		}
		return allowed
	}
	if got := count("a", 20); got != perAddress {
		t.Errorf("%d tries from one address", got)
	}
	total := perAddress
	for i := range 20 {
		total += count("b"+strconv.Itoa(i), 5)
	}
	if total != inAll {
		t.Errorf("%d tries in all", total)
	}
	now = now.Add(30 * time.Second)
	if got := count("a", 1); got != 1 {
		t.Error("still refused in the next minute")
	}
}
