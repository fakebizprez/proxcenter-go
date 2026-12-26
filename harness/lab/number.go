package lab

import (
	"cmp"
	"fmt"
	"net/url"
	"strconv"
)

// NextID is the option next-id of the datacenter, as PVE::GuestID reads it. With Enforce
// a new guest cannot have a number outside of the range, which ends before Upper, and with
// Unique none that a guest ever had.
type NextID struct {
	Enforce, Unique bool
	Lower, Upper    int // 100 and 1000000 when 0
}

// GivesNumbers sets the option.
func (c *Cluster) GivesNumbers(o NextID) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.numbers = o
}

// remember keeps the numbers of the guests that are there now.
func (c *Cluster) remember() {
	if c.used == nil {
		c.used = map[int]bool{}
	}
	for n := range c.guests {
		c.used[n] = true
	}
}

// Next is the number that the cluster would offer now.
func (c *Cluster) Next() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.next()
}

func (c *Cluster) next() int {
	n := cmp.Or(c.numbers.Lower, 100)
	for c.guests[n] != nil || c.numbers.Unique && c.used[n] {
		n++
	}
	return n
}

// retired says why a new guest cannot have a number that no guest has, or "".
func (c *Cluster) retired(n int) string {
	lower, upper := cmp.Or(c.numbers.Lower, 100), cmp.Or(c.numbers.Upper, 1000*1000)
	switch {
	case !c.numbers.Enforce:
		return ""
	case n < lower:
		return fmt.Sprintf("guest ID %d is below the lower boundary %d of the next-id range\n", n, lower)
	case n >= upper:
		return fmt.Sprintf("guest ID %d is not below the upper boundary %d of the next-id range\n", n, upper)
	case c.numbers.Unique && c.used[n]:
		return fmt.Sprintf("guest ID %d was used before\n", n)
	}
	return ""
}

// nextID answers GET /cluster/nextid.
func (c *Cluster) nextID(form url.Values) any {
	if form.Get("vmid") == "" {
		if n := c.next(); n < cmp.Or(c.numbers.Upper, 1000*1000) {
			return strconv.Itoa(n)
		}
		return refuse(500, "unable to get any free VMID in range [%d, %d]\n", cmp.Or(c.numbers.Lower, 100), cmp.Or(c.numbers.Upper, 1000*1000))
	}
	n, _ := strconv.Atoi(form.Get("vmid"))
	const wrong = "Parameter verification failed. vmid: "
	switch why := c.retired(n); {
	case c.guests[n] != nil:
		return refuse(400, wrong+"guest ID %d is already in use", n)
	case why != "":
		return refuse(400, wrong+"%s", why)
	}
	return form.Get("vmid")
}
