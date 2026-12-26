package client

import "slices"

// later are the rights that ProxCenter got after the roles of the original. The
// built-in roles have them since an update, and a role that people made does not:
// nobody gets a right that nobody gave them. Add a new right here, or no page says
// who lacks it.
var later = []string{
	"costs.view", "costs.manage", "vm.walls", "vm.firewall", "publicip.view", "publicip.manage",
	"balancer.view", "balancer.manage", "dns.view", "dns.manage", "database.view", "database.manage",
}

// Behind is what a role that people made lacks of the built-in one it is closest to.
type Behind struct {
	Like  Role
	Lacks []string // only rights that came with an update
}

// Behind compares a role with the built-in ones by the rights that were there before
// the later ones. It returns nil for a built-in role, for one that lacks nothing, and
// for one that is not like any of them.
func (r Role) Behind(all []Role) *Behind {
	if r.System {
		return nil
	}
	before := func(of Role) (out []string) {
		for _, v := range of.Rights {
			if !slices.Contains(later, v.ID) {
				out = append(out, v.ID)
			}
		}
		return out
	}
	var best *Behind
	own, most := before(r), 0.0
	for _, b := range all {
		if !b.System {
			continue
		}
		theirs, both := before(b), 0
		for _, id := range theirs {
			if slices.Contains(own, id) {
				both++
			}
		}
		// How much of what the two have is in both of them.
		if like := float64(both) / float64(max(1, len(own)+len(theirs)-both)); like > most && like >= 2.0/3 {
			best, most = &Behind{Like: b}, like
		}
	}
	if best == nil {
		return nil
	}
	for _, v := range best.Like.Rights {
		if slices.Contains(later, v.ID) && !slices.ContainsFunc(r.Rights, func(has Right) bool { return has.ID == v.ID }) {
			best.Lacks = append(best.Lacks, v.ID)
		}
	}
	if len(best.Lacks) == 0 {
		return nil
	}
	slices.Sort(best.Lacks)
	return best
}
