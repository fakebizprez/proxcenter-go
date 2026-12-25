package apitoken

import "slices"

// Node's lists of scopes and entries stay as they are, so that the tests can
// compare them. What tokens can do beyond Node is in a second list of each,
// which is asked after Node's.
//
// Each feature has a file of its own, ours_<feature>.go. Its scopes are there
// from the start, because people choose them when they make a token. Its
// entries come into the same file together with its routes:
//
//	func init() {
//		add(entry{id: "vdc-costs", method: "GET", pattern: "/api/v1/vdcs/{id}/costs", scopes: []string{"costs:read"}, perimeter: byHandler})
//	}
//
// TestOwnEntries checks every entry that is added this way.
var ownScopes = slices.Concat(costScopes, publicIPScopes, balancerScopes, dnsScopes, databaseScopes, wallScopes)

// Whoever made the token must still hold what a scope of ours stands for, on
// each call. Node asks that of a scope that writes only when it does write.
const (
	reads   = adminData
	changes = write | adminData
)

var ownEntries []entry

// add makes routes of a feature callable with a token. Call it from init only:
// the lists do not change while the server runs.
func add(entries ...entry) { ownEntries = append(ownEntries, entries...) }

// eachEntry goes through both lists.
func eachEntry(yield func(*entry) bool) {
	for _, list := range [][]entry{allowlist, ownEntries} {
		for i := range list {
			if !yield(&list[i]) {
				return
			}
		}
	}
}
