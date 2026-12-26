// Package known tells a guest from a new one that got its number after it was deleted. It
// asks no cluster and needs none of the packages that do, so all of them can use it.
package known

import (
	"maps"
	"slices"
	"strings"

	"github.com/fakebizprez/proxcenter-go/backend/loose"
)

// Identity is what a guest is known by. A backup, a restore and a move keep it. It is the
// UUID of a machine. A container has none, so the hardware addresses of its network cards
// stand for it. It is "" when a guest has nothing of that. Its name says nothing, because a
// new one may get it too.
func Identity(config map[string]any) string {
	for part := range strings.SplitSeq(loose.Text(config["smbios1"]), ",") {
		if id, ok := strings.CutPrefix(part, "uuid="); ok {
			return strings.ToLower(id)
		}
	}
	var cards []string
	for _, key := range Cards(config) {
		for part := range strings.SplitSeq(loose.Text(config[key]), ",") {
			if address, is := strings.CutPrefix(strings.TrimSpace(part), "hwaddr="); is && address != "" {
				cards = append(cards, strings.ToLower(strings.TrimSpace(address)))
			}
		}
	}
	return strings.Join(cards, ",")
}

// Same reports whether a guest is still the one it was. A container is while it keeps one
// of its cards. What has no identity is never the same.
func Same(before, now string) bool {
	if before == "" {
		return false
	}
	old := strings.Split(before, ",")
	return slices.ContainsFunc(strings.Split(now, ","), func(id string) bool { return slices.Contains(old, id) })
}

// Cards lists the network cards of a configuration.
func Cards(config map[string]any) (out []string) {
	for _, key := range slices.Sorted(maps.Keys(config)) {
		if n, is := strings.CutPrefix(key, "net"); is && n != "" && strings.Trim(n, "0123456789") == "" {
			out = append(out, key)
		}
	}
	return out
}
