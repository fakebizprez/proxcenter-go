package k8s

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Kinds finds out where the objects of a kind are in a cluster, for objects that
// say what they are only in their own words. Use one for a request.
type Kinds struct {
	Client *Client
	known  map[string][]any
}

// Kind is where the objects of a kind are.
type Kind struct {
	group, plural string
	Namespaced    bool
}

// ErrNoKind says that the cluster has no such kind.
var ErrNoKind = errors.New("Unrecognized API version and kind")

var versionForm = regexp.MustCompile(`^(?:[a-z0-9]([a-z0-9.-]*[a-z0-9])?/)?[a-z0-9]+$`)

// Find asks the cluster for a kind, such as "apps/v1" and "Deployment".
func (k *Kinds) Find(ctx context.Context, version, kind string) (Kind, error) {
	missing := fmt.Errorf("%w: %s %s", ErrNoKind, version, kind)
	if !versionForm.MatchString(version) {
		return Kind{}, missing
	}
	group := "/apis/" + version
	if !strings.Contains(version, "/") {
		group = "/api/" + version
	}
	find := func() (Kind, bool) {
		for _, r := range k.known[version] {
			if Text(r, "kind") == kind && !strings.Contains(Text(r, "name"), "/") { // pods/log is no kind
				return Kind{group, Text(r, "name"), True(r, "namespaced")}, true
			}
		}
		return Kind{}, false
	}
	if found, ok := find(); ok {
		return found, nil
	}
	// Asked again for a kind that was missing: it may have been made meanwhile.
	list, err := k.Client.Get(ctx, group)
	if err != nil {
		return Kind{}, err
	}
	if k.known == nil {
		k.known = map[string][]any{}
	}
	k.known[version] = Items(list, "resources")
	if found, ok := find(); ok {
		return found, nil
	}
	return Kind{}, missing
}

// At returns the path of an object.
func (k Kind) At(namespace, name string) string {
	if !k.Namespaced {
		return Path(k.group, k.plural, name)
	}
	return Path(k.group, "namespaces", namespace, k.plural, name)
}
