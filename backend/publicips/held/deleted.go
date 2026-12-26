package held

import "github.com/fakebizprez/proxcenter-go/backend/api"

type bell struct{ rings chan struct{} }

func bellOf(k *api.Kit) *bell {
	return api.Shared(k, func() *bell { return &bell{make(chan struct{}, 1)} })
}

// Deleting says that a guest with a public address is being deleted. The job of the
// addresses looks sooner then. Nothing is freed by that.
func Deleting(k *api.Kit) {
	select {
	case bellOf(k).rings <- struct{}{}:
	default: // it has heard it already
	}
}

// Deleted hears of guests that are being deleted.
func Deleted(k *api.Kit) <-chan struct{} { return bellOf(k).rings }
