package k8s

import (
	"context"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// NodeProbe is the setting that lets an audit act as a node, which can look like
// an intrusion. It is off unless its value is true.
const NodeProbe = "k8s.audit.nodeRestrictionProbe"

const podAccess = "k8s.podAccess"

// PodAccess reports whether the platform allows terminals and files of pods.
// The provider decides for every tenant.
func PodAccess(ctx context.Context, db Querier) (bool, error) {
	v, _, err := settings.Get(ctx, db, podAccess, "default")
	return err == nil && At(v, "enabled") != false, err
}

// SetPodAccess stores the answer of PodAccess.
func SetPodAccess(ctx context.Context, db Querier, on bool) error {
	return settings.Set(ctx, db, podAccess, "default", Object{"enabled": on})
}

// Body reads a JSON body. It is nil for anything but an object.
func Body(c *api.Call) Object {
	v, err := decodeOne(c.R.Body)
	if err != nil {
		return nil
	}
	o, _ := v.(Object)
	return o
}
