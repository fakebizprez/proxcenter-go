// Package k8ssettings has the settings of Kubernetes that the provider makes for
// the whole installation: whether pods may have terminals, and whether an audit
// may act as a node. Ported from the settings/pod-access and settings/audit
// routes of legacy/frontend/src/app/api/v1/k8s.
package k8ssettings

import (
	"context"
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/audit"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8saccess"
	"github.com/fakebizprez/proxcenter-go/backend/settings"
)

// toggle is a setting that is on or off.
type toggle struct {
	name  string // in the log
	field string // in requests and answers
	get   func(context.Context, *api.Kit) (bool, error)
	set   func(context.Context, *api.Kit, bool) error
	// changed, when there, does what follows from another value.
	changed func(context.Context, *api.Kit)
}

// Register adds the routes.
func Register(k *api.Kit) {
	for path, t := range map[string]toggle{
		"audit": {name: "audit", field: "nodeRestrictionProbe", get: nodeProbe,
			set: func(ctx context.Context, k *api.Kit, on bool) error {
				return settings.Set(ctx, k.DB, k8s.NodeProbe, "default", on)
			}},
		"pod-access": {name: "podAccess", field: "enabled",
			get: func(ctx context.Context, k *api.Kit) (bool, error) { return k8s.PodAccess(ctx, k.DB) },
			set: func(ctx context.Context, k *api.Kit, on bool) error { return k8s.SetPodAccess(ctx, k.DB, on) },
			// Writing with kubectl can open terminals too, so its rights follow.
			changed: k8saccess.PlatformChanged},
	} {
		k.Path("/api/v1/k8s/settings/"+path, map[string]api.Route{
			"GET": {Do: t.read},
			"PUT": {Do: t.write, Audit: &audit.Route{Category: "k8s", Action: "update", ResourceType: "kubernetesSettings"}},
		})
	}
}

func nodeProbe(ctx context.Context, k *api.Kit) (bool, error) {
	v, _, err := settings.Get(ctx, k.DB, k8s.NodeProbe, "default")
	return v == true, err
}

// provider refuses who may not, and says to other tenants that there is no such
// setting.
func provider(c *api.Call, permission string) error {
	if err := c.CanGlobally(permission); err != nil {
		return err
	}
	if c.Caller.Tenant != "default" {
		return api.Refuse(http.StatusNotFound, "not_found")
	}
	return nil
}

func (t toggle) read(c *api.Call) error {
	if err := provider(c, "admin.settings.view"); err != nil {
		return err
	}
	on, err := t.get(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{t.field: on})
}

func (t toggle) write(c *api.Call) error {
	if err := provider(c, "admin.settings"); err != nil {
		return err
	}
	on, ok := k8s.Body(c)[t.field].(bool)
	if !ok {
		return api.Refuse(http.StatusBadRequest, "invalid_settings")
	}
	before, err := t.get(c.Context(), c.Kit)
	if err != nil {
		return err
	}
	if err := t.set(c.Context(), c.Kit, on); err != nil {
		return err
	}
	if t.changed != nil && before != on {
		t.changed(c.Context(), c.Kit)
	}
	if err := k8s.Record(c, audit.Entry{Action: "update", ResourceType: "kubernetesSettings", ResourceID: t.name, ResourceName: t.name, Details: map[string]any{"from": before, "to": on}}); err != nil {
		return err
	}
	return c.JSON(http.StatusOK, map[string]any{t.field: on})
}
