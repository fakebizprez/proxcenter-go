package k8sviews

import (
	"net/http"

	"github.com/fakebizprez/proxcenter-go/backend/api"
	"github.com/fakebizprez/proxcenter-go/backend/k8s"
	"github.com/fakebizprez/proxcenter-go/backend/k8sfind"
)

// integrations shows which add-ons with a view of their own a cluster runs. A
// member of a project learns only of Kyverno, the one it has a view of.
func integrations(c *api.Call) error {
	cl, scope, err := k8s.OpenScoped(c, k8s.View)
	if err != nil {
		return err
	}
	groups, err := k8sfind.Groups(c.Context(), c.Kit, cl)
	if err != nil {
		return k8s.Refuse(err)
	}
	var out struct {
		Trivy    bool `json:"trivy"`
		OpenCost bool `json:"opencost"`
		Hubble   bool `json:"hubble"`
		Istio    bool `json:"istio"`
		Kyverno  bool `json:"kyverno"`
	}
	out.Kyverno = groups["policies.kyverno.io"] != ""
	if scope.All {
		// A credential that may not list Services still sees the others.
		out.Trivy = groups[trivyGroup] != ""
		k8sfind.Each(3, 3, func(i int) {
			switch i {
			case 0:
				s, _ := k8sfind.OpenCost(c.Context(), c.Kit, cl)
				out.OpenCost = s != nil
			case 1:
				r, _ := k8sfind.HubbleRelay(c.Context(), c.Kit, cl)
				out.Hubble = r != nil
			case 2:
				if groups["networking.istio.io"] != "" { // its traffic is read from Prometheus
					s, _ := k8sfind.Prometheus(c.Context(), c.Kit, cl)
					out.Istio = s != nil
				}
			}
		})
	}
	return c.JSON(http.StatusOK, out)
}
