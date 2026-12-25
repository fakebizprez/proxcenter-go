package servertest

import (
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Mesh gives the cluster Istio, whose numbers are in its Prometheus: the web
// shop talks to its database, and someone without a proxy to the web shop.
func (k *Kube) Mesh() {
	const istio = `{"name":"networking.istio.io","versions":[{"groupVersion":"networking.istio.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"networking.istio.io/v1","version":"v1"}}`
	groups := k.Object("/apis")
	k.Set("/apis", strings.Replace(groups, `"groups":[`, `"groups":[`+istio+`,`, 1))
	k.Set("/apis/apps/v1/namespaces/shop/deployments/cart", `{"spec":{"selector":{"matchLabels":{"app":"cart"}},"template":{"metadata":{"labels":{"app":"cart"}}}},"status":{}}`)
	row := func(from, to, service, value string) string {
		names := func(side, at string) string {
			ns, name, _ := strings.Cut(at, "/")
			return fmt.Sprintf(`"%s_workload_namespace":%q,"%s_workload":%q`, side, ns, side, name)
		}
		return `{"metric":{"reporter":"destination",` + names("source", from) + `,` + names("destination", to) + `,"destination_service":"` + service + `","request_protocol":"http","response_code":"200","connection_security_policy":"mutual_tls"},"value":[1,"` + value + `"]}`
	}
	k.Answer("GET /api/v1/namespaces/monitoring/services/prometheus:9090/proxy/api/v1/query", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		var rows []string
		if query := r.Form.Get("query"); strings.HasPrefix(query, "sum by (reporter") && strings.Contains(query, "istio_requests_total[") {
			rows = []string{row("shop/web", "shop/db", "db.shop.svc", "120"), row("shop/cart", "shop/web", "web.shop.svc", "30"), row("unknown/unknown", "shop/web", "web.shop.svc", "7")}
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[`+strings.Join(rows, ",")+`]}}`)
	})
}
