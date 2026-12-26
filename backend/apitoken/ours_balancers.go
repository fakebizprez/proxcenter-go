package apitoken

// Load balancers and their certificates, see docs/load-balancers.md. Whoever
// names a guest as a target must see it, so the right for that is in the scope.
var balancerScopes = []scope{
	{"balancers:read", "", reads, "balancer.view"},
	{"balancers:write", "", changes, "balancer.view balancer.manage vm.view"},
}

func init() {
	const (
		all          = "/api/v1/vdcs/{id}/balancers"
		one          = all + "/{balancer}"
		certificates = "/api/v1/vdcs/{id}/balancer-certificates"
	)
	// Whoever changes something has to read it first.
	may := func(id, method, pattern string) entry {
		scopes := []string{"balancers:write"}
		if method == "GET" {
			scopes = append(scopes, "balancers:read")
		}
		return entry{id: id, method: method, pattern: pattern, scopes: scopes, perimeter: byHandler}
	}
	add(
		may("vdc-balancers", "GET", all),
		may("vdc-balancer-create", "POST", all),
		may("vdc-balancer-get", "GET", one),
		may("vdc-balancer-update", "PUT", one),
		may("vdc-balancer-delete", "DELETE", one),
		may("vdc-balancer-health", "GET", one+"/health"),
		may("vdc-balancer-continue", "POST", one+"/continue"),
		may("vdc-balancer-renew", "POST", one+"/renew"),
		may("vdc-balancer-certificates", "GET", certificates),
		may("vdc-balancer-certificate-create", "POST", certificates),
		may("vdc-balancer-certificate-update", "PUT", certificates+"/{certificate}"),
		may("vdc-balancer-certificate-delete", "DELETE", certificates+"/{certificate}"),
	)
}
