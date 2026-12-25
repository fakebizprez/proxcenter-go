package apitoken

// Load balancers and their certificates, see docs/load-balancers.md. Whoever
// names a guest as a target must see it, so the right for that is in the scope.
var balancerScopes = []scope{
	{"balancers:read", "", reads, "balancer.view"},
	{"balancers:write", "", changes, "balancer.view balancer.manage vm.view"},
}
