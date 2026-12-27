package vdc

import "strings"

// offers are the things that the provider opens for a vDC besides machines and
// networks, each with what has to be so for vdcs v. The portal shows a tenant only
// those. A vDC that has none of them has no field for it, as in Node.
var offers = []struct{ name, when string }{
	// Also with addresses alone, which go on after the provider took the pool away.
	{"public-ips", `EXISTS (SELECT FROM public_ip_grants WHERE vdc_id = v.id) OR EXISTS (SELECT FROM public_ips WHERE vdc_id = v.id AND busy)`},
	// Also with balancers or certificates alone, which stay when the provider offers no new ones.
	{"balancers", `EXISTS (SELECT FROM balancer_platforms WHERE connection_id = v.connection_id AND offered) OR EXISTS (SELECT FROM balancers WHERE vdc_id = v.id) OR EXISTS (SELECT FROM balancer_certificates WHERE vdc_id = v.id)`},
	{"dns", `EXISTS (SELECT FROM dns_grants WHERE vdc_id = v.id)`},
	// Also with databases alone: an import can take the grant away and leave them.
	{"databases", `EXISTS (SELECT FROM database_grants WHERE vdc_id = v.id) OR EXISTS (SELECT FROM databases WHERE vdc_id = v.id)`},
}

// offersSQL is the list of their names.
func offersSQL() string {
	var all []string
	for _, o := range offers {
		all = append(all, `CASE WHEN `+o.when+` THEN '`+o.name+`' END`)
	}
	return `array_remove(ARRAY[` + strings.Join(all, ", ") + `], NULL)`
}
