package vdc

// A balancer keeps its network, and so its virtual datacenter, until all of it is gone. See
// docs/load-balancers.md.
func init() {
	Holds("network", "balancers", `SELECT name FROM balancers WHERE network_id = $1 ORDER BY name`)
}
