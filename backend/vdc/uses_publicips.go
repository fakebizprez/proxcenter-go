package vdc

// A public address keeps its virtual datacenter, also one that a balancer has. One that
// rests was given back, and keeps nothing. See docs/public-addresses.md.
func init() {
	Holds("vdc", "publicIps", `SELECT address FROM public_ips WHERE vdc_id = $1 AND given_back_at IS NULL ORDER BY address::inet`)
}
