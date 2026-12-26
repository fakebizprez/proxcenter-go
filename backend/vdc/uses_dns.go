package vdc

// A DNS zone keeps its virtual datacenter, see docs/tenant-dns.md. One that waits
// is only an attempt, and goes with it.
func init() {
	Holds("vdc", "dnsZones", `SELECT name FROM dns_zones WHERE vdc_id = $1 AND state <> 'waiting' ORDER BY name`)
}
