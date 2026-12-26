package vdc

// PostgreSQL databases, see docs/databases.md. A virtual datacenter also stays for the
// backups of a deleted one, because they can only be restored there. A network and a
// public address stay while a database lets them in: their next holder would get through.
// So do those that left its list, until the filters are known to be new.
func init() {
	Holds("vdc", "databases", `SELECT name || CASE WHEN kept_until IS NULL THEN '' ELSE ' (deleted, its backups are kept)' END FROM databases WHERE vdc_id = $1 ORDER BY name, id`)
	Holds("network", "databases", `SELECT name FROM databases WHERE $1 = ANY(allowed_networks || leaving_networks) AND kept_until IS NULL ORDER BY name, id`)
	Holds("address", "databases", `SELECT name FROM databases WHERE $1 = ANY(allowed_addresses || leaving_addresses) AND kept_until IS NULL ORDER BY name, id`)
}
