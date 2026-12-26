package mcp

func init() {
	aVDC := arg{name: "vdc", at: "id", about: "The id of the virtual datacenter, from list_vdcs."}
	aZone := arg{name: "zone", at: "zoneId", about: "The \"id\" of the zone, from list_dns_zones. It is not its name."}
	aType := arg{name: "type", about: "The type of the records.", only: []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}}
	aName := arg{name: "name", about: "The name without the domain, such as www. The domain itself is @, and all names that are not there are *."}
	const where = `the {target.type} records of "{target.name}" in the DNS zone {target.zone}`
	// What was read goes along as "seen", and the route compares it once more.
	ofSet := func(says string) *asks {
		return &asks{look: "dns-record", same: []string{"zone", "seen"}, send: map[string]string{"seen": "seen"}, says: says + " The name @ is the domain itself."}
	}
	add(
		tool{name: "list_dns_zones", entry: "dns-zones", foreign: true, list: "zones", args: []arg{aVDC},
			about: "List the DNS zones of a virtual datacenter with what is wrong with them, how many it may have, and the name servers that a domain has to point to. A person makes a new zone in ProxCenter."},
		tool{name: "list_dns_records", entry: "dns-records", foreign: true, list: "sets", args: []arg{aVDC, aZone},
			about: "List the records of a DNS zone. Each entry is a set: all records of one name and type. One whose \"writable\" is false cannot be changed, and \"why\" says so."},
		tool{name: "set_dns_record", entry: "dns-record-set",
			about: "Write all records of one name and type in a DNS zone. They replace those that are there, so give also what should stay. Others can keep the old ones until their TTL is over.",
			args: []arg{aVDC, aZone, aType, aName,
				{name: "records", is: texts, about: "All the records of this name and type: an address for A and AAAA, the whole name of a host for CNAME and NS, \"10 mail.example.org\" for MX, \"10 5 443 host.example.org\" for SRV, the text itself for TXT."},
				{name: "ttl", is: number, optional: true, missing: "as before, or the usual one", about: "For how many seconds others may keep them."}},
			asks: ofSet(`Set ` + where + ` to {args.records}, with the TTL {args.ttl}. They replace {target.records}.`)},
		tool{name: "delete_dns_record", entry: "dns-record-delete", args: []arg{aVDC, aZone, aType, aName},
			about: "Delete all records of one name and type in a DNS zone. To take away only one, write the others with set_dns_record.",
			asks:  ofSet(`Delete ` + where + `: {target.records}. Those that are switched off go too: {target.off}.`)},
		tool{name: "delete_dns_zone", entry: "dns-zone-delete", args: []arg{aVDC, aZone},
			about: "Delete a DNS zone with all its records. This cannot be undone.",
			asks: &asks{look: "dns-zone", same: []string{"id", "name", "state"}, send: map[string]string{"name": "name"},
				says: `Delete the DNS zone {target.name} with all its records. Every name in it stops working, such as those of websites and mail. This cannot be undone.`}},
	)
	without("a person has to show that a domain is theirs, and to enter its name servers", "dns-zone-create", "dns-zone-prove", "dns-zone-look")
	without("list_dns_zones and list_dns_records show the same", "dns-zone", "dns-record", "dns-zone-file")
}
