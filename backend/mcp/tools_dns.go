package mcp

func init() {
	aZone := arg{name: "zone", at: "zoneId", about: "The \"id\" of the zone, from list_dns_zones. It is not its name."}
	aType := arg{name: "type", about: "The type of the records.", only: []string{"A", "AAAA", "CNAME", "MX", "TXT", "SRV", "CAA", "NS"}}
	aName := arg{name: "name", about: "The name without the domain, such as www. The domain itself is @, and all names that are not there are *."}
	const where = `the {target.type} records of "{target.name}" in the DNS zone {target.zone}`
	// What was read goes along as "seen", and the route compares it once more.
	ofSet := func(says string) *asks {
		return &asks{look: "dns-record", same: []string{"zone", "seen"}, send: map[string]string{"seen": "seen"}, says: says + " The name @ is the domain itself."}
	}
	anAddress := arg{name: "address", about: "The public address itself, such as 203.0.113.10. The virtual datacenter has to have it, see list_public_ips."}
	named := func(says string) *asks {
		return &asks{look: "dns-reverse", same: []string{"address", "seen"}, send: map[string]string{"seen": "seen"}, says: says}
	}
	add(
		tool{name: "list_dns_zones", entry: "dns-zones", foreign: true, list: "zones", args: []arg{aVDC},
			about: "List the DNS zones of a virtual datacenter with what is wrong with them, how many it may have, and the name servers that a domain has to point to. A person makes a new zone in ProxCenter."},
		tool{name: "list_dns_records", entry: "dns-records", foreign: true, list: "sets", args: []arg{aVDC, aZone},
			about: "List the records of a DNS zone. Each entry is a set: all records of one name and type. One whose \"writable\" is false cannot be changed, and \"why\" says so. \"follows\" is what a set follows, and \"warning\" is about an address that somebody else can have."},
		tool{name: "set_dns_record", entry: "dns-record-set", foreign: true,
			about: "Write all records of one name and type in a DNS zone. They replace those that are there, so give also what should stay. Others can keep the old ones until their TTL is over.",
			args: []arg{aVDC, aZone, aType, aName,
				{name: "records", is: texts, about: "All the records of this name and type: an address for A and AAAA, the whole name of a host for CNAME and NS, \"10 mail.example.org\" for MX, \"10 5 443 host.example.org\" for SRV, the text itself for TXT."},
				{name: "ttl", is: number, least: 1, optional: true, missing: "as before, or the usual one", about: "For how many seconds others may keep them."}},
			asks: ofSet(`Set ` + where + ` to {args.records}, with the TTL {args.ttl}. They replace {target.records}.`)},
		tool{name: "delete_dns_record", entry: "dns-record-delete", foreign: true, args: []arg{aVDC, aZone, aType, aName},
			about: "Delete all records of one name and type in a DNS zone. To take away only one, write the others with set_dns_record.",
			asks:  ofSet(`Delete ` + where + `: {target.records}. Those that are switched off go too: {target.off}.`)},
		tool{name: "follow_public_ip", entry: "dns-record-set", foreign: true, fixed: map[string]any{"follow.kind": "public-ip"},
			about: "Have the A records of a name follow a public address of the same virtual datacenter. ProxCenter writes the record, and takes it out when the address is given back. Nobody can edit it until let_go_dns_record.",
			args: []arg{aVDC, aZone, {name: "type", about: "Always A.", only: []string{"A"}}, aName,
				{name: "address", at: "follow.id", about: "The public address itself, such as 203.0.113.10, from list_public_ips."}},
			asks: ofSet(`Have ` + where + ` follow the public address {args.address}. It takes the place of {target.records}, and goes when the address is given back.`)},
		tool{name: "let_go_dns_record", entry: "dns-record-set", foreign: true, fixed: map[string]any{"follow": nil}, args: []arg{aVDC, aZone, aType, aName},
			about: "End that records follow a public address or a load balancer. They stay as they are, and can be edited then.",
			asks:  ofSet(`Let go of what ` + where + ` follow: {target.follows}. They stay {target.records}, also when somebody else gets that address.`)},
		tool{name: "get_reverse_name", entry: "dns-reverse", foreign: true, args: []arg{aVDC, anAddress},
			about: "Read the reverse name of a public address, which mail servers look at. \"state\" is empty when it was not set here."},
		tool{name: "set_reverse_name", entry: "dns-reverse-set", foreign: true,
			about: "Set the reverse name of a public address. The name has to lead to the address already, so make an A record for it first.",
			args:  []arg{aVDC, anAddress, {name: "name", about: "The whole name, such as mail.example.org."}},
			asks:  named(`Give the public address {target.address} the reverse name "{args.name}", in the place of {target.names}.`)},
		tool{name: "delete_reverse_name", entry: "dns-reverse-delete", foreign: true, args: []arg{aVDC, anAddress},
			about: "Delete the reverse name of a public address. Other mail servers may refuse mail from it then.",
			asks:  named(`Delete the reverse name {target.names} of the public address {target.address}. Other mail servers may refuse mail from it then.`)},
		tool{name: "delete_dns_zone", entry: "dns-zone-delete", plain: done, args: []arg{aVDC, aZone},
			about: "Delete a DNS zone with all its records. This cannot be undone.",
			asks: &asks{look: "dns-zone", same: []string{"id", "name", "state"}, send: map[string]string{"name": "name"},
				says: `Delete the DNS zone {target.name} with all its records. Every name in it stops working, such as those of websites and mail. This cannot be undone.`}},
	)
	without("a person has to show that a domain is theirs, and to enter its name servers", "dns-zone-create", "dns-zone-prove", "dns-zone-look")
	without("list_dns_zones and list_dns_records show the same", "dns-zone", "dns-record", "dns-zone-file")
}
