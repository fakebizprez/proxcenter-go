package mcp

func init() {
	// What is not given can change all the same: a switch takes its lists along.
	const asIs = "no change asked for"
	add(
		tool{name: "get_guest_walls", entry: "vm-walls-get", foreign: true, args: []arg{aGuest},
			about: "Show the walls of a guest: from which addresses each network card may send, whether its outbound traffic is blocked and what it may reach all the same, and what is wrong. \"changes\" and \"wakes\" are what would happen if it were held to its own addresses."},
		// The route reads the target together with the order, and says what that does.
		tool{name: "set_guest_walls", entry: "vm-walls-update", foreign: true,
			about: "Change the walls of a guest. Give only what should change. The question names every change, and what else takes effect, such as firewall rules that were asleep.",
			args: []arg{aGuest,
				{name: "own_addresses_only", at: "spoofing.on", is: yesNo, optional: true, missing: asIs, about: "Whether it can send only from the addresses that belong to it. Only the provider can switch this off."},
				{name: "extra_addresses", at: "spoofing.extra", is: objects, optional: true, missing: asIs, about: "All addresses it may use beside its own, such as one that two guests share. The list replaces the one it has, and an empty one takes all away.", of: []arg{
					{name: "card", about: "The network card, such as net0."},
					{name: "address", about: "One address in the network of that card."},
					{name: "note", optional: true, about: "What it is for."},
				}},
				{name: "block_outbound", at: "outbound.blocked", is: yesNo, optional: true, missing: asIs, about: "Whether it can open no connection itself, except to its name servers and to \"may_reach\". It still answers who calls it. Switching this off forgets both lists."},
				{name: "name_servers", at: "outbound.dns", is: texts, optional: true, missing: asIs, about: "The addresses of the name servers it may ask while outbound traffic is blocked. An empty list means none. They are found by themselves when this was never given."},
				{name: "may_reach", at: "outbound.allowed", is: objects, optional: true, missing: asIs, about: "All that it may reach while outbound traffic is blocked. The list replaces the one it has.", of: []arg{
					{name: "to", about: "An address or a network, such as 192.0.2.10 or 192.0.2.0/24."},
					{name: "proto", optional: true, about: "The protocol. All when missing.", only: []string{"tcp", "udp", "icmp"}},
					{name: "ports", optional: true, about: "The ports for tcp or udp, such as 80,443 or 8000:8100. All when missing."},
					{name: "note", optional: true, about: "What it is for."},
				}}},
			asks: &asks{look: "vm-walls-get", with: []string{"own_addresses_only", "extra_addresses", "block_outbound", "name_servers", "may_reach"}, same: []string{"data.name", "data.seen"}, send: map[string]string{"seen": "data.seen"},
				says: `Change the walls of "{data.name}" ({args.guest}). Held to its own addresses: {args.own_addresses_only}. Extra addresses: {args.extra_addresses}. Outbound traffic blocked: {args.block_outbound}. Name servers: {args.name_servers}. What it may reach all the same: {args.may_reach}. What is done: {data.changes}. What else takes effect: {data.wakes}.`}},
	)
}
