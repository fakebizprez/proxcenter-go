package mcp

func init() {
	aVDC := arg{name: "vdc", at: "id", about: "The id of the virtual datacenter, from list_vdcs."}
	anAddress := arg{name: "address", at: "ipId", about: "The \"id\" of the address, from list_public_ips. It is not the address itself."}
	same := []string{"data.address", "data.state", "data.on"}
	add(
		tool{name: "list_public_ips", entry: "vdc-public-ips", foreign: true, list: "data.addresses", args: []arg{aVDC},
			about: "List the public addresses of a virtual datacenter: the guest and the open ports of each, and what is wrong. \"pools\" says where it may take more. One whose \"state\" is attaching or detaching is still being worked on, so ask again."},
		tool{name: "reserve_public_ip", entry: "vdc-public-ip-take", foreign: true, new: true, harmless: "nobody reaches anything by it, and it can be given back",
			about: "Take a public address for a virtual datacenter. It costs from now on, also while no guest uses it, until release_public_ip.",
			args: []arg{aVDC,
				{name: "pool", about: "The \"id\" of a pool, from the \"pools\" of list_public_ips."},
				{name: "wish", at: "address", optional: true, about: "The address it should be, such as 203.0.113.10. Any when missing."},
				{name: "note", optional: true, about: "What it is for."}}},
		tool{name: "assign_public_ip", entry: "vdc-public-ip-attach", foreign: true,
			about: "Put a public address on a guest of the same virtual datacenter, or change the ports that are open there. It gets a second network card, and the internet reaches the ports named in \"open\" and nothing else. The question says what happens beside that: RESTART means that it works only after reboot_guest, NEW_HOST_KEYS that the system makes new SSH host keys, BY_HAND that a person has to type the address into the system, PRIVATE_WAY_GOES that the guest leaves by the public card from then on. It goes on after the answer, so look with list_public_ips.",
			args: []arg{aVDC, anAddress,
				{name: "type", about: "The kind of the guest.", only: []string{"qemu", "lxc"}},
				{name: "number", at: "vmid", is: number, about: "The number of the guest, which is the last part of its id in list_guests."},
				{name: "way_out", at: "way", about: "Take public, so that the guest answers and leaves by its public address. With own it keeps its private way out, and a person has to set up a route in it.", only: []string{"public", "own"}},
				{name: "open", is: objects, optional: true, missing: "what it let in before", about: "All that may come in. It replaces what was open before, and stays as it is when missing.", of: []arg{
					{name: "proto", about: "The protocol.", only: []string{"tcp", "udp", "icmp"}},
					{name: "ports", optional: true, about: "The ports, such as 80,443 or 8000:8100. Nothing for icmp."},
					{name: "from", optional: true, about: "The address or network that may come in, such as 198.51.100.0/24. Everybody when missing."},
					{name: "note", optional: true, about: "What it is for."},
				}}},
			asks: &asks{look: "vdc-public-ip-plan", with: []string{"type", "number", "way_out"}, same: []string{"data.seen"}, send: map[string]string{"seen": "data.seen"},
				says: `Put the public address {data.address} on the guest "{data.guest}" ({args.type} {args.number}), with this way out: {args.way_out}. The internet can reach there: {args.open}. What else happens: {data.effects}. What wakes up in its firewall: {data.wakes}.`}},
		tool{name: "take_off_public_ip", entry: "vdc-public-ip-detach", foreign: true, args: []arg{aVDC, anAddress},
			about: "Take a public address off its guest. Nobody reaches the guest there any more. The virtual datacenter keeps the address, and it still costs.",
			asks:  &asks{look: "vdc-public-ip-get", same: same, says: `Take the public address {data.address} off the guest "{data.guest|none}". Nobody reaches it there any more.`}},
		tool{name: "release_public_ip", entry: "vdc-public-ip-release", foreign: true, args: []arg{aVDC, anAddress},
			about: "Give a public address back that is on no guest. It costs nothing any more, and somebody else can get it after its rest.",
			asks:  &asks{look: "vdc-public-ip-get", same: same, says: `Give the public address {data.address} back. Somebody else can get it after its rest.`}},
	)
	without("list_public_ips shows it", "vdc-public-ip-get")
	without("assign_public_ip asks it before it changes anything", "vdc-public-ip-plan")
	without("not there yet: assign_public_ip opens ports for a guest that has the address, and a person changes the note", "vdc-public-ip-update")
}
