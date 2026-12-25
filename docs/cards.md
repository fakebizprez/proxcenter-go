# Load of graphics cards

Proxmox does not know how busy a graphics card is. The closed service of ProxCenter read it with `nvidia-smi`. This is our own design for the same.

- Nothing is read until an administrator of the provider chooses the places: nodes, whose own driver holds the card, and guests that have a card. A node cannot see a card that it handed out whole, so that one is read inside its guest.
- On a node the command goes over SSH. In a guest it goes through the guest agent. It is always the same command, and it only reads.
- One Go server asks every five minutes. It holds the lease `card-load`. Turning a place on asks it at once, so that a mistake shows.
- Only cards of NVIDIA are read. The driver of another maker has no such program.
- The table `card_places` has the chosen places with the last problem, and `card_readings` one row for each card and reading. Rows older than 30 days are deleted.
- A guest numbers its cards anew. Its first card is the first of those it has by their address in the node, and so on.
- A card that is handed out in parts has a reading of the node for the whole card, and one of each guest for its part.

Who sees a card on the page "Graphics cards" sees the readings of its node. The readings of a guest need the right to see the guest, and it must still have the card. Tenants with virtual datacenters have no such page.
