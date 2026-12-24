# Changes

## Not released yet

- **New revisions.** A node offers each new revision of its own records to up to 8 of its contacts before it looks up the key, as far as the limit of the action allows. So the record can be found at once, also right after many nodes have stopped. When an action has moved what it may before the lookup has ended, the next one goes on with it.

This differs from the draft of the standard that the README links to. It is meant for its next edition.

## 0.1.2

- **First offer.** A new node offers its first record to the contacts it already has before it looks up the key. Before, the lookup could use up what one action may move, and the offers had to wait for the next turn.
- **Region of a new node.** The size of the region now follows from all nodes that the new node knows after its first lookup, not only from its few contacts.
- **After sleep.** A computer that slept and wakes with the same address asks its contacts again at once. Before, this could take up to an hour. Tests cover it with a clock that is moved; nobody has tried it on a computer that really slept.
- **Possible crash.** The lines `link_up` and `link_down` of the log read the name and the address of a contact while another answer could change them. In rare cases this could have ended the program. All versions before have this fault.
- **Input that crashes the program.** When a record, an answer or a pack makes the program panic, the node now refuses that input and goes on. It writes a line about it, at most one per minute for each place in the program, with the hash of the input where it is known. Before, the node could stay silent for ever, because its central lock was not released. Only when a change of the record store had already begun does the node end itself, and the service starts it again.
- **Region of a contact.** A node now takes over the region that a contact states in its latest answer. Before, it kept the region from the first proof until the next start, or none when the contact had not chosen yet. It does so only when a pin or a signature shows that the contact gave the answer. When the contact leaves a neighbour region in this way, that region is checked sooner.
- **Leaving early.** A node that is told to leave before it has chosen its region no longer hangs.
- **Clock doubts.** A region or address that changes while the node must not sign gets into its record as soon as it may sign again. Before, this could wait for the next renewal.
- **Start after a contact without a region.** A node that was stopped while it knew a contact without a region ended with an error at the next start as soon as that contact was proven again. Versions 0.1.0 and 0.1.1 have this fault.
- **Own record.** When signing or storing the own record fails, for example because the disk is full, the node tries again after 10 minutes. Before, it waited for the next renewal, several weeks later. An unlisted record that has to wait 10 minutes after the withdrawal of the public one is now signed at that time, or later, once another node has the withdrawal. Before, it waited for the next start.
- A node that is killed about a second after it chose or changed its region, or later, keeps the new one. Before, it could take up to 15 seconds.
- **Containers.** The example `deploy/compose.yaml` starts a node again when it ended with an error, as the systemd service does.

The first two differ from the draft of the standard that the README links to. They are meant for its next edition.

## 0.1.1

- **Region of a new node.** A new node now chooses which part of the key space it stores after its first successful lookup, as MSH-038 requires. Version 0.1.0 always took the whole key space, however large the network was. Until the choice, the node record states no region.
- A node that already ran with 0.1.0 keeps the region that it has. Set it up anew if it should choose.
- An unlisted node chooses its region too.
- `init` refuses a data folder whose path is too long for the control socket. In 0.1.0, `init` accepted it and `run` stopped with `bind: invalid argument`.

## 0.1.0

- First public version.
