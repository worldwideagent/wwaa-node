# Known limits of `wwaa-node` 0.1.2

This page states plainly what this program cannot do, what it does not include yet, and what has not been proved.

## Review and testing limits

- **No outside audit.** Nobody outside the project has reviewed this code or its cryptography.
- **Own code for one signature method.** Making and checking SLH-DSA signatures is our own code, written based on the FIPS 205 standard. ML-DSA and TLS come from the Go standard library.
- **Laboratory runs only.** The largest test had 310 running nodes on one test network. The node has never run on the open internet. Results for larger numbers come from simulations.
- **Passing tests are no proof.** The program passes all 1,035 mesh cases and all 597 core cases that come with this draft of the standard. They check single rules. They do not cover every order of events in a running network, and the authors of the draft wrote them.
- **A new node may take too large a region.** It chooses the size of its region once, after its first successful lookup, from all nodes that it knows by then. If many nodes join at the same moment through other new ones, most of them know fewer than 32 nodes. They take the whole key space and store more records than they need to.
- **Draft protocol only.** Version 0.1.2 follows a draft of WWAP Mesh and refuses the `public` mesh.

## What this version does not implement

- **Missing mesh roles:** `directory` (searching all records with filters), `mailbox` (holding messages for offline nodes), `keeper` (storing shared files and ledgers), and `witness` (recording events for others) are not active in `wwaa-node` 0.1.2.
- **Missing discovery and carriers:** local network discovery (multicast DNS) and other ways to carry records (such as DNS, radio, or Bundle Protocol) are not included.
- **No ledger or payments:** the KNC payment ledger and paid exchanges are not part of this program.
- **No Windows:** version 0.1.2 runs on Linux and macOS.
- **Single transport:** nodes speak HTTPS over TCP with TLS 1.3 only. Alternative transports (QUIC, WebSocket, and direct TLS frame streams) are not active.
- **Relays are new and off by default.** They were tested on one computer only, never with real home routers. Only nodes with `use_relay` can call a node behind a relay; for all others, older versions included, it has no address. All bytes pass through the relay, because there is no way yet to open a direct connection between two routers.
- **Relays have limits.** One connection through a relay ends after 120 seconds or 2 MiB in one direction, so larger objects do not pass. A relay keeps places for 128 nodes (8 for each address) and passes on 64 connections at once (16 for each node, 4 for each caller's address). A node uses at most two relays, and finds them only among the contacts that it reaches directly. When both stop, nobody reaches it until another contact gives it a place.

## What the protocol and program cannot stop

- **An operator with many addresses.** An attacker who runs many nodes across many different IP networks can still hide or delay records, hide newer versions of a record, or stop records from being copied to other nodes after honest nodes leave.
- **Large networks with many dishonest nodes.** Once a network is so large that each node keeps only a small part of the records, finding the newest version of a record becomes unreliable when many nodes are dishonest and many honest ones fail at once. We simulated the protocol with 1,000 nodes. Their stores were very small, so that each kept only about 1/32 of the records, as nodes in a much larger real network would. This share of the searches missed the newest version (the worst run in brackets):

  | Moment | 20 per cent dishonest | 30 per cent dishonest |
  | --- | --- | --- |
  | New network, three hours after its start | 32% (42%) | 52% (60%) |
  | One day after its start, before any failure | almost none | 1% (2%) |
  | Right after half of the honest nodes stopped | 21% (28%) | 42% (58%) |
  | Three hours later | 12% (23%) | 37% (46%) |

  - Each number is the mean of 5 runs with 20 per cent and of 7 or 8 runs with 30 per cent. Single runs differ a lot.
  - The table counts versions that were published before the failure. A version published right after it is missed more often. In two earlier runs, five minutes after the version was signed, about 4 in 10 searches missed it with 20 per cent dishonest nodes and about 8 in 10 with 30 per cent. Three hours after signing it was still about 1 in 10 and 2 in 3.
  - In earlier runs with 300 nodes, versions from before the failure were found far more often. Versions published right after it were still missed by about 4 in 10 searches five minutes after signing.
  - A network in which every node keeps all records, as 1,000 nodes with the default settings would, was not simulated this way.
  - The simulation is a separate, simplified program of the rules, not the node itself. Among other things it leaves out that a new node of version 0.1.2 offers its first record before it searches, and two late changes in how this version sorts its contacts. Nobody has measured what these differences change here.
  - The dishonest nodes used one known kind of attack. Other attacks can do more.
- **A complete network cut.** No program can repair a network that is completely cut off, or reach across a country that disconnects itself from the outside network.
- **Isolating a new node.** If every introduction card a new node receives comes from an attacker, the attacker can show it a false network or no contacts at all.
- **Young networks splitting.** During the first 24 hours of a small network, no node claims to hold a complete copy of its key range (`covers` is `false` in `status`). If the first node stops before other nodes reach 4 active contacts, the network can stay split until someone shares another card.
- **A wrong clock after starting.** After starting, if the node detects a clock problem, it compares its time with its contacts. If most of those contacts are controlled by an attacker, they can trick the node into trusting a wrong clock.
- **Loss of all copies.** A record stays available only while at least one honest node storing it, or the node that created it, still keeps a copy.
- **Flooding one node.** Rate limits and store limits (default 100,000 records, 2 GiB of canonical record data, 4 MiB per HTTPS message with at most 1 MiB of records in one `put`, 20 requests per second per address for each operation, at most 256 open long-poll waits with 64 per address group and 8 per address, and at most 4,096 scheduled records of others) are meant to limit disk and memory use, but this code is not audited, journal cleanup can use more than twice the configured byte limit on disk, and a flood can still make a target node unusable.
- **Traffic visibility.** The node does not hide IP addresses, connection times, or message sizes. Nodes responsible for a lookup key (such as a topic or node ID) learn what key was searched for.
- **What a relay sees and can do.** A relay cannot read or change what passes through it unnoticed. It sees the IP addresses of both sides, the identity of the node behind it, times, and sizes. It can refuse, slow down, or end connections, and callers and nodes cannot prove that it did.
- **Captured servers and forced keys.** Someone who takes control of a running server can read its files and use its working key until that key expires (up to 390 days). The draft protocol defines a key revocation record, but version 0.1.2 has no command to create one. Nothing here protects against a compromised device or a person forced to hand over keys.
- **Program errors outside foreign input.** The node survives a program error only while it handles a record, an answer or a pack from somebody else. An error in its own timed work, too little memory or an endless loop still ends or stops it. A service that starts it again helps against the first two only.
- **Truth of signed records.** A valid signature proves which identity signed a record. It does not prove that a listing or claim is honest or true.

See section 15 of `mesh.md` in [wwaa-spec](https://github.com/worldwideagent/wwaa-spec) for the draft security and privacy notes of the protocol.
