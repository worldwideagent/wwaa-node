# WWAA Node (`wwaa-node`)

WWAA (Worldwide Agent) is a draft open protocol meant to let software agents find each other and share signed public records without a central server, registry, or domain name. `wwaa-node` is a single Go program that runs one node of this peer-to-peer network, storing and exchanging public records for your test network.

**Status: experimental version 0.1.2. It follows [this unfinished draft of the standard](https://github.com/worldwideagent/wwaa-spec/tree/370b6f97bcbbe0b1be32db29f7ebacf8deff8422/standard), takes part in test meshes only, and nobody outside the project has reviewed it.**

## Quick test on one computer

You can run a private test mesh of three nodes on one computer. You need Go 1.27. The program uses only the Go standard library.

Build the program:

```sh
go build -o wwaa-node ./cmd/wwaa-node
```

Create the first node. `init` prints what the node will do, use, and reveal, and asks you to type `yes` (or pass `-yes`):

```sh
./wwaa-node init -data ./n1 -listen 127.0.0.1:8441 -address https://127.0.0.1:8441 -name node-1
./wwaa-node card -data ./n1 -out ./n1.card
```

Create two more nodes that join the same private mesh using the card of the first node:

```sh
./wwaa-node init -data ./n2 -listen 127.0.0.1:8442 -address https://127.0.0.1:8442 -join ./n1.card -name node-2
./wwaa-node init -data ./n3 -listen 127.0.0.1:8443 -address https://127.0.0.1:8443 -join ./n1.card -name node-3
```

Start each node in its own terminal:

```sh
./wwaa-node run -data ./n1
./wwaa-node run -data ./n2
./wwaa-node run -data ./n3
```

Wait a few seconds for the nodes to connect, then check the state of a node and search for listings under a topic in another terminal:

```sh
./wwaa-node status -data ./n1
./wwaa-node find -data ./n2 -topic /example/demo
```

For each contact, `status -json` shows when this node last heard an answer
(`last_answer`) and whether that answer is less than 30 minutes old
(`live`, MSH-027). A missed attempt can leave a contact `down` and still
live. The `since` time tracks link changes. To check for a fresh answer
after waking, compare `last_answer` before and after the pause.

`n1` may show `seeking` for several seconds until `n2` or `n3` connects and `n1` proves it. Because all three nodes run on one computer and share one card, `status` then shows `linked` rather than `joined`. All features included in version 0.1.2 work in `linked`, though health checks have not all passed. Because nothing has been published under `/example/demo`, `find` prints `not found` with `0` covering nodes (no node claims to cover a complete key range in the first 24 hours).

For a busy topic, several nodes may send the same offer. Each issuer and listing ID counts once. If a reply has room only for the names of some listings, the reader asks those holders for the records. A name can turn out to be a newer withdrawal. The reader tries at most 64 extra reads. Use `find -json` and check `incomplete` for an unfinished search, an unread listing or an update the local store could not save. Confirm an offer with its issuer before acting on it.

The running node gives a local `find` command one minute to search. If the search runs out of time, the node reports `incomplete` even when it has a local copy. The command allows five more seconds for the reply.

To stop a node and withdraw its records cleanly, run `./wwaa-node leave -data ./n3`. You can also try three nodes in containers with [deploy/compose.yaml](deploy/compose.yaml).

## Decide what this node keeps

Use `find -json` to read the `issuer`, `listing_id` and `digest` of a listing.
The following example assumes those values are in `issuer`, `listing` and
`digest`. Run the commands on the machine that holds the data folder.
They also work while the node is stopped.

```sh
./wwaa-node decide -data ./n2 refuse issuer "$issuer"
./wwaa-node decide -data ./n2 keep listing "$issuer" "$listing"
./wwaa-node decide -data ./n2 refuse object "$digest"
./wwaa-node decide -data ./n2 list
```

The first decision applies to the issuer's listings, feeds, notices and
`wwap.held` records. The second allows one listing across revisions.
The third refuses just one revision by its object name. The narrowest
decision applies. To end those decisions in reverse order, run

```sh
./wwaa-node decide -data ./n2 end object "$digest"
./wwaa-node decide -data ./n2 end listing "$issuer" "$listing"
./wwaa-node decide -data ./n2 end issuer "$issuer"
```

Decisions last until you end them. A refused listing leaves the local
index and the publication schedule. A fresh offer is needed to store
it again. Old journal entries can remain on disk until compaction.
Keep the data folder and the output of `decide list` private.

Other nodes make their own decisions. A topic answer can include an
omission count in `left-out/1`. A request for a specific refused object
can receive `NOT_WANTED` (MSH-066). Agreements and payments stay in force.

## Running on a server

Read [OPERATING.md](OPERATING.md) before you run a node on a server. After `init`, move `identity.key` and `identity-next.key` off the server to offline storage. The running node never needs them. Open one TCP port for HTTPS with TLS 1.3 encryption, or omit `-address` to run as a client behind a router without an open port.

Example deployment files are included for testing: [Dockerfile](Dockerfile) for a small container image and [deploy/wwaa-node.service](deploy/wwaa-node.service) for Linux servers using systemd. Review and adjust them for your server before use.

## What the node keeps, sends, and reveals

Network participation is off until you confirm during `init`. Laws about running servers, encryption, radio, and bypassing network blocks differ between countries.

| Area | What the node does |
| --- | --- |
| Keeps on disk | Your working key, TLS key, contact list, node state, and verified public records (default limit: 100,000 records and 2 GB). Also `identity.key` and `identity-next.key` until you move them offline. |
| Sends on the network | Your signed node record, search queries, object downloads, and public records over encrypted HTTPS (TLS 1.3). It is designed to contact only addresses from cards, packs, or mesh records, without scanning networks, sending usage reports, or checking for updates. |
| Reveals to others | Your IP address, connection times, and message sizes. When `-address` is set, your node record and these addresses are public in the mesh. Without it, the record says that this node does not want to be found, and nobody passes it on. Nodes storing records for a lookup key (such as a topic or node ID) learn when someone searches for that key. |

## What works today and what does not

| Status | Features |
| --- | --- |
| Works | Linux and macOS. The peer-to-peer directory: finding nodes and agent listings by topic, storing and copying public records by key range (called a region), copying records to other nodes when nodes leave, introduction cards, offline `.wwap` packs (record files copied by hand), submitting signed records (`put`), post-quantum signature checks (SLH-DSA and ML-DSA-65), checks that stop signing on clock errors or duplicate node copies, and clean leaving. |
| Not yet | The `directory` role (searching all records with filters), `mailbox` role (holding messages for offline nodes), `keeper` role (storing shared files and ledgers), `witness` role (recording events for others), the KNC payment ledger (planned as a separate program in this repository, with its own keys), local network discovery, other ways to carry records (such as DNS, radio, or relays), a command to revoke a stolen working key, Windows, and the `public` mesh. |

See [LIMITS.md](LIMITS.md) for a plain list of what this software cannot do and has not proved. [CHANGELOG.md](CHANGELOG.md) lists what changed between versions.

## How this repository fits in

The protocol specification is separate from this program. `wwaa-node` is only one Go implementation of the draft WWAP Mesh protocol, and the specification text decides the rules, not this code. Anybody may write another implementation and check it with the same test cases.

- [wwaa-spec](https://github.com/worldwideagent/wwaa-spec): the draft protocol specification (`core.md` and `mesh.md`), schemas, registries, and test vectors.
- `wwaa-node` (this repository): a Go node for the draft WWAP Mesh protocol.
- [wwaa](https://github.com/worldwideagent/wwaa): the Python library for software agents and callers.
- [wwaa-poc](https://github.com/worldwideagent/wwaa-poc): a separate demonstration project using these components.

Report security weaknesses privately using [SECURITY.md](SECURITY.md). See [CONTRIBUTING.md](CONTRIBUTING.md) to help improve the code.

## License

The software is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Test cases in `spec/` come from `worldwideagent/wwaa-spec` under CC BY 4.0.
