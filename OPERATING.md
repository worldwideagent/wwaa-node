# Operating `wwaa-node`

This guide explains how to set up, run, check, update, and remove a `wwaa-node` instance.

## Requirements

- Linux or macOS, with IPv4 or IPv6. Version 0.1.2 does not support Windows.
- Go 1.27 to build from source (standard library only), or a container runtime for [Dockerfile](Dockerfile).
- Disk space for the record store. Default limits in `config.json` are 100,000 records, 2 GiB (`2,147,483,648` bytes) of canonical record data (plan for at least 5 GiB of free disk space because the append-only journal `records.jsonl` can grow past twice that size during cleanup), and 20 requests per second per address for each operation (`find`, `get`, and `put`, with a 10-second burst; signed `find` requests are limited to 1 every 10 seconds).
- A system clock within 5 minutes of universal time (UTC).

## Initialize a node

Run `init` once to create the data folder (mode `0700`), key files (mode `0600`), `self.json`, and `config.json`:

```sh
wwaa-node init -data DIR -listen IP:PORT [-address https://HOST:PORT]... [-mesh NAME | -join FILE] [-name TEXT] [-yes]
```

`init` prints what the node will do, use, and reveal. It stops unless you type `yes` or pass `-yes`. It refuses a folder that already has `self.json` or any key file. It prepares all files in a temporary folder, syncs them, and moves them into place together. If `init` fails, it leaves nothing behind, so you can run `init` again. The same holds after a power cut during `init`: the next `init` removes the unfinished parts.

The path of the data folder must be short, because the system limits the path of the control socket in it. `DIR/control.sock` can have 107 bytes on Linux and 103 on macOS. `init` refuses a longer one.

Without `-mesh` or `-join`, `init` starts a new private mesh with a random 32-character hexadecimal name. You cannot pass both `-mesh` and `-join`. With `-join FILE`, it reads the mesh name and first peers from a card or a pack that contains a card. Version 0.1.2 refuses the mesh name `public` because it follows a draft.

## Move the two identity keys away

`init` creates three separate random secrets (`identity.key`, `identity-next.key`, and `working.key`) plus `tls.key` and `self.json`. `identity-next.key` is linked in your first identity record so you can safely switch to a new identity key later.

Move `identity.key` and `identity-next.key` off this machine to offline storage right after `init`. Keep a copy of `self.json` (which holds your identity record and current delegation) with them. The node never needs `identity.key` or `identity-next.key` to run. Keeping those two files offline lowers the risk that someone who takes over your server can take over your identity or replace your identity keys. However, an attacker on the server can still use `working.key` until its delegation ends (up to 390 days), and this software has not been reviewed by outside security experts. If either identity key file stays in the data folder for 24 hours or more, `status` warns you and `run` logs a warning at startup.

## Opening a port

Set `-listen` to a local interface and port (such as `0.0.0.0:8443` or `[::]:8443`). Pass `-address https://HOST:PORT` (port required) for each public URL that other nodes can reach; repeat `-address` for multiple URLs (up to 8). Allow incoming TCP traffic on that port in your firewall.

The node uses TLS 1.3 encryption with its own self-signed certificate. Other nodes check the certificate by its public key pin (the cryptographic fingerprint of the TLS key), so you do not need a certificate authority. If you publish a host name in `-address`, publish an IP address too when possible.

## Behind a router without an open port

Omit `-address` during `init`. You must still pass `-listen` (for example `-listen 127.0.0.1:0` or `-listen 127.0.0.1:8443`), because `run` always binds a local TCP port. The node connects out to contacts, answers local `find` and `put` commands, and publishes no address. Its node record says that it does not want to be found, so other nodes do not pass it on. `status` states that no address is published.

## Reading `status`

Run `wwaa-node status -data DIR` (add `-json` for structured output). While the node runs, it connects over the local Unix socket `control.sock` (a local-only file with mode `0600`, never a network port). When the node is stopped, it reads the data folder and reports the state `off`. It shows the state with its reasons, warnings, contacts, key range (region), traffic, storage, scheduled own records and records of others counted separately, stored records by type, size and issuer, the end of the working key's delegation, the published address, and whether another node has reached it.

| State | Meaning | What to do |
| --- | --- | --- |
| `off` | Stopped or left the mesh. | Start with `wwaa-node run -data DIR`. |
| `seeking` | No live contact answered in the last 30 minutes. | Check outbound network access and import a working card or pack with `wwaa-node join -data DIR FILE`. |
| `linked` | At least one live contact. The features of this version work, but at least one check below failed. | Read the reason codes listed under `status` and act on them below. |
| `joined` | All checks passed. This says that your node is well connected. It says nothing about whether other nodes can be trusted. | Normal operation. Look at the warnings of `status` from time to time: identity keys on this computer, clock, second copy, full store, and the end of the delegation. |

Reason codes in `linked`:

- `FEW_CONTACTS`: fewer than 4 active contacts have verified TLS key fingerprints (pins). Wait for more contacts or import another card.
- `FEW_NETWORKS`: contacts with verified TLS keys from the last 24 hours are in fewer than 3 different IP networks (IPv4 `/16` or IPv6 `/28`). Import cards from nodes on different networks.
- `SINGLE_SOURCE`: all contacts with verified TLS keys from the last 24 hours came from one source. That source could show you a false network. Import a card from a second independent person.
- `NOT_FINDABLE`: in the last 24 hours, fewer than 3 nodes responsible for your node's key range returned your node's own record when checked. Check your firewall, port forwarding, and `-address`.

## Renewing the working key

The working key permission (delegation) lasts 390 days from creation. Starting 60 days before it ends, `status` shows a warning and `run` logs a warning at startup. If the delegation has already ended, `status` warns you to run `renew`, and `run` still starts and serves stored records without signing new ones. You can run `renew` while the node is running or stopped. Copy `identity.key` back to the machine temporarily and run:

```sh
wwaa-node renew -data DIR -identity-key FILE
```

This creates a new `working.key`, signs a new delegation in `self.json`, and signs the node's own records again with the new key. A running node starts sending the updated records to current contacts in the background; a stopped node publishes them when it runs again. Remove `identity.key` from the machine again right away.

## Backup and the danger of two copies

Back up `identity.key`, `identity-next.key`, and `self.json` (which contains your identity and delegation records) offline. Never run two copies of the same data folder at the same time.

If a node starts from an old backup or a second copy runs elsewhere, it will see a newer version of its own record on the network. It logs `OWN_RECORD_NEWER` (`status` shows it as a warning) and stops signing. Stop any duplicate copy first, confirm only one instance runs, and then run `wwaa-node confirm-single -data DIR`. You can run `status` and `confirm-single` while the node is running or stopped.

If `node.json` exists and is damaged or unreadable, the node refuses to start. Restore `node.json` from a backup, or move it away and join again with a card. If `node.json` is missing while `records.jsonl` already holds records of this node, the node treats the clock as in doubt until you run `confirm-clock`.

The node ends itself when its program fails in the middle of a change of the record store. The log then says "Stopping because the store in DIR may be half changed", with your folder for DIR, and its last line contains "foreign panic:". With `-events` the first of these lines is the event `foreign_panic`. The unfinished change is not used again. The systemd service starts the node after 10 seconds, and starting it by hand is safe too. If it ends again and again, stop it, keep a copy of the folder and report the two lines. Then restore `records.jsonl` from a backup, or move it away and join again with a card.

## Wrong clock

If the system clock moves back by up to 300 seconds, the node pauses signing until the clock catches up. If the clock moves back by more than 300 seconds, jumps by more than 300 seconds, or starts more than 24 hours ahead of the last stored time, the node logs an error (`status` shows it as a warning), stops signing, and stops deleting expired records. If most recent contacts disagree with the node's clock by more than 300 seconds, it also stops deleting expired records. Fix the clock (for example with network time sync), verify the real UTC time, and run `wwaa-node confirm-clock -data DIR` (a clock block can also clear automatically once the clock passes the stored time and agrees within 300 seconds with most live contacts). You can run `status` and `confirm-clock` while the node is running or stopped.

## Other commands

All commands exit with `0` on success and `1` on error. `put` also exits with `1` when at least one record was refused. There is no `get` CLI command; object downloads happen internally between nodes.

- **Export a card:** `wwaa-node card -data DIR [-out FILE]`. Writes an introduction card (mode `0644` when `-out` is set, or stdout without `-out`) and prints a trust warning to stderr.
- **Import a card or pack:** `wwaa-node join -data DIR FILE` (or its alias `wwaa-node take -data DIR FILE`). Imports contacts and records from a card or `.wwap` pack. Accepted records of others that have a slot or key enter the same publishing schedule as `put`.
- **Export a pack:** `wwaa-node pack -data DIR -out FILE`. Writes held records and a card to a `.wwap` file (mode `0644`).
- **Search by topic:** `wwaa-node find -data DIR -topic TOPIC [-json]`. Searches your node and the mesh for listings under `TOPIC` (for example `/example/demo`).
- **Submit signed records:** `wwaa-node put -data DIR FILE`. Accepts a signed record JSON object, a `{"record": ..., "evidence": ...}` JSON object, a mesh put body JSON object, or a `.wwap` pack. Check the `status` field in the printed JSON `results` to confirm each record was `kept` or `known` rather than `refused`. Accepted records of others that have a slot or key stay in the publishing and read-back schedule across restarts, even when added while the node is stopped, until they expire. When the node learns of a newer revision, also a withdrawal, that one takes the place of the earlier one. The node never signs for them, and `leave` does not withdraw them. At most 4,096 records of others are scheduled at once; more are refused with `BUSY`.

## Leaving, updating, and removing everything

- **Leave the mesh:** run `wwaa-node leave -data DIR`. For up to 58 seconds (command wait limit: 62 seconds), the node sends signed removal notices (withdrawals) for its own records, saves any unsent notices to `withdrawals.pack` inside `DIR` (so anyone can submit them later with `join` or `put`), and stops.
- **Update:** this program has no automatic update feature. Stop `run` cleanly with `SIGINT` or `SIGTERM` (do not run `leave`), replace the `wwaa-node` binary, check `wwaa-node version`, and start `run` again. On shutdown, the node closes listeners and waits up to 10 seconds for active handlers and background work to finish before storing state and releasing the folder lock. If state cannot be stored, the last log line reports that failure. If active work does not stop within 10 seconds, the process exits so the operating system releases the lock.
- **Remove everything:** run `wwaa-node leave -data DIR` first if you want your node record withdrawn. Stop and disable any system service (`systemctl disable --now wwaa-node`), then delete the data folder and binary. Keep your offline identity keys only if you may need to revoke delegations later.

## Outside carrier (off by default)

Outside carrier recovery is off by default. Before switching it on (with `wwaa-node init -carrier` or `"carrier": true` in `config.json`), note that everybody who has the node record can follow the node to each new address, and strangers in the outside network see the item.
When on, the node talks to computers outside the mesh (the public BitTorrent DHT, and optionally an HTTPS `"carrier_relay"` URL), publishes a signed card with your public addresses once an hour (and immediately after an address change), looks up remembered contact keys after 60 seconds without a reachable contact, and serves `/bep44/` for other nodes.
Outside computers and network observers learn your node's IP address, its `bep44` carrier public key and published addresses, and which carrier keys it looks up.
