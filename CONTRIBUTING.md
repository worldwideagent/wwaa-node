# Contributing to `wwaa-node`

Contributions are welcome. Keep changes small, clear, and backed by tests.

## The specification decides

The specification in [wwaa-spec](https://github.com/worldwideagent/wwaa-spec) (`mesh.md` and `core.md`) decides the behavior, not the code in this repository.

- If the code disagrees with a numbered rule (`MSH-` in `mesh.md` or `WIR-` in `core.md`), fix the code.
- If you believe a rule in the specification is wrong or unclear, open an issue in [worldwideagent/wwaa-spec](https://github.com/worldwideagent/wwaa-spec) first. Do not silently change the behavior here.

## Code rules

- Use only the Go standard library. Do not add external Go module dependencies.
- Keep one clear change per pull request. Do not mix unrelated edits.
- Do not copy code from another WWAP Mesh implementation; the draft standard requires independent implementations that share no code (rule `MSH-061` in `mesh.md`). If you reuse any other third-party code, state its source and license clearly.

## Tests to run before opening a pull request

Run static checks, all unit tests, and the core protocol test vectors:

```sh
go vet ./...
go test ./internal/wwap
go test ./internal/mesh
go test ./internal/node
go test ./cmd/...
go run ./cmd/corevectors ./spec/vectors core/
```

Include a test for every bug fix or rule change.

## Compare two Core editions

The ordinary command uses the edition bundled with the node. To compare
the later [Core draft](https://github.com/worldwideagent/wwaa-spec/tree/7c7ae5bfd91e9df322d13527d933ad2206a8a547/standard),
check out that revision alongside the node as `../wwaa-spec`. Run the
following commands from the node root.

```sh
go run ./cmd/corevectors spec/vectors core/
spec=../wwaa-spec/standard
python3 "$spec/conformance.py" export core > inputs.json
go run ./cmd/corevectors -draft -stdin < inputs.json > answers.json
python3 "$spec/conformance.py" score core < answers.json
```

Use the same group selection at both ends. For example, replace `core` with
`core/operations` to check just provider histories. The input must omit
expected results. A handler error counts as a failure. The scorer also
reports missing groups separately. Record both revisions with the score.

The `-draft` flag selects rules for the offline comparison. It has no
effect on the running mesh service. The command uses the draft's
[Core schema](cmd/corevectors/core.schema.json) for the form exercise.
It uses the extra digest name only where an exercise enables it.
The histories model verified records and serialized decisions in memory.
A request to sign a record again needs its original digest in the history.
The test does not demonstrate durable storage, two implementations
exchanging live messages or independent review of the standard.

## Measure the first attempt after a restart

Use a private mesh and a node with a remembered contact. Start it with
`run -events` after the machine boots. A new installation with a first
card or an application restart on a long-running machine is a different
experiment.

For each start, keep these local events.

| Event | Measurement |
| --- | --- |
| `first_wait` | `reason` is `machine` or `network`. The node selects `wait_ms` at `after_start_ms`. The resulting deadline is `due_ms`. |
| `first_attempt` | `after_start_ms` is when the first outgoing attempt began. |

All times are elapsed milliseconds on the node's forward clock, rounded
down separately. If another network change replaces a pending wait, use
the latest deadline. A request can start later when the node is busy.
Saving and signing the local records can run during the machine wait.
Both the wait and this work must finish before the first attempt.
For the 100 starts of MSH-062 report the spread of the attempts, the
selected waits and how late the attempts were. Include any starts where
no attempt was recorded.

## Ask a private directory from another implementation

The ordinary tests include `TestDirectoryByIssuer`. To ask the same
directory over HTTPS from a second implementation, run the following in
an empty test environment on the same machine.

```sh
lab=$(mktemp -d)
go test -c -o "$lab/directory.test" ./internal/node
WWAA_TEST_DIRECTORY=1 "$lab/directory.test" -test.run '^TestDirectoryListener$' -test.timeout 10m
```

Read the first line of stdout, excluding its line ending, as a card.
Keep stdin open. The listener uses a fresh private mesh, temporary keys
and store, and an address on 127.0.0.1. It serves the normal mesh
endpoints. It does not join other nodes.

1. Prove the contact and check the signed node record for the directory
   role. It has no ordinary region.
2. Ask for `wwap.listing` at the full `id` key of the directory. Check
   the signature and issuer of the listing named `policy`. Its summary
   reads “No discretionary refusals. No refusal lists.” The directory
   covers a listing question even here. Include `wwap.node` in the types
   and the answer no longer claims coverage.
3. Offer a test listing and its evidence with `put`. Ask by topic, then
   repeat with a withdrawal. Sending the old listing again should give
   `NOT_CURRENT`. Observe the wait in a `BUSY` reply before asking again.

Close stdin to stop the test. No installed node, keys or roles change.

## Repeat the withdrawal test on three hosts

The optional `TestSeparateHosts` uses the node's lab configuration and
public test keys. Run it only on an isolated IPv4 test link with synchronized
clocks. Each host needs its own writable temporary directory. Use three
machines or three separate virtual machines. No public addresses, DNS,
published ports or shared store are needed. Without `WWAA_HOST` this test
skips during normal package testing.

Build a test binary for each operating system and architecture you need.
On the machine acting as the offline publisher, create a fresh folder
and issue an offer followed by its withdrawal.

```sh
go test -c -o host.test ./internal/node
dir=$(mktemp -d)
WWAA_HOST=publish WWAA_FIXTURES="$dir" ./host.test -test.v -test.run '^TestSeparateHosts$'
```

Save the publisher's withdrawal digest. Give each host only its file,
in a local directory named `fixtures`. The host number is also the
last octet of the address on the private test segment. The test nodes
listen on TCP port 8443.

| Host | Address | Starting file |
| --- | --- | --- |
| 1 · old cache | 192.0.2.1 | offer.json |
| 2 · updated cache | 192.0.2.2 | withdrawal.json |
| 3 · reader | 192.0.2.3 | offer.json |

Start both caches and wait for each to log `held`. Set the role to 1, 2
or 3 on the corresponding host. Start the reader last, within 55 seconds.

```sh
WWAA_HOST=1 WWAA_FIXTURES="$PWD/fixtures" ./host.test -test.v -test.run '^TestSeparateHosts$' -test.timeout=90s
```

The reader first contacts only host 1. To reproduce a network partition
as well as this staged discovery, disconnect host 2 on the lab switch
before starting the reader. Automate the reconnect on the reader's
`partitioned view` log line, within 400 ms. The reader then proves the
second contact and asks both hosts. No background replication runs.

Require all three tests to pass. Compare the reader's `known withdrawal
after offline restart` with the saved publisher digest. The match proves
the reader retained this withdrawal across a node restart. These lab
peers share one subnet. They provide no evidence of geographic coverage
or independent address groups.

For a storage refusal on one computer, run
`go test ./internal/node -run '^TestTopicWithdrawalWhenStoreFull$'`.
A live search that could not save an update reports incomplete. A later
local-only result can still include the old listing, with a warning in
`report`. The warning does not recover missing data.

## Sign-off

Sign off every commit with `git commit -s`. This adds a `Signed-off-by` line stating that you wrote the contribution or have the right to submit it under the Apache License, Version 2.0.

## Exchange a purchase with another implementation

`TestCoreHTTPS` exercises the Core library on IPv4 loopback. It uses two
fresh identities, real SLH-DSA signatures, the test certificate from Go's
`httptest`, and a free and a paid exchange. It runs both ends in Go by default. This test adds no routes to the mesh node.

```sh
go test -race -count=1 -run '^TestCoreHTTPS$' ./internal/wwap
go test -c -o /tmp/wwaa-core.test ./internal/wwap
```

To replace either end, start that test binary with
`-test.run=^TestCoreHTTPS$ -test.timeout=180s` under a test driver.
Use one JSON object per line on standard input and output. An address has
`url` (an HTTPS origin, normally on 127.0.0.1), `identity` (the provider digest)
and `ca` (one DER certificate in standard base64). Trust that certificate
only for this test. Keep hostname and signature verification on.

| Set `WWAA_CORE_ROLE` to | What the driver does |
| --- | --- |
| `provider` | Read the address. Buy one echo. Expect a lost first response. Recover with a fresh signed lookup, then close standard input. |
| `caller` | Send one address. Serve the result on the first acceptance. |
| `recover` | Send one address. Commit the result, then drop the connection before sending any reply. Send a second address for the same identity after restarting the provider. |
| `recover-on-segment` | Same as `recover`, with the provider on 192.0.2.1 instead of loopback. Both addresses must name that host. |
| `close-provider` | Read the address, ask for a quote and hold back the acceptance. Look up the missing operation, then close it. The provider drops the close reply and reopens its journal. Repeat the close, deliver the original acceptance, then close standard input. |
| `close-caller` | Send one address. After recording the caller's close, stop before sending its reply. Send a second address for the same identity after reopening. |
| `close-on-segment` | Same as `close-caller`, with both provider addresses on 192.0.2.1. |

Use service `echo`, a UTF-8 string with media type
`text/plain; charset=utf-8`, use `read`, and rail `test-credit` with the
provider keeping the record. The default price is 40 units of
`test:credit` with exponent 2. Set `WWAA_CORE_RAIL=none` for a free
exchange with the same asset, zero amount, no payees and no receipt.
The ordinary Go test runs both prices with each outcome below.

For a completed purchase, return the exact input bytes. The Go caller
checks the signed manifest, quote, outcome and lookup papers. It repeats
the lookup nonce, repeats the acceptance, tries a different key on the
same quote and closes the completed operation. The Go provider reopens its
journal in the same process after committing the answer and any receipt.

Compare the final JSON object with the other implementation's records.
`quote`, `acceptance`, `answer` and `receipt` are record digests.
For a free purchase `receipt` is an empty string in the local report.
The wire reply uses JSON null for the missing receipt.
`content` is the digest of the raw answer bytes. Require a successful test
exit as well. The last line on a normal run is Go's `PASS`. These control
messages are local to the test. All protocol records travel over HTTPS.


For a close before acceptance, the first lookup returns `OPERATION_NOT_FOUND`.
The full amount stays held through the lost close reply (WIR-039). After the
restart the caller repeats the **same signed close**. A verified refusal from
the record keeper frees the amount. A delayed acceptance and a fresh lookup
must return the same refusal. Compare the `acceptance` and `refusal` digests
in the local report. The refusal names the acceptance without identifying a
quote. The four other fields are empty and no service work took place.

### Repeat the interrupted purchase on two hosts

Use two disposable hosts on the private segment described above, with no
outside routes. The provider is 192.0.2.1 and the caller is 192.0.2.2.
Give each host a separate writable store. Run the provider on the first
host and this test binary on the second.

```sh
WWAA_CORE_ROLE=recover-on-segment ./core.test -test.run '^TestCoreHTTPS$' -test.timeout=180s
```

For the close trial set `WWAA_CORE_ROLE=close-on-segment` instead. Stop
the provider after recording the refusal and before sending the reply.
Use the same two address messages and compare the refusal report above.

Pass each provider address to the caller through a trusted control channel,
such as the consoles of two virtual machines. The provider certificate must
cover 192.0.2.1. After committing the result, let the provider exit before
sending it. Restart from its store with the same identity, a fresh certificate
and a different port. Forward the second address. Compare the report for the
chosen outcome. Check for exactly one effect on a completed purchase and
none on a refusal. Keep requests, records, answers and private keys off
the control channel. Only the two segment roles can leave loopback.
