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
the later [Core draft](https://github.com/worldwideagent/wwaa-spec/tree/4aa3c8487b1743df650bdc815f08db8d6308df59/standard),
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

## Sign-off

Sign off every commit with `git commit -s`. This adds a `Signed-off-by` line stating that you wrote the contribution or have the right to submit it under the Apache License, Version 2.0.
