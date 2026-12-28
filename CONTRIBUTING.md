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

## Compare against a different draft

Use a sibling `wwaa-spec` checkout that includes `standard/conformance.py`.
From the node root, run the following with the same selection at both ends.

```sh
spec=../wwaa-spec/standard
python3 "$spec/conformance.py" export core/conversions > inputs.json
go run ./cmd/corevectors -stdin < inputs.json > answers.json
python3 "$spec/conformance.py" score core/conversions < answers.json
```

Replace `core/conversions` with `core` to compare every Core group. The Go
command uses the node's own handlers for Core and a subset of Trade. It
reads inputs without expected results and writes only JSON to stdout.
The scorer counts missing groups as unsupported and differences, including
handler failures, as failed cases. Its exit status determines agreement.
Record both revisions with the score. A pass against the bundled vectors
says nothing about later drafts.

## Sign-off

Sign off every commit with `git commit -s`. This adds a `Signed-off-by` line stating that you wrote the contribution or have the right to submit it under the Apache License, Version 2.0.
