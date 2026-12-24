// Package dirset implements committed-snapshot directory set reconciliation,
// signed directory heads, inclusion and absence proofs, and bounded conduct
// auditing for WWAP Mesh directories (MSH-003, MSH-004, MSH-012, MSH-041,
// MSH-042).
//
// The Merkle tree, region parsing, topic syntax, and raw-bytes digests are
// delegated to internal/mesh and internal/wwap; this package builds no second
// tree or digest implementation.
//
// Audit outcomes are strictly typed as broken_promise, equivocation, or
// inconclusive. They record verifiable issuer conduct and never assert intent,
// motive, or global nonexistence.
//
// # What the proof can never show
//
// Inclusion proofs, absence proofs, wwap.held promises, and signed directory
// heads establish bounded facts about one directory at signed timestamps. They
// can never show any of the following:
//
//   - No promise: If a directory never signed a wwap.held receipt for a
//     listing, omitting that listing cannot be proven as a broken promise.
//     Publishers rely on MSH-035 read-back, MSH-042 independent directories,
//     and ordinary lookup; searchers retain MSH-034 "not found" wording.
//   - Refusal: Silence or a BUSY refusal proves no motive. MSH-021 permits
//     refusal, and callers try other directories under MSH-042.
//   - Answering one client only: MSH-019 authenticates an answer, not
//     completeness across clients. Clients must retain and exchange signed
//     heads and audit proofs independently and query independent directories.
//   - Two heads to isolated groups: Two differing same-revision heads prove
//     equivocation only when some observer receives both. Independent head
//     exchange across clients is required to surface split views.
//   - Ranking somebody last: Membership and absence proofs say nothing about
//     ranking fairness. MSH-019 placement/1 governs paid-placement disclosure,
//     and independent directories mitigate unfavourable ordering.
package dirset
