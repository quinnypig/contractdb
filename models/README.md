# UPDATE prerequisite isolation finding

Source reviewed: `9cee595ea119a08525af787fc3ce88b68f42046d`.

The invariant is: for one initially absent key, at most one concurrent
create-if-absent UPDATE may return success. Both requests carry the RFC 2136
name-not-in-use prerequisite for that key.

`UpdateIsolation.tla` models two actors and one key. `Check` corresponds to
`evalPrerequisites` reading the key; `Put` corresponds to the later unconditional
`Writer.Put` in `processUpdate`. Pre-read, serial, journal, and response steps
are abstracted away: they do not make the prerequisite and put indivisible.
Each storage operation is assumed atomic and strongly consistent. There are
no retries, failures, external writers, or fairness assumptions; this is a
safety check, not a liveness claim.

Run with Everystate 0.4.1 at the reviewed revision
`875466de890971dd8596a7f58dc078214661d92b`:

```sh
everystate -json -config models/UpdateIsolation.cfg models/UpdateIsolation.tla
```

Expected current result: exit 12, invariant `OnlyOneCreate` violated. The
exhaustive search reaches a counterexample at depth 5 (12 generated states,
11 distinct states before stopping). The retained JSON contains the trace:
`Check(a), Check(b), Put(a), Put(b)`. This is a counterexample, not a completed
proof over all states. No fixed implementation or fixed-model pass is claimed.

A local deterministic Go reproduction confirmed the same order against
`processUpdate` using a barrier around the first two Store.Get results and
the real sampleStore for every write. Both absent reads complete before the
barrier releases; both requests return NOERROR. The isolated reproduction,
run with the race detector, failed its one-success/one-YXDOMAIN assertion:

```text
--- FAIL: TestConcurrentCreateOnlyOneSucceeds (0.00s)
    results=map[0:2]; want one NOERROR and one YXDOMAIN
```

The accompanying draft PR body retains the complete diagnostic reproduction.
It is evidence for an unresolved finding, not an installed passing regression
or a runtime fix. No existing test or check is weakened. The production fix
needs an explicit decision about process-local versus DynamoDB-wide isolation,
consistent prerequisite reads, and how to make prerequisites and writes atomic.
Serial/journal order and transfer snapshots are not covered by this model.
