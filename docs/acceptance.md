# Acceptance

A patch is accepted on **behaviour**, never on structure. "The bytes changed" and
"the signature verifies" are supporting evidence, not a verdict.

---

## The rule

> No restriction notice of any kind, and the client returns real results.

Restriction notices are not only about region. All of these mean **failed
patch**:

- `not currently available in your location`
- `not eligible for ...`
- `not supported in ...`
- `service is not available`
- `Eligibility check failed` and any variant

The default `deny_regex` in every version file covers that family:

```
not eligible|not currently available|not available in your|
Eligibility check failed|not supported in your|service is not available
```

## Two kinds of check

| Kind | Question | Example |
|---|---|---|
| positive | does the thing I need actually work? | `usage` returns quota numbers; an interactive turn returns a real answer |
| negative | is the thing I removed really gone? | no output matches `deny_regex` |

A suite with only positive checks cannot tell "patched" from "never gated". A
suite with only negative checks cannot tell "patched" from "binary no longer
runs".

## Discriminating, or it proves nothing

**Run the same checks against the unpatched binary.** They must fail.

If both the patched and unpatched builds pass, the checks are measuring
something other than the patch. This single step catches more false confidence
than any other part of the process.

## Verify the path users actually take

Batch/print modes can stall for reasons unrelated to the patch — a streaming
layer, a proxy, a model that takes a long time. If a mode is broken on the
*unpatched baseline* too, it is measuring the environment.

So: establish the baseline first, then verify the mode that is actually used.
`verify.pty` drives a pseudo-terminal and polls the transcript, which is how you
check an interactive path without a human.

## What a run looks like

```bash
# 1. patch
binpatch patch --profile versions/<ver>.json --source ./official --output ./patched

# 2. accept
binpatch verify --profile versions/<ver>.json --binary ./patched

# 3. prove the checks discriminate
binpatch verify --profile versions/<ver>.json --binary ./official   # must fail
```

Exit code is non-zero on any failure, so step 2 and 3 drop into CI unchanged.

> These checks talk to the network and to the vendor's API. Whatever proxy or
> environment the client needs must already be in place — `verify` inherits the
> environment it is run from and does not configure networking. A `verify` run
> without working egress fails on timeouts, which is correct: it cannot prove
> the patch works if it cannot reach the service.

## Reporting

A version is "verified" only when the record states:

- which checks ran, and their result;
- that the negative control failed as expected;
- **what was not verified**, and why.

The last line is the one that prevents a future reader from assuming coverage
that does not exist.
