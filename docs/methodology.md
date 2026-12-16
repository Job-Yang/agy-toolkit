# Methodology: patching as an argument, not an edit

## The problem

A binary patch is a claim: *"this instruction should be different."* Most of the
time the claim is made with an address, and an address is a fact about one build
only. The next release moves it, and nothing tells you the patch has become a
no-op — or worse, that it now lands in the middle of an unrelated function.

The failure mode is what makes this dangerous:

- the binary still starts;
- it still reports the version you expect;
- it is still validly signed;
- and it silently does something else.

Every check a normal release process gives you passes, because none of them
looks at the thing you actually changed.

## The approach

Three ideas, in order of importance.

### 1. Anchor on shape, not address

An instruction sequence that exists for a semantic reason tends to survive
compiler changes even when its address moves:

```
CMP   xN, #9
B.NE  loop
LDR   xM, [xP]
... constant compare ...
LDRB  wK, [xP, #8]
CMP   wK, #'r'
B.NE  loop
```

That is "scan a list for a nine-byte string ending in `r`". A release may move
it, reorder it, or hoist the constant out of the loop — but if the *behaviour*
is still there, the shape is still there.

When the shape genuinely disappears, the right answer is to change strategy, not
to hunt for a new offset. Two strategies are provided precisely because the same
behaviour can be anchored in two places: inside the callee, or at its call
sites.

### 2. Require uniqueness

Every strategy must return exactly one candidate. Zero means "not here" — one
means "here" — two means "I do not understand this build", and the framework
refuses. Guessing between two candidates is how a patch ends up in the wrong
function.

### 3. Prove the result

After patching, the framework re-runs the same strategy against its own output
and requires `already_applied`. This catches a whole class of mistakes that
signature checks cannot: an edit that was applied at the right offset but does
not mean what you thought.

Then, and only then, behaviour is tested.

## What a strategy must guarantee

1. **Fail closed.** Unrecognised instruction, unexpected register, missing
   constant — raise, do not skip.
2. **Name every byte.** Return the exact words to change, with the original and
   the replacement.
3. **Justify safety.** Say *why* the change is safe in terms the reviewer can
   check. For `call-site-check` that is: the success path reloads the return
   register, so the skipped value is provably unused.
4. **Change as little as possible.** Four bytes is the target; if a strategy
   needs more, the extra bytes need their own justification.

## What acceptance must test

The verdict is behavioural, and it must be *discriminating*: run the same checks
against an unpatched build and confirm they fail. A check suite that passes on
both builds proves nothing.

Two categories of check matter:

- **positive** — the capability you need actually works (a command returns real
  data, an interactive session produces a real answer);
- **negative** — the thing you removed is really gone (no restriction notice
  anywhere in the output).

And a note on modes: verify the path users actually take. If a tool's batch mode
is broken for unrelated reasons, testing batch mode tells you nothing about the
patch. Use a pseudo-terminal to drive the interactive path.

## Anti-patterns

| Anti-pattern | Why it fails |
|---|---|
| Patching by absolute address | Breaks silently on the next build |
| "It starts and prints the right version" | Says nothing about the patched instruction |
| One candidate out of two | You are guessing |
| Verifying only the patched binary | You cannot tell "works" from "was never gated" |
| Reusing a manifest across versions | Fingerprints and offsets are per-build |
