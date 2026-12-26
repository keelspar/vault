## What this changes

<!-- One or two sentences. Link the issue: Fixes #123 -->

## Why

<!-- The problem behind the change. If it touches rs.rs, vault.rs or the marker
     layout, explain the failure mode it prevents. -->

## How it was tested

<!-- New test? Existing one? A manual transcript? "cargo test passes" is not enough
     for anything that touches recovery or the byte layout. -->

## Checklist

- [ ] `cargo test --release` passes
- [ ] A test fails before this change and passes after it (for behaviour changes)
- [ ] New dependency? Justified above and added to THIRD-PARTY-NOTICES.md
- [ ] No `unsafe` without a comment explaining why it is sound
- [ ] Commit has a `Signed-off-by` line (`git commit -s`)
- [ ] Public format change? Then it is discussed in an issue first — KSV1 is frozen in beta
