# Contributing

Thanks for wanting to help. The project is small and the rules are short.

## Before you start

- Security issues: **never** a public issue or PR. See [SECURITY.md](SECURITY.md).
- Big features or format changes: open an issue first. The KSV1 byte layout is frozen
  during the beta line; changes there need a design discussion, not a pull request.

## Development

```bash
git clone https://github.com/keelspar/vault
cd vault
cargo test --release
cargo clippy --release -- -D warnings
cargo fmt --check
```

All three must pass before a PR is reviewable. Tests are not optional for anything
touching `rs.rs`, `vault.rs` or the marker layout — a regression there is silent data
loss, not a rendering glitch.

## What a good PR contains

1. A test that fails before your change and passes after it.
2. No new dependency without a reason in the description. Every crate added becomes a
   supply-chain surface and a line in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
3. No `unsafe` unless it is justified in a comment and covered by tests.
4. Commits in the imperative mood: `add streaming seal for files over 4 GiB`.

## Sign-off (DCO)

Every commit must carry a `Signed-off-by` line, certifying you have the right to
submit the code:

```bash
git commit -s -m "fix: reject markers with a zero shard length"
```

This is a Developer Certificate of Origin, not a copyright assignment: **you keep your
copyright**, and your contribution ships under Apache-2.0 like the rest of the project.

## Attribution

By contributing you agree that your contribution may be redistributed under
[Apache-2.0](LICENSE) and that derivative works must keep the [NOTICE](NOTICE) file.
See [TRADEMARK.md](TRADEMARK.md) for name and logo rules.

## Review

One maintainer review is required. We aim for a first response within 5 working days.
If a PR goes quiet for two weeks, ping it — silence is a bug in our process, not a
judgement on your work.
