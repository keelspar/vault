# Trademark and attribution policy

Code is licensed under [Apache-2.0](LICENSE). **Names and logos are not.**
Apache-2.0 §6 grants no trademark rights, which is exactly what keeps the Keelspar
name meaningful: anyone may build on the code, nobody may claim to *be* Keelspar.

## What you may do without asking

- Use, modify, self-host and redistribute the code, including commercially.
- State factually that your product **is built on** or **uses** Keelspar Vault.
- Keep the word "Keelspar" inside a compatibility statement, e.g.
  "Open files sealed by Keelspar Vault".
- Publish benchmarks, articles and tutorials that mention the project by name.

## What requires written permission

- Using "Keelspar" or the logotype in the name of your company, product, package,
  domain, app store listing or social account.
- Any styling that suggests endorsement, partnership or official status.
- Using the logo inside your own logo, or as a visual identifier of your service.

## Attribution requirement

Derivative repositories, forks, packages and products must keep the [NOTICE](NOTICE)
file and credit the origin where users can see it — in the README, the about screen,
the package description or the credits:

```
Based on Keelspar Vault — © Keelspar — https://github.com/keelspar/vault
```

A convenient machine-readable form:

```bibtex
@software{keelspar_vault,
  title  = {Keelspar Vault: self-healing encrypted container (KSV1)},
  author = {{Keelspar}},
  year   = {2026},
  url    = {https://github.com/keelspar/vault}
}
```

Renaming your fork is encouraged when you make substantial changes — that keeps
support requests, security reports and the reputation of the original separate.

## The KSV1 format

The on-disk format is documented publicly in [docs/KSV1-Format.md](docs/KSV1-Format.md).
You may implement readers and writers
of KSV1 independently, in any language, under any license, and call it
"KSV1-compatible". Calling an incompatible container "KSV1" is not allowed.

## Reporting misuse

Write to **mailkeelspar@gmail.com**. We prefer a short conversation over a takedown.
