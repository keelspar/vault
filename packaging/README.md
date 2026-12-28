# Packaging notes

Nothing here is built by `cargo`; these are the files a packager needs so that
the two binaries land in the right places.

| File | Goes to |
|---|---|
| `ksv.desktop` | `/usr/share/applications/ksv.desktop` |
| `ksv.png` (from `ksv export-icon ksv.png`) | `/usr/share/icons/hicolor/32x32/apps/ksv.png` |
| `ksv`, `ksv-gui` | `/usr/bin/` |
| man page (from the release archive) | `/usr/share/man/man1/ksv.1.gz` |

The icon is not committed as a binary: `ksv export-icon` generates it, which
also proves the installed binary works.

## Debian / Ubuntu

```bash
cargo build --release --locked --features gui
install -Dm755 target/release/ksv      "$pkgdir/usr/bin/ksv"
install -Dm755 target/release/ksv-gui  "$pkgdir/usr/bin/ksv-gui"
install -Dm644 packaging/ksv.desktop   "$pkgdir/usr/share/applications/ksv.desktop"
target/release/ksv export-icon /tmp/ksv.png
install -Dm644 /tmp/ksv.png            "$pkgdir/usr/share/icons/hicolor/32x32/apps/ksv.png"
install -Dm644 docs/ksv.1              "$pkgdir/usr/share/man/man1/ksv.1"
```

`ksv-gui` needs `libxkbcommon`, `libwayland-client`, `libx11`, `libxcursor`,
`libxrandr`, `libxi` and an OpenGL driver at run time; the console binary has
no dependencies beyond libc.

## winget / Scoop / Homebrew

The release archive is a plain `tar.gz` (`zip` on Windows) holding one
executable, so a manifest only needs the URL, the SHA-256 from `SHA256SUMS.txt`
and the version:

Every archive holds one top-level directory (`ksv-<version>-<target>/`), which
the manifests below account for.

- winget: `packaging/winget/keelspar.ksv.yaml` — edit `PackageVersion`, `InstallerUrl`, `InstallerSha256` and the path inside `NestedInstallerFiles`.
- Scoop: `packaging/scoop/ksv.json` — `extract_dir` is the directory above.
- Homebrew: `packaging/homebrew/ksv.rb` — two macOS and two Linux bottles, `sha256` each.

Only `x86_64-pc-windows-msvc` is built for Windows, so there is no `arm64`
installer to declare; add one when the target joins the release matrix.

None of these have been submitted to a package index; they are the manifests a
maintainer would submit, kept in the repository so the values do not have to be
retyped.
