# Third-party notices — the desktop window

This file covers the crates that the desktop window (`--features gui`, the `ksv-gui` binary)
links on top of the console build. The console binary's dependencies are listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md); both files ship inside both archives, because
the window is built from the same source and a reader should not have to work out which notice
applies to what.

Versions match `Cargo.lock` at the commit they were generated from, and must be regenerated when
dependencies change. `direct` means declared in `Cargo.toml`; everything else arrives through
the UI stack (`eframe` → `egui`, `winit`, `glow`; `rfd` on Windows and macOS only).

Two deliberate choices are visible in this list. `rfd` — the native file dialog — is not a Linux
dependency here: its Linux backend speaks the desktop portal over D-Bus, and that is a lot of
surface for one button. `accesskit` and its AT-SPI stack *are* included: screen readers matter
more than a shorter list of crates.

| Crate | Version | Role | License |
|---|---|---|---|
| `ab_glyph` | 0.2.33 | transitive | Apache-2.0 |
| `ab_glyph_rasterizer` | 0.1.10 | transitive | Apache-2.0 |
| `accesskit` | 0.21.1 | transitive | MIT OR Apache-2.0 |
| `accesskit_atspi_common` | 0.14.2 | transitive | MIT OR Apache-2.0 |
| `accesskit_consumer` | 0.31.0 | transitive | MIT OR Apache-2.0 |
| `accesskit_macos` | 0.22.2 | transitive | MIT OR Apache-2.0 |
| `accesskit_unix` | 0.17.2 | transitive | MIT OR Apache-2.0 |
| `accesskit_windows` | 0.29.2 | transitive | MIT OR Apache-2.0 |
| `accesskit_winit` | 0.29.2 | transitive | Apache-2.0 |
| `adler2` | 2.0.1 | transitive | 0BSD OR MIT OR Apache-2.0 |
| `ahash` | 0.8.17 | transitive | MIT OR Apache-2.0 |
| `arboard` | 3.7.0 | transitive | MIT OR Apache-2.0 |
| `arrayref` | 0.3.9 | transitive | BSD-2-Clause |
| `arrayvec` | 0.7.9 | transitive | MIT OR Apache-2.0 |
| `as-raw-xcb-connection` | 1.0.1 | transitive | MIT OR Apache-2.0 |
| `async-broadcast` | 0.7.2 | transitive | MIT OR Apache-2.0 |
| `async-channel` | 2.5.0 | transitive | Apache-2.0 OR MIT |
| `async-executor` | 1.14.1 | transitive | Apache-2.0 OR MIT |
| `async-io` | 2.7.0 | transitive | Apache-2.0 OR MIT |
| `async-lock` | 3.5.0 | transitive | Apache-2.0 OR MIT |
| `async-process` | 2.6.0 | transitive | Apache-2.0 OR MIT |
| `async-recursion` | 1.2.0 | transitive | MIT OR Apache-2.0 |
| `async-signal` | 0.2.15 | transitive | Apache-2.0 OR MIT |
| `async-task` | 4.8.0 | transitive | Apache-2.0 OR MIT |
| `async-trait` | 0.1.95 | transitive | MIT OR Apache-2.0 |
| `atomic-waker` | 1.1.2 | transitive | Apache-2.0 OR MIT |
| `atspi` | 0.25.0 | transitive | Apache-2.0 OR MIT |
| `atspi-common` | 0.9.0 | transitive | Apache-2.0 OR MIT |
| `atspi-connection` | 0.9.0 | transitive | Apache-2.0 OR MIT |
| `atspi-proxies` | 0.9.0 | transitive | Apache-2.0 OR MIT |
| `autocfg` | 1.5.2 | transitive | Apache-2.0 OR MIT |
| `bitflags` | 1.3.2 | transitive | MIT/Apache-2.0 |
| `bitflags` | 2.13.2 | transitive | MIT OR Apache-2.0 |
| `block2` | 0.5.1 | transitive | MIT |
| `block2` | 0.6.2 | transitive | MIT |
| `blocking` | 1.7.0 | transitive | Apache-2.0 OR MIT |
| `bytemuck` | 1.25.2 | transitive | Zlib OR Apache-2.0 OR MIT |
| `bytemuck_derive` | 1.12.1 | transitive | Zlib OR Apache-2.0 OR MIT |
| `byteorder-lite` | 0.1.0 | transitive | Unlicense OR MIT |
| `calloop` | 0.13.0 | transitive | MIT |
| `calloop` | 0.14.5 | transitive | MIT |
| `calloop-wayland-source` | 0.3.0 | transitive | MIT |
| `calloop-wayland-source` | 0.4.2 | transitive | MIT |
| `cc` | 1.16.0 | transitive | MIT OR Apache-2.0 |
| `cfg_aliases` | 0.2.2 | transitive | MIT |
| `cgl` | 0.3.2 | transitive | MIT / Apache-2.0 |
| `clipboard-win` | 5.5.1 | transitive | BSL-1.0 |
| `concurrent-queue` | 2.5.0 | transitive | Apache-2.0 OR MIT |
| `core-foundation` | 0.9.4 | transitive | MIT OR Apache-2.0 |
| `core-foundation-sys` | 0.8.7 | transitive | MIT OR Apache-2.0 |
| `core-graphics` | 0.23.2 | transitive | MIT OR Apache-2.0 |
| `core-graphics-types` | 0.1.3 | transitive | MIT OR Apache-2.0 |
| `crossbeam-utils` | 0.8.23 | transitive | MIT OR Apache-2.0 |
| `cursor-icon` | 1.2.0 | transitive | MIT OR Apache-2.0 OR Zlib |
| `dispatch` | 0.2.0 | transitive | MIT |
| `dispatch2` | 0.3.1 | transitive | Zlib OR Apache-2.0 OR MIT |
| `displaydoc` | 0.2.7 | transitive | MIT OR Apache-2.0 |
| `dlib` | 0.5.3 | transitive | MIT |
| `document-features` | 0.2.12 | transitive | MIT OR Apache-2.0 |
| `downcast-rs` | 1.2.1 | transitive | MIT/Apache-2.0 |
| `dpi` | 0.1.2 | transitive | Apache-2.0 AND MIT |
| `ecolor` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `eframe` | 0.33.3 | direct | MIT OR Apache-2.0 |
| `egui` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `egui-winit` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `egui_glow` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `emath` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `endi` | 1.1.1 | transitive | MIT |
| `enumflags2` | 0.7.12 | transitive | MIT OR Apache-2.0 |
| `enumflags2_derive` | 0.7.12 | transitive | MIT OR Apache-2.0 |
| `epaint` | 0.33.3 | transitive | MIT OR Apache-2.0 |
| `epaint_default_fonts` | 0.33.3 | transitive | (MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0 |
| `equivalent` | 1.0.3 | transitive | Apache-2.0 OR MIT |
| `errno` | 0.3.15 | transitive | MIT OR Apache-2.0 |
| `error-code` | 3.4.1 | transitive | BSL-1.0 |
| `event-listener` | 5.4.2 | transitive | Apache-2.0 OR MIT |
| `event-listener-strategy` | 0.5.4 | transitive | Apache-2.0 OR MIT |
| `fastrand` | 2.5.0 | transitive | Apache-2.0 OR MIT |
| `fax` | 0.2.7 | transitive | MIT |
| `fdeflate` | 0.3.7 | transitive | MIT OR Apache-2.0 |
| `find-msvc-tools` | 0.1.18 | transitive | MIT OR Apache-2.0 |
| `flate2` | 1.2.0 | transitive | MIT OR Apache-2.0 |
| `foldhash` | 0.1.5 | transitive | Zlib |
| `foreign-types` | 0.5.0 | transitive | MIT/Apache-2.0 |
| `foreign-types-macros` | 0.2.4 | transitive | MIT/Apache-2.0 |
| `foreign-types-shared` | 0.3.1 | transitive | MIT/Apache-2.0 |
| `form_urlencoded` | 1.2.3 | transitive | MIT OR Apache-2.0 |
| `futures-core` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `futures-io` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `futures-lite` | 2.7.0 | transitive | Apache-2.0 OR MIT |
| `futures-macro` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `futures-task` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `futures-util` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `gethostname` | 1.1.0 | transitive | Apache-2.0 |
| `getrandom` | 0.4.4 | transitive | MIT OR Apache-2.0 |
| `gl_generator` | 0.14.0 | transitive | Apache-2.0 |
| `glow` | 0.16.0 | transitive | MIT OR Apache-2.0 OR Zlib |
| `glutin` | 0.32.3 | transitive | Apache-2.0 |
| `glutin-winit` | 0.5.0 | transitive | MIT |
| `glutin_egl_sys` | 0.7.1 | transitive | Apache-2.0 |
| `glutin_glx_sys` | 0.6.1 | transitive | Apache-2.0 |
| `glutin_wgl_sys` | 0.6.1 | transitive | Apache-2.0 |
| `half` | 2.7.1 | transitive | MIT OR Apache-2.0 |
| `hashbrown` | 0.15.5 | transitive | MIT OR Apache-2.0 |
| `hashbrown` | 0.17.2 | transitive | MIT OR Apache-2.0 |
| `hex` | 0.4.3 | transitive | MIT OR Apache-2.0 |
| `icu_collections` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_locale_core` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_normalizer` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_normalizer_data` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_properties` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_properties_data` | 2.4.0 | transitive | Unicode-3.0 |
| `icu_provider` | 2.4.0 | transitive | Unicode-3.0 |
| `idna` | 1.1.0 | transitive | MIT OR Apache-2.0 |
| `idna_adapter` | 1.2.2 | transitive | Apache-2.0 OR MIT |
| `image` | 0.25.10 | transitive | MIT OR Apache-2.0 |
| `indexmap` | 2.15.0 | transitive | Apache-2.0 OR MIT |
| `khronos_api` | 3.1.0 | transitive | Apache-2.0 |
| `libloading` | 0.8.9 | transitive | ISC |
| `linux-raw-sys` | 0.12.1 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `linux-raw-sys` | 0.4.15 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `litemap` | 0.8.3 | transitive | Unicode-3.0 |
| `litrs` | 1.1.0 | transitive | MIT OR Apache-2.0 |
| `lock_api` | 0.4.14 | transitive | MIT OR Apache-2.0 |
| `log` | 0.4.35 | transitive | MIT OR Apache-2.0 |
| `memmap2` | 0.9.12 | transitive | MIT OR Apache-2.0 |
| `memoffset` | 0.9.1 | transitive | MIT |
| `miniz_oxide` | 0.8.9 | transitive | MIT OR Zlib OR Apache-2.0 |
| `miniz_oxide` | 0.9.1 | transitive | MIT OR Zlib OR Apache-2.0 |
| `moxcms` | 0.8.2 | transitive | BSD-3-Clause OR Apache-2.0 |
| `nohash-hasher` | 0.2.0 | transitive | Apache-2.0 OR MIT |
| `num-traits` | 0.2.19 | transitive | MIT OR Apache-2.0 |
| `objc-sys` | 0.3.5 | transitive | MIT |
| `objc2` | 0.5.3 | transitive | MIT |
| `objc2` | 0.6.5 | transitive | MIT |
| `objc2-app-kit` | 0.2.2 | transitive | MIT |
| `objc2-app-kit` | 0.3.2 | transitive | Zlib OR Apache-2.0 OR MIT |
| `objc2-core-foundation` | 0.3.2 | transitive | Zlib OR Apache-2.0 OR MIT |
| `objc2-core-graphics` | 0.3.2 | transitive | Zlib OR Apache-2.0 OR MIT |
| `objc2-encode` | 4.1.0 | transitive | MIT |
| `objc2-foundation` | 0.2.2 | transitive | MIT |
| `objc2-foundation` | 0.3.2 | transitive | MIT |
| `once_cell` | 1.21.4 | transitive | MIT OR Apache-2.0 |
| `ordered-stream` | 0.2.1 | transitive | MIT OR Apache-2.0 |
| `owned_ttf_parser` | 0.25.3 | transitive | Apache-2.0 |
| `parking` | 2.2.1 | transitive | Apache-2.0 OR MIT |
| `parking_lot` | 0.12.5 | transitive | MIT OR Apache-2.0 |
| `parking_lot_core` | 0.9.12 | transitive | MIT OR Apache-2.0 |
| `percent-encoding` | 2.3.2 | transitive | MIT OR Apache-2.0 |
| `pin-project-lite` | 0.2.19 | transitive | Apache-2.0 OR MIT |
| `piper` | 0.2.5 | transitive | MIT OR Apache-2.0 |
| `pkg-config` | 0.3.34 | transitive | MIT OR Apache-2.0 |
| `png` | 0.18.1 | transitive | MIT OR Apache-2.0 |
| `polling` | 3.12.0 | transitive | Apache-2.0 OR MIT |
| `potential_utf` | 0.1.6 | transitive | Unicode-3.0 |
| `proc-macro-crate` | 3.5.0 | transitive | MIT OR Apache-2.0 |
| `profiling` | 1.0.18 | transitive | MIT OR Apache-2.0 |
| `pxfm` | 0.2.4 | transitive | BSD-3-Clause OR Apache-2.0 |
| `quick-error` | 2.0.1 | transitive | MIT/Apache-2.0 |
| `quick-xml` | 0.41.0 | transitive | MIT |
| `raw-window-handle` | 0.6.2 | transitive | MIT OR Apache-2.0 OR Zlib |
| `rfd` | 0.16.1 | direct | MIT |
| `rustix` | 0.38.44 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `rustix` | 1.1.7 | transitive | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT |
| `scoped-tls` | 1.0.1 | transitive | MIT/Apache-2.0 |
| `scopeguard` | 1.2.0 | transitive | MIT OR Apache-2.0 |
| `sctk-adwaita` | 0.10.1 | transitive | MIT |
| `serde` | 1.0.230 | transitive | MIT OR Apache-2.0 |
| `serde_derive` | 1.0.230 | transitive | MIT OR Apache-2.0 |
| `serde_repr` | 0.1.21 | transitive | MIT OR Apache-2.0 |
| `shlex` | 2.0.1 | transitive | MIT OR Apache-2.0 |
| `signal-hook-registry` | 1.4.9 | transitive | MIT OR Apache-2.0 |
| `simd-adler32` | 0.3.10 | transitive | MIT |
| `slab` | 0.4.12 | transitive | MIT |
| `smallvec` | 1.16.7 | transitive | MIT OR Apache-2.0 |
| `smithay-client-toolkit` | 0.19.2 | transitive | MIT |
| `smithay-client-toolkit` | 0.20.0 | transitive | MIT |
| `smithay-clipboard` | 0.7.3 | transitive | MIT |
| `smol_str` | 0.2.2 | transitive | MIT OR Apache-2.0 |
| `stable_deref_trait` | 1.2.1 | transitive | MIT OR Apache-2.0 |
| `static_assertions` | 1.1.0 | transitive | MIT OR Apache-2.0 |
| `strict-num` | 0.1.1 | transitive | MIT |
| `syn` | 3.0.11 | transitive | MIT OR Apache-2.0 |
| `synstructure` | 0.14.0 | transitive | MIT |
| `thiserror` | 1.0.69 | transitive | MIT OR Apache-2.0 |
| `thiserror` | 2.0.24 | transitive | MIT OR Apache-2.0 |
| `thiserror-impl` | 1.0.69 | transitive | MIT OR Apache-2.0 |
| `thiserror-impl` | 2.0.24 | transitive | MIT OR Apache-2.0 |
| `tiff` | 0.11.3 | transitive | MIT |
| `tiny-skia` | 0.11.4 | transitive | BSD-3-Clause |
| `tiny-skia-path` | 0.11.4 | transitive | BSD-3-Clause |
| `tinystr` | 0.8.5 | transitive | Unicode-3.0 |
| `toml_datetime` | 1.1.3+spec-1.1.0 | transitive | MIT OR Apache-2.0 |
| `toml_edit` | 0.25.22+spec-1.1.0 | transitive | MIT OR Apache-2.0 |
| `toml_parser` | 1.1.7+spec-1.1.0 | transitive | MIT OR Apache-2.0 |
| `tracing` | 0.1.45 | transitive | MIT |
| `tracing-attributes` | 0.1.32 | transitive | MIT |
| `tracing-core` | 0.1.37 | transitive | MIT |
| `ttf-parser` | 0.25.1 | transitive | MIT OR Apache-2.0 |
| `unicode-segmentation` | 1.14.0 | transitive | MIT OR Apache-2.0 |
| `url` | 2.5.9 | transitive | MIT OR Apache-2.0 |
| `utf8_iter` | 1.1.0 | transitive | Apache-2.0 OR MIT |
| `utf_types` | 1.0.0 | transitive | Apache-2.0 OR MIT |
| `uuid` | 1.26.1 | transitive | Apache-2.0 OR MIT |
| `wayland-backend` | 0.3.17 | transitive | MIT |
| `wayland-client` | 0.31.15 | transitive | MIT |
| `wayland-csd-frame` | 0.3.0 | transitive | MIT |
| `wayland-cursor` | 0.31.14 | transitive | MIT |
| `wayland-protocols` | 0.32.13 | transitive | MIT |
| `wayland-protocols-experimental` | 20250721.0.1 | transitive | MIT |
| `wayland-protocols-misc` | 0.3.12 | transitive | MIT |
| `wayland-protocols-plasma` | 0.3.12 | transitive | MIT |
| `wayland-protocols-wlr` | 0.3.12 | transitive | MIT |
| `wayland-scanner` | 0.31.11 | transitive | MIT |
| `wayland-sys` | 0.31.11 | transitive | MIT |
| `web-time` | 1.1.0 | transitive | MIT OR Apache-2.0 |
| `webbrowser` | 1.2.9 | transitive | MIT OR Apache-2.0 |
| `weezl` | 0.1.12 | transitive | MIT OR Apache-2.0 |
| `windows` | 0.61.3 | transitive | MIT OR Apache-2.0 |
| `windows-collections` | 0.2.0 | transitive | MIT OR Apache-2.0 |
| `windows-core` | 0.61.2 | transitive | MIT OR Apache-2.0 |
| `windows-future` | 0.2.1 | transitive | MIT OR Apache-2.0 |
| `windows-implement` | 0.60.2 | transitive | MIT OR Apache-2.0 |
| `windows-interface` | 0.59.3 | transitive | MIT OR Apache-2.0 |
| `windows-link` | 0.1.3 | transitive | MIT OR Apache-2.0 |
| `windows-link` | 0.2.1 | transitive | MIT OR Apache-2.0 |
| `windows-numerics` | 0.2.0 | transitive | MIT OR Apache-2.0 |
| `windows-result` | 0.3.4 | transitive | MIT OR Apache-2.0 |
| `windows-strings` | 0.4.2 | transitive | MIT OR Apache-2.0 |
| `windows-sys` | 0.52.0 | transitive | MIT OR Apache-2.0 |
| `windows-sys` | 0.60.2 | transitive | MIT OR Apache-2.0 |
| `windows-sys` | 0.61.2 | transitive | MIT OR Apache-2.0 |
| `windows-targets` | 0.52.6 | transitive | MIT OR Apache-2.0 |
| `windows-targets` | 0.53.5 | transitive | MIT OR Apache-2.0 |
| `windows-threading` | 0.1.0 | transitive | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.52.6 | transitive | MIT OR Apache-2.0 |
| `windows_x86_64_msvc` | 0.53.1 | transitive | MIT OR Apache-2.0 |
| `winit` | 0.30.13 | transitive | Apache-2.0 |
| `winnow` | 1.0.5 | transitive | MIT |
| `writeable` | 0.6.4 | transitive | Unicode-3.0 |
| `x11-dl` | 2.21.0 | transitive | MIT |
| `x11rb` | 0.13.2 | transitive | MIT OR Apache-2.0 |
| `x11rb-protocol` | 0.13.2 | transitive | MIT OR Apache-2.0 |
| `xcursor` | 0.3.12 | transitive | MIT |
| `xkbcommon-dl` | 0.4.2 | transitive | MIT |
| `xkeysym` | 0.2.1 | transitive | MIT OR Apache-2.0 OR Zlib |
| `xml-rs` | 0.8.29 | transitive | MIT |
| `yoke` | 0.8.4 | transitive | Unicode-3.0 |
| `yoke-derive` | 0.8.4 | transitive | Unicode-3.0 |
| `zbus` | 5.19.0 | transitive | MIT |
| `zbus-lockstep` | 0.5.2 | transitive | MIT |
| `zbus-lockstep-macros` | 0.5.2 | transitive | MIT |
| `zbus_macros` | 5.19.0 | transitive | MIT |
| `zbus_names` | 4.3.5 | transitive | MIT |
| `zbus_xml` | 5.2.1 | transitive | MIT |
| `zcheapstr` | 1.4.0 | transitive | MIT |
| `zerocopy-derive` | 0.8.66 | transitive | BSD-2-Clause OR Apache-2.0 OR MIT |
| `zerofrom` | 0.1.8 | transitive | Unicode-3.0 |
| `zerofrom-derive` | 0.1.8 | transitive | Unicode-3.0 |
| `zerotrie` | 0.2.5 | transitive | Unicode-3.0 |
| `zerovec` | 0.11.9 | transitive | Unicode-3.0 |
| `zerovec-derive` | 0.11.7 | transitive | Unicode-3.0 |
| `zune-core` | 0.5.6 | transitive | MIT OR Apache-2.0 OR Zlib |
| `zune-jpeg` | 0.5.19 | transitive | MIT OR Apache-2.0 OR Zlib |
| `zvariant` | 5.15.1 | transitive | MIT |
| `zvariant_derive` | 5.15.1 | transitive | MIT |
| `zvariant_utils` | 4.2.0 | transitive | MIT |
