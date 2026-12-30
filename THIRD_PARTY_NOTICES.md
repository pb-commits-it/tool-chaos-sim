# Third-Party Notices

`tool-chaos-sim` itself is licensed under the MIT License (`LICENSE`).

## Bundled Typography (SIL Open Font License 1.1)

The repository bundles Latin-subsetted WOFF2 fonts in `assets/fonts/` and embeds them inline as
base64 `@font-face` data URIs in the SVG documentation plates (`assets/*.svg`) alongside full
`<metadata id="font-license">` copyright and SIL Open Font License 1.1 notices so every plate
renders offline without external network requests.

### Instrument Serif
- **Files:** `assets/fonts/instrument-serif-latin-400-normal.woff2`
- **License:** SIL Open Font License, Version 1.1 (`assets/fonts/LICENSE-instrument-serif.txt`)
- **Copyright:** Copyright 2022 The Instrument Serif Project Authors (`https://github.com/Instrument/instrument-serif`)
- **Reserved Font Names:** None declared upstream.

### Inter Tight
- **Files:** `assets/fonts/inter-tight-latin-400-normal.woff2`, `assets/fonts/inter-tight-latin-600-normal.woff2`
- **License:** SIL Open Font License, Version 1.1 (`assets/fonts/LICENSE-inter-tight.txt`)
- **Copyright:** Copyright 2022 The Inter Project Authors (`https://github.com/rsms/inter-tight`)
- **Reserved Font Names:** None declared upstream.

### Plate Mono (Modified Version Derived from IBM Plex Mono)
- **Files:** `assets/fonts/plate-mono-latin-400-normal.woff2`, `assets/fonts/plate-mono-latin-600-normal.woff2`
- **License:** SIL Open Font License, Version 1.1 (`assets/fonts/LICENSE-plate-mono.txt`)
- **Upstream Attribution:** Derived from IBM Plex Mono (Copyright 2017 IBM Corp. All rights reserved., upstream Reserved Font Name `"Plex"`).
- **Modification Summary:** Latin-subsetted WOFF2 binary with OpenType `name` table family and PostScript identifiers renamed to `Plate Mono` (`PlateMono-Regular`, `PlateMono-SemiBold`) in accordance with SIL OFL 1.1 Condition 3 so no Reserved Font Name is used by the Modified Version.

## Direct Software Dependencies

- **Rust workspace (`Cargo.toml`, `Cargo.lock`):**
  - `tool-chaos-core` runtime dependencies: `serde` (MIT OR Apache-2.0), `serde_json` (MIT OR Apache-2.0), `sha2` (MIT OR Apache-2.0), `thiserror` (MIT OR Apache-2.0); test dev-dependency: `proptest` (MIT OR Apache-2.0).
  - `tool-chaos-cli`: adds `clap` (MIT OR Apache-2.0).
  - `tool-chaos-py`: adds `pyo3` (MIT OR Apache-2.0).
- **Python package (`pyproject.toml`, `uv.lock`):**
  - Runtime dependencies: none (`dependencies = []`).
  - Local development/test group: `fonttools[woff]` (MIT), `maturin` (MIT OR Apache-2.0), `pytest` (MIT), `ruff` (MIT).
