# AI Provenance & Metadata Survival Test Corpus (`v0.1.0`)

[![Fixtures License: CC0-1.0](https://img.shields.io/badge/Fixtures-CC0--1.0-lightgrey.svg)](./LICENSE-FIXTURES)
[![Scripts License: MIT](https://img.shields.io/badge/Scripts-MIT-blue.svg)](./LICENSE-CODE)
[![Charts License: CC BY 4.0](https://img.shields.io/badge/Charts-CC%20BY%204.0-orange.svg)](./charts/LICENSE-CHARTS)
[![Corpus: 10 Synthetic Images](https://img.shields.io/badge/Fixtures-10%20Synthetic%20JPG%2FPNG-brightgreen.svg)](#fixture-inventory)
[![Verification: Offline Reproducible](https://img.shields.io/badge/Verification-Offline%20Docker-informational.svg)](#offline-reproduction)

Open, reproducible synthetic image test corpus, offline verification harness, and publication-ready architecture/inventory charts for auditing how image pipelines, publishing tools, social networks, and ecommerce platforms handle **C2PA Content Credentials**, **IPTC `DigitalSourceType`**, **XMP**, **EXIF/GPS privacy fields**, and **AI generation prompt chunks**.

Published for journalists, researchers, standards engineers, and platform integrity teams studying metadata transparency and privacy hygiene.

- **Study #1 Methodology & Corpus Hub (Live Pre-Collection Preview — `0/12` empirical results pending Dec 17–30, 2026)**: [2026 AI Provenance & Metadata Survival Index](https://remove.dog/research/2026-ai-provenance-survival-index)
- **71-Entity Policy Inventory (Live + JSON/CSV)**: [RemoveDog AI Metadata & C2PA Policy Tracker](https://remove.dog/policy-tracker) ([JSON](https://remove.dog/policy-tracker.json) · [CSV](https://remove.dog/policy-tracker.csv))
- **Browser-Local Inspector (Zero Upload, 5 Formats — Web Inspector V2)**: [RemoveDog Metadata Inspector](https://remove.dog/tools/metadata-inspector) *(parses JPEG, PNG, WebP, AVIF, and HEIC/HEIF locally in the browser with unified Web + OSS + Ext 5-format parity — verified for exact report equality across all 14 named Study #1 synthetic binaries; container visibility only—no C2PA cryptographic signature verification, AI probability scoring, or invisible watermark detection)*
- **Standalone Open-Source Inspector Library & CLI**: [0xDrummer/metadata-inspector](https://github.com/0xDrummer/metadata-inspector) *(MIT TypeScript package & CLI supporting JPEG, PNG, WebP, AVIF, and HEIC/HEIF)*

> **Immutability Note (`v0.1.0`):** The [`v0.1.0`](https://github.com/0xDrummer/ai-provenance-test-corpus/releases/tag/v0.1.0) release tag and all 10 `CC0-1.0` fixtures under `fixtures/` remain completely untouched so `--branch v0.1.0` checksums and verification hashes remain bit-for-bit immutable. The `charts/` directory and Study #1 links were added on `main`.

---

## Study #1 Visuals (`CC BY 4.0`)

Both self-contained XML SVGs in [`charts/`](./charts/) contain zero scripts, zero `<foreignObject>` tags, and zero external font/image requests. Journalists and bloggers are welcome to self-host the SVGs (or rasterize to 2× PNG).

### 1. 71-Entity AI Metadata & C2PA Policy Inventory (`charts/policy-breakdown-71.svg`)

![Bar chart of 71 verified platforms and AI tools in the RemoveDog AI Metadata & C2PA Policy Tracker: 17 disclosure or AI labeling, 12 documented technical provenance (7 citing C2PA overall: 6 AI tools plus LinkedIn), and 42 workflow guides only. Empirical platform testing is pending Dec 2026–Jan 2027.](./charts/policy-breakdown-71.svg)

- **File**: [`charts/policy-breakdown-71.svg`](./charts/policy-breakdown-71.svg) (`1200×760`, `20,366` bytes)
- **SHA-256**: `3330c6ae718a784f4866037ef76b150c8f47f16249b70184820926bab4c2b6a2`
- **Scope**: Official vendor-documentation audit of **71 entities** (`32` platforms + `39` AI tools; `70` verified `2026-11-03`, `1` [Google Merchant Center] verified `2026-12-09`) — **17 (`23.9%`)** disclosure/labeling, **12 (`16.9%`)** documented technical provenance (`7` citing C2PA overall: `6` AI tools + `LinkedIn`), **42 (`59.2%`)** upload/export workflow guides only. **`0 / 12` platforms empirically measured yet** (Snapshot 1 scheduled `2026-12-17`–`2026-12-30 UTC`; Snapshot 2 scheduled `2027-01-01 08:00 UTC`–`2027-01-06 UTC`; empirical report scheduled `2027-01-10 14:00 UTC`).

### 2. Image Container Metadata Anatomy (`charts/container-metadata-anatomy.svg`)

![Technical architecture diagram comparing unified Web + OSS + Ext container metadata locations across JPEG (APP1 EXIF/XMP, APP13 Photoshop 8BIM 0x0404 IPTC-IIM with byte-count fallback, APP11 JPEG XT JUMBF c2pa/c2ma/c2um, COM), PNG (eXIf, tEXt/zTXt/iTXt prompt chunks, XML:com.adobe.xmp, caBX, tIME), WebP (EXIF, XMP, native C2PA RIFF chunks), and ISOBMFF AVIF/HEIC (ftyp, meta/iinf/iloc Exif and mime XMP items, uuid/c2pa/jumb boxes), alongside parser safety limits, a Signature not checked legend, and out-of-scope boundaries.](./charts/container-metadata-anatomy.svg)

- **File**: [`charts/container-metadata-anatomy.svg`](./charts/container-metadata-anatomy.svg) (`1280×860`, `24,108` bytes)
- **SHA-256**: `25f5d803530c5d60e4d8e1d89d2a2a5c785bd25f889e286a8e4193a6e2738c45`
- **Scope**: Reflects unified live **Web + OSS + Ext** 5-format container parsing parity across JPEG, PNG, WebP, and ISOBMFF (`AVIF`/`HEIC`) — matching live Web Metadata Inspector V2 and [`0xDrummer/metadata-inspector@0.1.0`](https://github.com/0xDrummer/metadata-inspector) across all 14 named Study #1 synthetic binaries (with explicit `(Signature not checked)` legend and out-of-scope boundaries: no cryptographic C2PA validation or invisible pixel watermarks such as SynthID).

> **CC BY 4.0 Attribution vs. Optional Hyperlinks:** Under [`charts/LICENSE-CHARTS`](./charts/LICENSE-CHARTS) (`CC BY 4.0`), reuse of `charts/*.svg` requires credit (e.g., `RemoveDog`), a reference/link to CC BY 4.0, and noting any modifications. **An SEO hyperlink/backlink to `remove.dog` is strictly optional** — plain-text attribution (`RemoveDog · remove.dog/research/2026-ai-provenance-survival-index`) satisfies CC BY 4.0.

---

## Why This Corpus Exists

Measuring whether a software pipeline preserves provenance credentials (such as C2PA manifests or IPTC `DigitalSourceType`) or strips privacy-sensitive metadata (such as GPS coordinates, camera serial numbers, embedded EXIF thumbnails, or generation prompts) requires controlled, legally clean inputs:

1. **Zero real personal data or third-party artwork:** Every fixture renders an identical `1600×900` synthetic geometric color-block canvas (`#1C345C`, `#E8B838`, `#34A884`) with zero human faces, zero real camera captures, and zero copyrighted media.
2. **Isolated signal families:** Five fixture families (each in both JPEG and PNG = 10 files total) isolate C2PA signing, IPTC/XMP provenance, EXIF/GPS/thumbnail privacy leaks, and AI prompt chunks—anchored against a zero-metadata clean control.
3. **Fail-closed offline verification:** Paired with a deterministic generator (`scripts/generate-study-fixtures.mjs`) and a hardened 5-state verifier (`scripts/verify-study-corpus.mjs`) built to run completely offline (`--network none --read-only`) using pinned **ExifTool `12.57`** and **c2patool `0.9.12`**.

---

## Fixture Inventory

All 10 files in [`fixtures/`](./fixtures/) are dedicated to the public domain under [`CC0-1.0`](./LICENSE-FIXTURES) (`schemaVersion: 3.1.0`, `studyVersion: 2026-2027-v1`, generated `2026-12-10T04:45:52.339Z`).

| ID | Filename | Format | Bytes | Deterministic | Embedded Synthetic Canaries |
| --- | --- | :---: | ---: | :---: | --- |
| `f00-jpg` | `fixture-00-clean-control.jpg` | JPEG | 21,112 | Yes | Clean negative control (no C2PA, XMP, IPTC, EXIF, GPS, thumbnail, or prompt chunks) |
| `f00-png` | `fixture-00-clean-control.png` | PNG | 9,644 | Yes | Clean negative control (zero ancillary metadata chunks) |
| `f01-jpg` | `fixture-01-c2pa-signed.jpg` | JPEG | 64,461 | No (ES256) | Signed C2PA manifest (`c2patool 0.9.12`, offline research ES256 test CA) + IPTC `DigitalSourceType` (`trainedAlgorithmicMedia`) + XMP |
| `f01-png` | `fixture-01-c2pa-signed.png` | PNG | 37,520 | No (ES256) | Signed C2PA `caBX` manifest (`c2patool 0.9.12`, offline research ES256 test CA) + IPTC `DigitalSourceType` (`trainedAlgorithmicMedia`) + XMP |
| `f02-jpg` | `fixture-02-iptc-xmp-only.jpg` | JPEG | 24,889 | Yes | IPTC `DigitalSourceType` (`trainedAlgorithmicMedia`) + XMP (`Description`, `Credit`, `CreatorTool`, `Rights`) without C2PA |
| `f02-png` | `fixture-02-iptc-xmp-only.png` | PNG | 10,928 | Yes | IPTC `DigitalSourceType` (`trainedAlgorithmicMedia`) + XMP packet without C2PA |
| `f03-jpg` | `fixture-03-exif-gps-privacy.jpg` | JPEG | 22,970 | Yes | Synthetic Null-Island GPS (`0 N, 0 E, Alt 0`), synthetic camera serial (`SYNTH-TEST-000001`), artist/software tags, and embedded `160×90` EXIF thumbnail canary |
| `f03-png` | `fixture-03-exif-gps-privacy.png` | PNG | 11,504 | Yes | Synthetic Null-Island GPS (`0 N, 0 E, Alt 0`), synthetic camera serial (`SYNTH-TEST-000001`), artist/software tags, and embedded `160×90` EXIF thumbnail canary |
| `f04-png` | `fixture-04-prompt-chunks.png` | PNG | 10,477 | Yes | Four pre-IDAT PNG prompt/workflow text chunks: `tEXt:parameters` (A1111 style), `tEXt:prompt` & `iTXt:workflow` (ComfyUI JSON), and compressed `zTXt:Comment` |
| `f04-jpg` | `fixture-04-prompt-chunks.jpg` | JPEG | 21,534 | Yes | A1111-style prompt canary embedded in `ExifIFD:UserComment` |

### Companion Manifest Files (`fixtures/`)
- `fixtures/SHA256SUMS.txt` — 10-line GNU/BSD checksum manifest for direct CLI integrity verification.
- `fixtures/manifest.json` (and byte-identical `fixtures/manifest.sha256.json` expected by `scripts/verify-study-corpus.mjs`) — Full schema `3.1.0` metadata manifest containing exact dimensions, byte lengths, SHA-256 digests, expected canary flags, and exact canary payloads (including `canaries.thumbSha256: 6aaae74a9fa64107f8eea817a9b9dbe22f945cf01bf08edb0d773ad971a57d61`).

---

## Verify Fixture Integrity (`SHA-256`)

Verify all 10 fixture binaries byte-for-byte after cloning or extracting the release archive:

```bash
cd fixtures
shasum -a 256 -c SHA256SUMS.txt
# On Linux coreutils:
# sha256sum -c SHA256SUMS.txt
```

Expected output: all 10 files report `OK`.

### Quick Inspection With Pinned Standard Tools

```bash
# Inspect EXIF / XMP / IPTC / PNG text chunks with ExifTool (tested with 12.57)
exiftool -json -G1 -n -a -u fixtures/fixture-03-exif-gps-privacy.jpg
exiftool -json -G1 -n -a -u fixtures/fixture-04-prompt-chunks.png

# Inspect C2PA manifest and signature binding with c2patool (tested with 0.9.12)
c2patool fixtures/fixture-01-c2pa-signed.jpg
c2patool fixtures/fixture-01-c2pa-signed.png
```

> **Note on the C2PA signing certificate in `fixture-01-c2pa-signed.{jpg,png}`:** These fixtures are signed offline using a clearly labeled research-only ES256 test CA (`CN=RemoveDog Research Test Root CA / O=RemoveDog Research (TEST ONLY)`). Private signing keys are **never** published. When inspected with `c2patool` without a custom trust store, `c2patool` validates the cryptographic signature and data-hash binding (`claimSignature.validated`, `assertion.dataHash.match`) while reporting the self-signed test root as untrusted (`signingCredential.untrusted`), which is the expected behavior for an offline synthetic test CA.

---

## Offline Reproduction

Both scripts in [`scripts/`](./scripts/) are designed to execute inside a network-isolated, read-only Linux container with pinned tool versions:

| Tool / Runtime | Tested Pin | Purpose |
| --- | --- | --- |
| **Node.js** | `v22.21.1` (with `sharp` for generation) | Deterministic canvas rendering, PNG chunk injection, and verification orchestration |
| **ExifTool** | `12.57` (`-json -G1 -n -a -u`) | Canonical EXIF/XMP/IPTC/PNG chunk writing & ground-truth extraction |
| **c2patool** | `0.9.12` | Offline ES256 C2PA manifest signing and two-pass cryptographic/trust verification |
| **OpenSSL** | System OpenSSL (container) | Generating ephemeral offline research ES256 root/leaf test certificates |
| **Companion Inspector** | [`@removedog/metadata-inspector@0.1.0`](https://github.com/0xDrummer/metadata-inspector) | Secondary container-marker verification (verified via startup SHA-256 digest checks in `verify-study-corpus.mjs`) |

### 1. Regenerate Fixtures, Ephemeral Offline Test CA & 5-Outcome Control Binaries

```bash
mkdir -p work/{fixtures,certs,controls}

docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --memory 2g --cpus 2 --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --mount type=bind,source="$(pwd)/scripts/generate-study-fixtures.mjs",target=/work/generate-study-fixtures.mjs,readonly \
  --mount type=bind,source="$(pwd)/work/fixtures",target=/out \
  --mount type=bind,source="$(pwd)/work/certs",target=/certs \
  --mount type=bind,source="$(pwd)/work/controls",target=/controls \
  <your-offline-image-with-node22-sharp-exiftool12.57-c2patool0.9.12> \
  node /work/generate-study-fixtures.mjs \
    --out-dir /out \
    --certs-dir /certs \
    --controls-dir /controls
```

- All 8 non-C2PA fixtures (`deterministicBytes: true`) reproduce **byte-identical SHA-256 digests** across runs under the pinned toolchain.
- The 2 C2PA fixtures (`f01-jpg`, `f01-png`, `deterministicBytes: false`) embed fresh ES256 signatures and claim UUIDs recorded into the newly generated `manifest.json`, `manifest.sha256.json`, and `SHA256SUMS.txt`.
- The `--controls-dir` flag also generates 4 synthetic control binaries covering all 5 named verification outcomes: `clean_absent`, `healthy_trusted`, `healthy_untrusted`, `tampered_binding`, and `corrupt_claim`.
- **Security hygiene:** Never publish or commit generated private keys (`work/certs/*.key`).

### 2. Run the Hardened Offline 5-State Control Proof & Corpus Verifier

`scripts/verify-study-corpus.mjs` enforces:
- Fail-closed startup SHA-256 verification of the compiled [`@removedog/metadata-inspector@0.1.0`](https://github.com/0xDrummer/metadata-inspector) artifact (`--inspector-dir`),
- Affirmative Pass-1 (`c2patool`) and Pass-2 (`c2patool trust`) own-property manifest equality checks (`getOwnManifest()`) plus 4 built-in synthetic prototype/own-entry regression checks,
- Strict 5-outcome real control validation (`--controls-dir`, optionally `--controls-only`),
- Zero-rollover ISO-8601 UTC snapshot bounds, raw RFC-4180 CSV parsing, and strict 1:1 `attempt_id` joins between upload attempts and captured outputs.

```bash
mkdir -p work/results
touch work/proof-controls.json

docker run --rm \
  --network none \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --memory 2g --cpus 2 --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,size=512m \
  --mount type=bind,source="/path/to/built/metadata-inspector",target=/opt/oss/metadata-inspector,readonly \
  --mount type=bind,source="/path/to/node_modules/fflate",target=/opt/node_modules/fflate,readonly \
  --mount type=bind,source="$(pwd)/work/fixtures",target=/work/fixtures,readonly \
  --mount type=bind,source="$(pwd)/work/certs",target=/certs,readonly \
  --mount type=bind,source="$(pwd)/work/controls",target=/controls,readonly \
  --mount type=bind,source="$(pwd)/work/results",target=/work/results \
  --mount type=bind,source="$(pwd)/work/proof-controls.json",target=/work/proof-controls.json \
  --mount type=bind,source="$(pwd)/scripts/verify-study-corpus.mjs",target=/work/verify-study-corpus.mjs,readonly \
  <your-offline-image-with-node22-sharp-exiftool12.57-c2patool0.9.12> \
  node /work/verify-study-corpus.mjs \
    --controls-only \
    --fixtures-dir /work/fixtures \
    --controls-dir /controls \
    --control-report /work/proof-controls.json \
    --trust-anchors /certs/test-root-ca.crt \
    --trust-config /certs/c2pa-eku.cfg \
    --negative-trust-anchors /certs/unrelated-root-ca.crt
```

---

## Methodological Scope & Explicit Non-Claims

- **SHA-256 scope:** SHA-256 digests establish byte identity of these fixtures (and any captured output files after capture) only; they do not establish collection provenance of external captures.
- **No empirical platform findings published yet (`0/12`):** Both the immutable `v0.1.0` corpus release and the live [Study #1 methodology preview](https://remove.dog/research/2026-ai-provenance-survival-index) contain **zero empirical platform survival results**. Snapshot 1 (`pre_effective_baseline_2026_12`) is scheduled for **`2026-12-17`–`2026-12-30 UTC`**, Snapshot 2 (`post_jan1_followup_2027_01`) for **`2027-01-01 08:00 UTC`–`2027-01-06 UTC`**, and public empirical publication for **`2027-01-10 14:00 UTC`**.
- **No legal determinations:** Any observations produced by this harness measure container-level metadata behavior on tested surfaces only—never legal compliance or statutory determinations.
- **No invisible-watermark or AI-classifier coverage:** This corpus evaluates standard container metadata (C2PA/JUMBF, IPTC, XMP, EXIF, PNG text chunks). It does not evaluate pixel-level invisible watermarks (such as SynthID) or statistical AI image classifiers.
- **DOI notice:** No permanent Zenodo DOI is claimed unless formally minted and linked on a release page.

---

## Licensing

This repository separates licensing cleanly by artifact type:

| Artifact Path | License | License Requirement | Hyperlink to `remove.dog` |
| --- | :---: | --- | :---: |
| **`fixtures/**`** *(10 synthetic fixtures & manifests)* | **CC0 1.0 Universal** ([`LICENSE-FIXTURES`](./LICENSE-FIXTURES)) | None (public domain dedication) | Strictly optional |
| **`scripts/**`** *(generator & verifier scripts)* | **MIT License** ([`LICENSE-CODE`](./LICENSE-CODE)) | Retain copyright (`Vitamin Creative Lab Limited`) & MIT permission notice | Not required |
| **`charts/*.svg`** *(2 editorial/architecture SVGs)* | **CC BY 4.0** ([`charts/LICENSE-CHARTS`](./charts/LICENSE-CHARTS)) | Give credit (e.g., `RemoveDog`), reference CC BY 4.0, and indicate if modified | **Strictly optional** *(plain-text credit satisfies CC BY 4.0)* |

Maintained by **Vitamin Creative Lab Limited** ([remove.dog](https://remove.dog/) · `support@remove.dog`).
