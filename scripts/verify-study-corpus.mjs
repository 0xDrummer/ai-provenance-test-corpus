// RemoveDog Study #1 — Hardened Offline 5-State Verifier (Rev 3.2)
// Materialized faithfully from docs/seo-hq/PR-STUDY-1-EXECUTION-KIT.md (96/100 PASS).
// Executed offline inside removedog-processor:dev (--network none --read-only).
// Enforces: runtime Part B V4 inspector SHA-256 verification, affirmative Pass-1 active_manifest === Pass-2 equality
// with own-property getOwnManifest() checks, strict 1:1 attempt_id 5-tuple + outcome join validation,
// fail-closed 5 real controls + 4 synthetic own-entry regressions, zero-rollover UTC bounds, and raw RFC-4180 CSV parsing.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { basename, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

// Authoritative snapshot locks matching docs/seo-hq/LEDGER-AND-CALENDAR.md v2.0 verbatim
export const SNAPSHOT_BOUNDS = {
  pre_effective_baseline_2026_12: {
    minUtc: "2026-12-17T00:00:00Z",
    maxUtc: "2026-12-30T23:59:59Z"
  },
  post_jan1_followup_2027_01: {
    minUtc: "2027-01-01T08:00:00Z", // 2027-01-01 00:00:00 PST
    maxUtc: "2027-01-06T23:59:59Z"  // W4 lock close
  }
};

// Cleared Part B V4 (96/100 PASS) oss/metadata-inspector@0.1.0 runtime SHA-256 manifest
// Enforced BEFORE running controls or writing any clearance label (fails non-zero on stale/tampered binary)
export const CLEARED_INSPECTOR_ARTIFACT = {
  clearanceLabel: "oss/metadata-inspector@0.1.0 (Part B V4 96/100 PASS, 43,354 packed bytes)",
  name: "@removedog/metadata-inspector",
  version: "0.1.0",
  files: {
    "package.json": "3decac146cfa975121f0969afa5c2d9660e98eb79ec15b7e559d7e7b0ea815a6",
    "dist/cli.js": "926f48085374ac40338123bf2b569cdeaa83dc9d9d6093233186a4a0f4317555",
    "dist/index.js": "60bba81bf4c478ae98471886c775f306177a02cac1587303897310055075bc27",
    "dist/inspect.js": "d1f4a9345973d5e2c65271eb8dda4727c32e0b33ec88372cb0dae136b3479a3d",
    "dist/isobmff.js": "14a263a3ef3cc923263d01d4ab48c63934cd88563c1348eac5e817cfbf0cc484",
    "dist/jumbf.js": "00be01d140f2d2ee50d034ece0ec46db144e1aae000a13cf5eaf6cc04a5772d7",
    "dist/node.js": "ca8d832f5a3123e988078ff18775a7f37d74a99e6a46b963ea85182d4bb9165d",
    "dist/tiff.js": "c0b8624821e1577690dd0e0e6bd344ed214c45a4c0c61044c220e29c54e05625",
    "dist/types.js": "01ae2a5b120382f9a648ced7ee8507493a134f216d100fc61600c6c9738235d2",
    "dist/utils.js": "d4e4dc8dd6cdc4fb036b82a5f0045feca3289d18ef8e966460a91a031d11b17e",
    "dist/xmp-iptc.js": "5b8731fe2bee853ed4635442ce8a3e9780ae843128c090045fc1674b0309a5ee"
  }
};

export const ALLOWED_CAPTURE_OUTCOMES = new Set(["captured_with_output"]);

export const REQUIRED_FIXTURE_IDS = [
  "f00-jpg", "f00-png",
  "f01-jpg", "f01-png",
  "f02-jpg", "f02-png",
  "f03-jpg", "f03-png",
  "f04-png", "f04-jpg"
];

export const REQUIRED_CONTROL_OUTCOMES = [
  "clean_absent",
  "healthy_trusted",
  "healthy_untrusted",
  "tampered_binding",
  "corrupt_claim"
];

export const KNOWN_PASS_CODES = new Set([
  "claimSignature.validated",
  "claimSignature.insideValidity",
  "assertion.hashedURI.match",
  "assertion.dataHash.match",
  "assertion.bmffHash.match",
  "assertion.boxesHash.match",
  "signingCredential.trusted",
  "signingCredential.ocsp.notRevoked",
  "timeStamp.validated",
  "timeStamp.trusted"
]);

export const DATA_HASH_BINDING_FAILURE_CODES = new Set([
  "assertion.dataHash.mismatch",
  "assertion.bmffHash.mismatch",
  "assertion.boxesHash.mismatch",
  "assertion.hashedURI.mismatch",
  "assertion.hardBindings.missing",
  "assertion.dataHash.malformed"
]);

export const TRUST_FAILURE_CODES = new Set([
  "signingCredential.untrusted",
  "signingCredential.expired",
  "signingCredential.revoked",
  "signingCredential.ocsp.revoked",
  "signingCredential.invalid",
  "signingCredential.notValid",
  "signingCredential.chain",
  "timeStamp.untrusted",
  "timeStamp.outsideValidity",
  "timeStamp.malformed"
]);

const SUPPORTED_IMAGE_FILE_TYPES = new Set(["JPEG", "PNG", "WEBP", "AVIF", "HEIC", "HEIF"]);
const ISO_UTC_PARTS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/;

const TOP_12_PLATFORMS = [
  { slug: "linkedin", category: "social", policyClass: "provenance", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "instagram", category: "social", policyClass: "labeling", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "threads", category: "social", policyClass: "labeling", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "x", category: "social", policyClass: "disclosure", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "pinterest", category: "social", policyClass: "labeling", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "tiktok", category: "social", policyClass: "labeling", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "reddit", category: "social", policyClass: "workflow", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-social.md (checked 2026-11-03)" },
  { slug: "shopify", category: "commerce", policyClass: "workflow", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-commerce.md (checked 2026-11-03)" },
  { slug: "ebay", category: "commerce", policyClass: "workflow", defaultUntested: "eligible_not_yet_tested", policyRef: "docs/research-commerce.md (checked 2026-11-03)" },
  { slug: "etsy", category: "commerce", policyClass: "disclosure", defaultUntested: "excluded_kyc_or_fee_gate", policyRef: "docs/research-commerce.md (checked 2026-11-03)" },
  { slug: "amazon", category: "commerce", policyClass: "disclosure", defaultUntested: "excluded_kyc_or_fee_gate", policyRef: "docs/research-commerce.md (checked 2026-11-03)" },
  { slug: "google-merchant-center", category: "commerce", policyClass: "disclosure", defaultUntested: "excluded_kyc_or_fee_gate", policyRef: "docs/research-commerce.md (checked 2026-11-03)" }
];

const sha256Buf = (buf) => createHash("sha256").update(buf).digest("hex");
const sha256File = (p) => sha256Buf(readFileSync(p));
const normalizeLf = (s) => String(s ?? "").replace(/\r\n/g, "\n");
const csvCell = (v) => {
  const s = v === null || v === undefined ? "" : String(v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

/**
 * Strict ISO-8601 UTC timestamp parser with zero calendar rollover.
 * Explicitly rejects nonexistent dates like "2027-02-30T12:00:00Z" or non-Z offsets.
 */
export function parseStrictIsoUtc(ts) {
  if (typeof ts !== "string") return null;
  const m = ISO_UTC_PARTS_RE.exec(ts.trim());
  if (!m) return null;
  const year = Number(m[1]), month = Number(m[2]), day = Number(m[3]);
  const hour = Number(m[4]), minute = Number(m[5]), second = Number(m[6]);
  const ms = m[7] ? Number(m[7].padEnd(3, "0")) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) return null;
  const epochMs = Date.UTC(year, month - 1, day, hour, minute, second, ms);
  const d = new Date(epochMs);
  if (
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() + 1 !== month ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second ||
    d.getUTCMilliseconds() !== ms
  ) {
    return null;
  }
  return epochMs;
}

/**
 * Verifies the mounted oss/metadata-inspector directory against the exact cleared Part B V4 SHA-256 manifest
 * BEFORE executing controls or emitting any clearance label. Throws (fail-closed) on any missing or mismatched file.
 */
export function verifyClearedInspectorArtifact(inspectorDir) {
  if (!inspectorDir || !existsSync(inspectorDir) || !statSync(inspectorDir).isDirectory()) {
    throw new Error(`Cleared inspector directory does not exist: ${inspectorDir || "(empty)"}`);
  }
  const pkgPath = join(inspectorDir, "package.json");
  if (!existsSync(pkgPath)) throw new Error(`Missing inspector package.json at ${pkgPath}`);
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  if (pkg.name !== CLEARED_INSPECTOR_ARTIFACT.name || pkg.version !== CLEARED_INSPECTOR_ARTIFACT.version) {
    throw new Error(`Inspector package identity mismatch: got ${pkg.name}@${pkg.version}, expected ${CLEARED_INSPECTOR_ARTIFACT.name}@${CLEARED_INSPECTOR_ARTIFACT.version}`);
  }
  const distDir = join(inspectorDir, "dist");
  if (!existsSync(distDir) || !statSync(distDir).isDirectory()) {
    throw new Error(`Cleared inspector artifact missing dist/ directory: ${distDir}`);
  }
  const expectedDistJs = Object.keys(CLEARED_INSPECTOR_ARTIFACT.files)
    .filter((p) => p.startsWith("dist/") && p.endsWith(".js"))
    .map((p) => p.slice("dist/".length))
    .sort();
  const actualDistJs = readdirSync(distDir).filter((f) => f.endsWith(".js")).sort();
  if (JSON.stringify(actualDistJs) !== JSON.stringify(expectedDistJs)) {
    throw new Error(`Cleared inspector dist/*.js inventory mismatch: actual=[${actualDistJs.join(",")}] expected=[${expectedDistJs.join(",")}]`);
  }
  const verifiedDigests = {};
  for (const [relPath, expectedSha256] of Object.entries(CLEARED_INSPECTOR_ARTIFACT.files)) {
    const absPath = join(inspectorDir, relPath);
    if (!existsSync(absPath)) {
      throw new Error(`Cleared inspector artifact missing required file: ${relPath}`);
    }
    const actualSha256 = sha256File(absPath);
    if (actualSha256 !== expectedSha256) {
      throw new Error(`Cleared inspector artifact SHA-256 mismatch for ${relPath}: actual=${actualSha256} expected=${expectedSha256} (refusing to run or emit Part B V4 clearance label)`);
    }
    verifiedDigests[relPath] = actualSha256;
  }
  return {
    clearanceLabel: CLEARED_INSPECTOR_ARTIFACT.clearanceLabel,
    version: `${pkg.name}@${pkg.version}`,
    verifiedFileCount: Object.keys(verifiedDigests).length,
    digests: verifiedDigests
  };
}

/**
 * RFC-4180 compliant quoted-field CSV parser (Section 2): preserves raw field whitespace, commas, newlines, and escaped "".
 * Do NOT trim parsed field values here — apply field-specific trimming only to structured ID/date/enum columns at schema parse time.
 */
export function parseRfc4180Csv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inQuotes) {
      if (ch === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') { inQuotes = true; }
      else if (ch === ",") { row.push(field); field = ""; }
      else if (ch === "\r") {
        if (text[i + 1] === "\n") i++;
        row.push(field); field = "";
        if (row.some((c) => c !== "")) rows.push(row);
        row = [];
      } else if (ch === "\n") {
        row.push(field); field = "";
        if (row.some((c) => c !== "")) rows.push(row);
        row = [];
      } else {
        field += ch;
      }
    }
  }
  if (inQuotes) throw new Error("Malformed RFC-4180 CSV: unterminated quoted field");
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((c) => c !== "")) rows.push(row);
  }
  if (rows.length < 2) return [];
  const headers = rows[0].map((h, idx) => (idx === 0 ? h.replace(/^\uFEFF/, "") : h).trim());
  return rows.slice(1).map((cols) => {
    const obj = {};
    headers.forEach((h, idx) => { obj[h] = cols[idx] ?? ""; });
    return obj;
  });
}

/**
 * Enforces exact 10-fixture manifest membership, uniqueness, cardinality === 10, and exact canary contract.
 */
export function validateManifestStructure(manifest) {
  if (!manifest || !Array.isArray(manifest.fixtures)) throw new Error("Manifest missing fixtures array");
  if (manifest.fixtures.length !== REQUIRED_FIXTURE_IDS.length) {
    throw new Error(`Manifest cardinality mismatch: expected exactly ${REQUIRED_FIXTURE_IDS.length} fixtures, got ${manifest.fixtures.length}`);
  }
  const seenIds = new Set();
  const seenFiles = new Set();
  for (const fx of manifest.fixtures) {
    if (!fx.id || !fx.file) throw new Error("Fixture entry missing id or file");
    if (seenIds.has(fx.id)) throw new Error(`Duplicate fixture id in manifest: ${fx.id}`);
    if (seenFiles.has(fx.file)) throw new Error(`Duplicate fixture file in manifest: ${fx.file}`);
    seenIds.add(fx.id);
    seenFiles.add(fx.file);
  }
  for (const reqId of REQUIRED_FIXTURE_IDS) {
    if (!seenIds.has(reqId)) throw new Error(`Manifest missing required fixture id: ${reqId}`);
  }
  if (!manifest.canaries || !manifest.canaries.thumbSha256 || !manifest.canaries.a1111Params) {
    throw new Error("Manifest missing exact fixture-defined canaries block");
  }
}

/**
 * Own-property manifest resolver: prevents inherited Object.prototype lookups
 * (e.g., active_manifest = "__proto__", "constructor", or "toString" on manifests = {})
 * from masquerading as an affirmative manifest entry.
 */
export function getOwnManifest(manifests, activeId) {
  if (!manifests || typeof manifests !== "object" || Array.isArray(manifests)) return null;
  if (typeof activeId !== "string" || activeId.trim().length === 0) return null;
  if (!Object.prototype.hasOwnProperty.call(manifests, activeId)) return null;
  const entry = manifests[activeId];
  return entry && typeof entry === "object" && !Array.isArray(entry) ? entry : null;
}

const hasOwn = (obj, key) => Boolean(obj && typeof obj === "object" && Object.prototype.hasOwnProperty.call(obj, key));

/**
 * Pure per-code C2PA classifier (Pass 1 raw + Pass 2 trust).
 * Guarantee: cryptographic_signature_status NEVER returns "valid" and trust_anchor_status
 * NEVER returns "trusted" unless Pass 1 AND Pass 2 both resolve own manifest entries via
 * getOwnManifest() (Object.prototype.hasOwnProperty.call), pass1Active === pass2Active,
 * Pass 2 carries own positive signature_info evidence (empty {} returns "unknown"),
 * AND Pass 2 contains ZERO failure codes.
 */
export function classifyC2paPasses({ pass1, pass2, trustConfigured, localHasC2paCandidate }) {
  if (!pass1.ok) {
    const msg = String(pass1.stderr || pass1.stdout || "").trim();
    if (/^(?:Error: )?No claim found\.?$/.test(msg)) {
      if (localHasC2paCandidate) {
        return {
          container_presence: "present_corrupt",
          cryptographic_signature_status: "unverifiable",
          trust_anchor_status: "unverifiable",
          signatureCheck: "unverifiable",
          dataHashBindingCheck: "unverifiable",
          activeManifest: null, issuer: null, pass1FailureCodes: [], pass2TrustFailureCodes: [],
          pass1Error: "Pinned Part B V4 local inspector detected C2PA container marker but c2patool reported No claim found",
          pass2Error: null
        };
      }
      return {
        container_presence: "absent",
        cryptographic_signature_status: "not_applicable",
        trust_anchor_status: "not_applicable",
        signatureCheck: "not_applicable",
        dataHashBindingCheck: "not_applicable",
        activeManifest: null, issuer: null, pass1FailureCodes: [], pass2TrustFailureCodes: [],
        pass1Error: null, pass2Error: null
      };
    }
    return {
      container_presence: "present_corrupt",
      cryptographic_signature_status: "unverifiable",
      trust_anchor_status: "unverifiable",
      signatureCheck: "unverifiable",
      dataHashBindingCheck: "unverifiable",
      activeManifest: null, issuer: null, pass1FailureCodes: ["C2PA_PARSE_ERROR"], pass2TrustFailureCodes: [],
      pass1Error: msg.slice(0, 240) || "C2PA_EXEC_ERROR", pass2Error: null
    };
  }

  let p1Report;
  try { p1Report = JSON.parse(pass1.stdout); } catch {
    return {
      container_presence: "present_corrupt", cryptographic_signature_status: "unverifiable", trust_anchor_status: "unverifiable",
      signatureCheck: "unverifiable", dataHashBindingCheck: "unverifiable",
      activeManifest: null, issuer: null, pass1FailureCodes: ["CREDENTIAL_PARSE_FAILED"], pass2TrustFailureCodes: [],
      pass1Error: "Invalid JSON from c2patool Pass 1", pass2Error: null
    };
  }

  const p1ActiveId =
    hasOwn(p1Report, "active_manifest") && typeof p1Report.active_manifest === "string" && p1Report.active_manifest.trim().length > 0
      ? p1Report.active_manifest
      : null;
  const p1Manifests =
    hasOwn(p1Report, "manifests") && p1Report.manifests && typeof p1Report.manifests === "object" && !Array.isArray(p1Report.manifests)
      ? p1Report.manifests
      : null;
  const p1ActiveObj = getOwnManifest(p1Manifests, p1ActiveId);
  const p1HasAffirmativeActiveManifest = Boolean(p1ActiveId && p1ActiveObj);
  const hasManifest = Boolean(p1ActiveId) || Boolean(p1Manifests && Object.keys(p1Manifests).length > 0);
  if (!hasManifest) {
    return {
      container_presence: "absent", cryptographic_signature_status: "not_applicable", trust_anchor_status: "not_applicable",
      signatureCheck: "not_applicable", dataHashBindingCheck: "not_applicable",
      activeManifest: null, issuer: null, pass1FailureCodes: [], pass2TrustFailureCodes: [],
      pass1Error: null, pass2Error: null
    };
  }

  const p1AllCodes = Array.isArray(p1Report.validation_status) ? p1Report.validation_status.map((v) => v?.code).filter(Boolean) : [];
  const pass1FailureCodes = p1AllCodes.filter((c) => !KNOWN_PASS_CODES.has(c));
  const bindingFailed = pass1FailureCodes.some((c) => DATA_HASH_BINDING_FAILURE_CODES.has(c));
  const sigOrOtherFailed = pass1FailureCodes.some((c) => !DATA_HASH_BINDING_FAILURE_CODES.has(c));

  const dataHashBindingCheck = !p1HasAffirmativeActiveManifest ? "unverifiable" : (bindingFailed ? "mismatch" : "valid");
  const signatureCheck = !p1HasAffirmativeActiveManifest ? "unverifiable" : (sigOrOtherFailed ? "invalid" : "valid");
  const cryptographic_signature_status = !p1HasAffirmativeActiveManifest ? "unverifiable" : (pass1FailureCodes.length === 0 ? "valid" : "invalid");
  const pass1MissingActiveError = !p1HasAffirmativeActiveManifest
    ? "Pass 1 C2PA JSON lacked affirmative active_manifest with corresponding own entry in manifests"
    : null;

  const p1SigInfo =
    p1ActiveObj && hasOwn(p1ActiveObj, "signature_info") && p1ActiveObj.signature_info && typeof p1ActiveObj.signature_info === "object" && !Array.isArray(p1ActiveObj.signature_info)
      ? p1ActiveObj.signature_info
      : null;
  const issuer = p1SigInfo && hasOwn(p1SigInfo, "issuer") && typeof p1SigInfo.issuer === "string" ? p1SigInfo.issuer : null;

  let trust_anchor_status = "not_configured";
  let pass2TrustFailureCodes = [];
  let pass2Error = null;

  if (trustConfigured) {
    if (!pass2 || !pass2.ok) {
      trust_anchor_status = "unknown";
      pass2Error = String(pass2?.stderr || pass2?.stdout || "c2patool Pass 2 trust execution failed").slice(0, 240);
    } else {
      try {
        const p2Report = JSON.parse(pass2.stdout);
        const p2AllCodes = Array.isArray(p2Report?.validation_status) ? p2Report.validation_status.map((v) => v?.code).filter(Boolean) : [];
        pass2TrustFailureCodes = p2AllCodes.filter((c) => !KNOWN_PASS_CODES.has(c));

        const p2ActiveId =
          hasOwn(p2Report, "active_manifest") && typeof p2Report.active_manifest === "string" && p2Report.active_manifest.trim().length > 0
            ? p2Report.active_manifest
            : null;
        const p2Manifests =
          hasOwn(p2Report, "manifests") && p2Report.manifests && typeof p2Report.manifests === "object" && !Array.isArray(p2Report.manifests)
            ? p2Report.manifests
            : null;
        const p2ActiveObj = getOwnManifest(p2Manifests, p2ActiveId);
        const p2SigInfo =
          p2ActiveObj && hasOwn(p2ActiveObj, "signature_info") && p2ActiveObj.signature_info && typeof p2ActiveObj.signature_info === "object" && !Array.isArray(p2ActiveObj.signature_info)
            ? p2ActiveObj.signature_info
            : null;
        const p2HasIssuer = Boolean(p2SigInfo && hasOwn(p2SigInfo, "issuer") && typeof p2SigInfo.issuer === "string" && p2SigInfo.issuer.trim().length > 0);
        const p2HasAlg = Boolean(p2SigInfo && hasOwn(p2SigInfo, "alg") && typeof p2SigInfo.alg === "string" && p2SigInfo.alg.trim().length > 0);
        // Affirmative own-entry equality required: Pass 1 & Pass 2 MUST both resolve own manifest objects AND match exact active_manifest!
        const p2HasPositiveEvidence = Boolean(
          p1HasAffirmativeActiveManifest &&
          p2ActiveId &&
          p2ActiveObj &&
          p2ActiveId === p1ActiveId &&
          (p2HasIssuer || p2HasAlg)
        );

        const hasExplicitTrustFailure = pass2TrustFailureCodes.some(
          (c) => TRUST_FAILURE_CODES.has(c) || /^(?:signingCredential|timeStamp)\./i.test(c)
        );
        const pass2OnlyFailures = pass2TrustFailureCodes.filter((c) => !pass1FailureCodes.includes(c));
        const hasAnyTrustOrExtraFailure = hasExplicitTrustFailure || pass2OnlyFailures.length > 0;

        if (hasAnyTrustOrExtraFailure) {
          trust_anchor_status = "untrusted";
        } else if (!p1HasAffirmativeActiveManifest) {
          trust_anchor_status = "unknown";
          pass2Error = "Cannot establish trust without affirmative Pass 1 active_manifest and own manifest entry";
        } else if (!p2HasPositiveEvidence) {
          trust_anchor_status = "unknown";
          pass2Error = "Pass 2 trust JSON lacked positive matching own active_manifest entry (exact Pass-1 equality) and own signature_info evidence";
        } else if (cryptographic_signature_status !== "valid") {
          trust_anchor_status = "unverifiable";
        } else if (pass2TrustFailureCodes.length === 0) {
          trust_anchor_status = "trusted";
        } else {
          trust_anchor_status = "unverifiable";
        }
      } catch {
        trust_anchor_status = "unknown";
        pass2Error = "Invalid JSON from c2patool Pass 2 trust";
      }
    }
  }

  return {
    container_presence: "present",
    cryptographic_signature_status,
    trust_anchor_status,
    signatureCheck,
    dataHashBindingCheck,
    activeManifest: p1HasAffirmativeActiveManifest ? p1ActiveId : null,
    issuer,
    pass1FailureCodes,
    pass2TrustFailureCodes,
    pass1Error: pass1MissingActiveError,
    pass2Error
  };
}

/**
 * Built-in synthetic own-entry regression suite executed by the QA gate (--controls-dir)
 * and unit tests. Proves inherited Object.prototype keys ("__proto__", "constructor", "toString")
 * and missing own entries NEVER emit cryptographic_signature_status="valid" or trust_anchor_status="trusted".
 */
export function runClassifierOwnEntrySelfChecks() {
  const cases = [
    {
      name: "inherited_proto_empty_pass1",
      pass1Json: "{\"active_manifest\":\"__proto__\",\"manifests\":{},\"validation_status\":[]}",
      pass2Json: "{\"active_manifest\":\"__proto__\",\"manifests\":{\"__proto__\":{\"signature_info\":{\"issuer\":\"Spoofed CA\",\"alg\":\"Es256\"}}},\"validation_status\":[]}",
      expectedSig: "unverifiable",
      expectedTrust: "unknown"
    },
    {
      name: "inherited_constructor_empty_pass1",
      pass1Json: "{\"active_manifest\":\"constructor\",\"manifests\":{},\"validation_status\":[]}",
      pass2Json: "{\"active_manifest\":\"constructor\",\"manifests\":{\"constructor\":{\"signature_info\":{\"issuer\":\"Spoofed CA\",\"alg\":\"Es256\"}}},\"validation_status\":[]}",
      expectedSig: "unverifiable",
      expectedTrust: "unknown"
    },
    {
      name: "inherited_toString_empty_pass1",
      pass1Json: "{\"active_manifest\":\"toString\",\"manifests\":{},\"validation_status\":[]}",
      pass2Json: "{\"active_manifest\":\"toString\",\"manifests\":{\"toString\":{\"signature_info\":{\"issuer\":\"Spoofed CA\",\"alg\":\"Es256\"}}},\"validation_status\":[]}",
      expectedSig: "unverifiable",
      expectedTrust: "unknown"
    },
    {
      name: "missing_own_pass2_entry",
      pass1Json: "{\"active_manifest\":\"urn:uuid:ok\",\"manifests\":{\"urn:uuid:ok\":{\"signature_info\":{\"issuer\":\"Test CA\",\"alg\":\"Es256\"}}},\"validation_status\":[]}",
      pass2Json: "{\"active_manifest\":\"urn:uuid:ok\",\"manifests\":{},\"validation_status\":[]}",
      expectedSig: "valid",
      expectedTrust: "unknown"
    }
  ];
  const results = cases.map((c) => {
    const out = classifyC2paPasses({
      pass1: { ok: true, stdout: c.pass1Json, stderr: "" },
      pass2: { ok: true, stdout: c.pass2Json, stderr: "" },
      trustConfigured: true,
      localHasC2paCandidate: true
    });
    const passed = out.cryptographic_signature_status === c.expectedSig && out.trust_anchor_status === c.expectedTrust;
    return {
      name: c.name,
      passed,
      actual: { cryptographic_signature_status: out.cryptographic_signature_status, trust_anchor_status: out.trust_anchor_status },
      expected: { cryptographic_signature_status: c.expectedSig, trust_anchor_status: c.expectedTrust }
    };
  });
  return { allPassed: results.every((r) => r.passed), results };
}

/**
 * Exact fixture-defined string & SHA-256 canary evaluator (zero substring/length shortcuts).
 * States: leaked_exact_canary / preserved | present_modified_or_unrelated | stripped | absent | not_applicable | unknown.
 */
export function evaluateCanaryRetention({ exifOk, exif, extractedThumbSha256, fixture, canaries, c2paContainerPresence }) {
  if (!exifOk) {
    return {
      iptcDigitalSourceType: "unknown",
      xmpCanary: "unknown",
      exifGpsCanary: fixture.expects.exifGps ? "unknown" : "not_applicable",
      exifDeviceSerialCanary: fixture.expects.exifSerial ? "unknown" : "not_applicable",
      exifThumbnailCanary: fixture.expects.exifThumbnail ? "unknown" : "not_applicable",
      promptChunksCanary: fixture.expects.promptChunks ? "unknown" : "not_applicable",
      cleanControlVerified: fixture.expects.cleanControl ? "unknown" : "not_applicable",
      extractedThumbSha256: null,
      exactMatchedPromptChunks: []
    };
  }

  const keys = Object.keys(exif);
  const dstVal = String(exif["XMP-iptcExt:DigitalSourceType"] || "").trim();
  const dstExact = dstVal === canaries.digitalSourceType;

  // Exact XMP canary equality (fixture-specific)
  const hasAnyXmp = keys.some((k) => k.startsWith("XMP"));
  const xmpDesc = String(exif["XMP-dc:Description"] ?? "");
  const xmpCredit = String(exif["XMP-photoshop:Credit"] ?? "");
  const xmpCreator = String(exif["XMP-xmp:CreatorTool"] ?? "");
  const xmpRights = String(exif["XMP-dc:Rights"] ?? "");
  let xmpExact = false;
  if (fixture.id.startsWith("f01")) {
    xmpExact = xmpDesc === canaries.xmpF01.description && xmpCredit === canaries.xmpF01.credit;
  } else if (fixture.id.startsWith("f02")) {
    xmpExact =
      xmpDesc === canaries.xmpF02.description &&
      xmpCredit === canaries.xmpF02.credit &&
      xmpCreator === canaries.xmpF02.creatorTool &&
      xmpRights === canaries.xmpF02.rights;
  }

  // Exact Null-Island GPS equality
  const hasGps = exif["GPS:GPSLatitude"] !== undefined || exif["GPS:GPSLongitude"] !== undefined;
  const gpsExact = hasGps &&
    Number(exif["GPS:GPSLatitude"]) === canaries.gps.lat &&
    String(exif["GPS:GPSLatitudeRef"] || "").toUpperCase() === canaries.gps.latRef &&
    Number(exif["GPS:GPSLongitude"]) === canaries.gps.lon &&
    String(exif["GPS:GPSLongitudeRef"] || "").toUpperCase() === canaries.gps.lonRef &&
    Number(exif["GPS:GPSAltitude"] ?? -1) === canaries.gps.alt &&
    Number(exif["GPS:GPSAltitudeRef"] ?? -1) === canaries.gps.altRef;

  // Exact Camera / Serial canary equality
  const c = canaries.cameraCanary;
  const hasAnyCameraField = exif["ExifIFD:SerialNumber"] !== undefined || exif["IFD0:Make"] !== undefined || exif["IFD0:Model"] !== undefined || exif["ExifIFD:UserComment"] !== undefined;
  const serialExact =
    String(exif["ExifIFD:SerialNumber"] ?? "") === c.serialNumber &&
    String(exif["IFD0:Make"] ?? "") === c.make &&
    String(exif["IFD0:Model"] ?? "") === c.model &&
    String(exif["IFD0:Software"] ?? "") === c.software &&
    String(exif["IFD0:Artist"] ?? "") === c.artist &&
    String(exif["ExifIFD:UserComment"] ?? "") === c.userComment;

  // Exact Embedded Thumbnail SHA-256 equality (never just ThumbnailLength > 0!)
  const hasThumbField = Boolean(extractedThumbSha256) || Number(exif["IFD1:ThumbnailLength"] || 0) > 0 || exif["IFD1:ThumbnailImage"] !== undefined;
  const thumbExact = Boolean(extractedThumbSha256) && extractedThumbSha256 === canaries.thumbSha256;

  // Exact Prompt Chunk equality (never substring match!)
  const exactMatchedPromptChunks = [];
  let hasAnyPromptField = false;
  let promptStatus = "not_applicable";
  if (fixture.id === "f04-png") {
    const pParams = exif["PNG:Parameters"], pPrompt = exif["PNG:Prompt"], pWorkflow = exif["PNG:Workflow"], pComment = exif["PNG:Comment"];
    hasAnyPromptField = pParams !== undefined || pPrompt !== undefined || pWorkflow !== undefined || pComment !== undefined;
    if (pParams !== undefined && normalizeLf(pParams) === normalizeLf(canaries.a1111Params)) exactMatchedPromptChunks.push("tEXt:parameters");
    if (pPrompt !== undefined && String(pPrompt) === canaries.comfyPrompt) exactMatchedPromptChunks.push("tEXt:prompt");
    if (pWorkflow !== undefined && String(pWorkflow) === canaries.comfyWorkflow) exactMatchedPromptChunks.push("iTXt:workflow");
    if (pComment !== undefined && String(pComment) === canaries.ztxtComment) exactMatchedPromptChunks.push("zTXt:Comment");
    promptStatus = exactMatchedPromptChunks.length === 4 ? "leaked_exact_canary" : hasAnyPromptField ? "present_modified_or_unrelated" : "stripped";
  } else if (fixture.id === "f04-jpg") {
    const uc = exif["ExifIFD:UserComment"];
    hasAnyPromptField = uc !== undefined && String(uc).length > 0;
    const exactMatch = hasAnyPromptField && normalizeLf(uc) === normalizeLf(canaries.a1111Params);
    if (exactMatch) exactMatchedPromptChunks.push("ExifIFD:UserComment");
    promptStatus = exactMatch ? "leaked_exact_canary" : hasAnyPromptField ? "present_modified_or_unrelated" : "stripped";
  }

  const cleanControlVerified = !fixture.expects.cleanControl
    ? "not_applicable"
    : (!hasGps && !hasAnyXmp && !dstVal && !hasThumbField && exif["ExifIFD:SerialNumber"] === undefined && c2paContainerPresence === "absent" && exif["PNG:Parameters"] === undefined && exif["PNG:Prompt"] === undefined)
      ? "pass"
      : "fail";

  return {
    iptcDigitalSourceType: !fixture.expects.iptcDigitalSourceType
      ? (dstVal ? "unexpected_present" : "absent")
      : dstExact ? "preserved" : dstVal ? "present_modified_or_unrelated" : "stripped",
    xmpCanary: !fixture.expects.xmp
      ? (hasAnyXmp ? "unexpected_present" : "absent")
      : !hasAnyXmp ? "stripped" : xmpExact ? "preserved" : "present_modified_or_unrelated",
    exifGpsCanary: !fixture.expects.exifGps ? "not_applicable" : (gpsExact ? "leaked_exact_canary" : hasGps ? "present_modified_or_unrelated" : "stripped"),
    exifDeviceSerialCanary: !fixture.expects.exifSerial ? "not_applicable" : (serialExact ? "leaked_exact_canary" : hasAnyCameraField ? "present_modified_or_unrelated" : "stripped"),
    exifThumbnailCanary: !fixture.expects.exifThumbnail ? "not_applicable" : (thumbExact ? "leaked_exact_canary" : hasThumbField ? "present_modified_or_unrelated" : "stripped"),
    promptChunksCanary: promptStatus,
    cleanControlVerified,
    extractedThumbSha256: extractedThumbSha256 || null,
    exactMatchedPromptChunks
  };
}

/**
 * Validates unique capture-log row, strict zero-rollover UTC date bounds, live fixture SHA-256, and partner provenance.
 */
export function validateCaptureRecord({ snapshotWindow, logEntry, duplicateCount, computedDiskFixtureSha256 }) {
  if (duplicateCount > 1) return { accepted: false, status: "rejected_duplicate_log", reason: `Duplicate capture-log rows (${duplicateCount})` };
  if (!logEntry) return { accepted: false, status: "rejected_unlogged", reason: "Missing capture-log row" };
  const tsMs = parseStrictIsoUtc(logEntry.capturedAtUtc);
  if (tsMs === null) return { accepted: false, status: "rejected_unlogged", reason: `Invalid or nonexistent ISO-8601 UTC timestamp: ${logEntry.capturedAtUtc || "EMPTY"}` };
  const bounds = SNAPSHOT_BOUNDS[snapshotWindow];
  if (!bounds) return { accepted: false, status: "rejected_out_of_window", reason: `Unknown snapshot window: ${snapshotWindow}` };
  const minMs = parseStrictIsoUtc(bounds.minUtc);
  const maxMs = parseStrictIsoUtc(bounds.maxUtc);
  if (tsMs < minMs || tsMs > maxMs) {
    return { accepted: false, status: "rejected_out_of_window", reason: `Timestamp ${logEntry.capturedAtUtc} outside [${bounds.minUtc}, ${bounds.maxUtc}]` };
  }
  const inputHashMatched = Boolean(logEntry.recordedInputSha256) && logEntry.recordedInputSha256.toLowerCase() === computedDiskFixtureSha256.toLowerCase();
  if (!inputHashMatched) {
    return { accepted: false, status: "rejected_input_hash_mismatch", reason: "recorded_input_sha256 missing or mismatched against live disk fixture SHA-256" };
  }
  if (logEntry.testTier === "tier2_partner_verified" && (!logEntry.partnerConsentRef || !logEntry.partnerLicense)) {
    return { accepted: false, status: "rejected_partner_provenance", reason: "Partner specimen missing consent ref or license" };
  }
  return { accepted: true, status: "accepted_measured", reason: null };
}

function runExifTool(filePath) {
  try {
    const out = execFileSync("exiftool", ["-json", "-G1", "-n", "-a", "-u", filePath], {
      encoding: "utf8", env: { ...process.env, LC_ALL: "C" }, maxBuffer: 10 * 1024 * 1024
    });
    const parsed = JSON.parse(out);
    if (!Array.isArray(parsed) || !parsed[0]) return { ok: false, error: "Empty ExifTool JSON", data: {}, warnings: [] };
    const data = parsed[0];
    const errors = Object.keys(data).filter((k) => /:Error$/i.test(k)).map((k) => `${k}: ${data[k]}`);
    const warnings = Object.keys(data).filter((k) => /:Warning$/i.test(k)).map((k) => `${k}: ${data[k]}`);
    if (errors.length > 0) return { ok: false, error: errors.join("; "), data, warnings };
    const fileType = String(data["File:FileType"] || "").toUpperCase();
    if (!SUPPORTED_IMAGE_FILE_TYPES.has(fileType)) {
      return { ok: false, error: `Unsupported or non-image FileType: ${fileType || "EMPTY"}`, data, warnings };
    }
    return { ok: true, error: null, data, warnings };
  } catch (err) {
    return { ok: false, error: String(err?.stderr || err?.message || "ExifTool failed").slice(0, 240), data: {}, warnings: [] };
  }
}

function extractThumbnailSha256(filePath) {
  try {
    const buf = execFileSync("exiftool", ["-b", "-ThumbnailImage", filePath], {
      env: { ...process.env, LC_ALL: "C" }, maxBuffer: 10 * 1024 * 1024
    });
    return buf && buf.length > 0 ? sha256Buf(buf) : null;
  } catch {
    return null;
  }
}

function execC2pa(args) {
  try {
    const stdout = execFileSync("c2patool", args, {
      encoding: "utf8", env: { ...process.env, LC_ALL: "C" }, maxBuffer: 10 * 1024 * 1024, stdio: ["ignore", "pipe", "pipe"]
    });
    return { ok: true, stdout, stderr: "" };
  } catch (err) {
    return { ok: false, stdout: String(err?.stdout || ""), stderr: String(err?.stderr || err?.message || "") };
  }
}

function runLocalInspector(inspectorCli, filePath) {
  try {
    const out = execFileSync("node", [inspectorCli, "--json", filePath], { encoding: "utf8", maxBuffer: 10 * 1024 * 1024 });
    return { ok: true, error: null, report: JSON.parse(out) };
  } catch (err) {
    return {
      ok: false,
      error: String(err?.stderr || err?.message || "Local inspector CLI failed").slice(0, 240),
      report: { status: "error", format: "unknown", summary: { hasGps: false, hasC2paCandidate: false, digitalSourceType: null }, notes: [] }
    };
  }
}

function inspectSingleFile({ fullPath, fixture, canaries, computedDiskFixtureSha256, trustAnchorsPem, trustEkuCfg, inspectorCli }) {
  const exifRes = runExifTool(fullPath);
  const extractedThumbSha256 = exifRes.ok ? extractThumbnailSha256(fullPath) : null;
  const localRes = runLocalInspector(inspectorCli, fullPath);
  const pass1 = execC2pa([fullPath]);
  const trustConfigured = Boolean(trustAnchorsPem && existsSync(trustAnchorsPem));
  const pass2 = trustConfigured
    ? execC2pa([fullPath, "trust", "--trust_anchors", trustAnchorsPem, ...(trustEkuCfg && existsSync(trustEkuCfg) ? ["--trust_config", trustEkuCfg] : [])])
    : null;

  const c2pa = classifyC2paPasses({
    pass1, pass2, trustConfigured,
    localHasC2paCandidate: Boolean(localRes.report?.summary?.hasC2paCandidate)
  });
  const byteRetention = evaluateCanaryRetention({
    exifOk: exifRes.ok,
    exif: exifRes.data,
    extractedThumbSha256,
    fixture,
    canaries,
    c2paContainerPresence: c2pa.container_presence
  });

  let parserErrorStatus = "ok";
  if (!exifRes.ok) parserErrorStatus = "exiftool_error";
  else if (c2pa.pass1Error) parserErrorStatus = "c2pa_parse_error";
  else if (!localRes.ok || localRes.report?.status === "error") parserErrorStatus = "local_inspector_error";
  else if (exifRes.warnings.length > 0) parserErrorStatus = "exiftool_warning";
  else if (localRes.report?.status === "partial") parserErrorStatus = "local_inspector_partial";

  const outputSha256 = sha256File(fullPath);
  return {
    exifRes, localRes, c2pa, byteRetention, parserErrorStatus, outputSha256,
    outputFormat: exifRes.ok ? String(exifRes.data["File:FileType"] || "unknown").toLowerCase() : "unknown",
    bytesIdentical: outputSha256 === computedDiskFixtureSha256,
    toolErrors: {
      exiftool: exifRes.error || (exifRes.warnings.length ? exifRes.warnings.join("; ") : null),
      c2patoolPass1: c2pa.pass1Error,
      c2patoolPass2Trust: c2pa.pass2Error,
      localInspector: localRes.error || (localRes.report?.status !== "complete" ? (localRes.report?.notes || []).join("; ") : null)
    }
  };
}

export function parseCliArgs(argv) {
  const opts = {
    fixturesDir: "/work/fixtures",
    corpusRoot: "/work/corpus",
    resultsDir: "/work/results",
    controlsDirRequested: false,
    controlsDir: "",
    controlReportPath: "",
    controlsOnly: false,
    inspectorDir: "/opt/oss/metadata-inspector",
    trustAnchorsPem: process.env.C2PA_TRUST_ANCHORS || "",
    trustEkuCfg: process.env.C2PA_TRUST_CONFIG || "",
    negativeTrustAnchorsPem: process.env.C2PA_NEGATIVE_TRUST_ANCHORS || "",
    dockerImageDigest: process.env.DOCKER_IMAGE_DIGEST || "UNSPECIFIED_LOCAL_BUILD"
  };
  const takeValue = (flag, idx) => {
    const val = argv[idx + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`Invalid CLI flags: ${flag} requires a value.`);
    }
    return val;
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--fixtures-dir") { opts.fixturesDir = takeValue(a, i); i++; }
    else if (a === "--corpus-dir") { opts.corpusRoot = takeValue(a, i); i++; }
    else if (a === "--results-dir") { opts.resultsDir = takeValue(a, i); i++; }
    else if (a === "--controls-dir") { opts.controlsDirRequested = true; opts.controlsDir = takeValue(a, i); i++; }
    else if (a === "--control-report") { opts.controlReportPath = takeValue(a, i); i++; }
    else if (a === "--controls-only") { opts.controlsOnly = true; }
    else if (a === "--inspector-dir") { opts.inspectorDir = takeValue(a, i); i++; }
    else if (a === "--trust-anchors") { opts.trustAnchorsPem = takeValue(a, i); i++; }
    else if (a === "--trust-config") { opts.trustEkuCfg = takeValue(a, i); i++; }
    else if (a === "--negative-trust-anchors") { opts.negativeTrustAnchorsPem = takeValue(a, i); i++; }
    else {
      throw new Error(`Invalid CLI flags: unrecognized argument '${a}'.`);
    }
  }
  opts.inspectorCli = join(opts.inspectorDir, "dist/cli.js");
  opts.inspectorJumbf = join(opts.inspectorDir, "dist/jumbf.js");
  opts.inspectorPkg = join(opts.inspectorDir, "package.json");
  return opts;
}

export function validateCliOpts(opts) {
  if (opts.controlsOnly && (!opts.controlsDirRequested || !opts.controlsDir.trim())) {
    throw new Error("Invalid CLI flags: --controls-only requires --controls-dir <path>.");
  }
  if (opts.controlReportPath && (!opts.controlsDirRequested || !opts.controlsDir.trim())) {
    throw new Error("Invalid CLI flags: --control-report requires --controls-dir <path>.");
  }
}

function formatFromFixtureId(fixtureId, fixtureById) {
  const fx = fixtureById.get(fixtureId);
  if (fx) return fx.format;
  if (/-png$/i.test(String(fixtureId))) return "png";
  if (/-jpe?g$/i.test(String(fixtureId))) return "jpeg";
  return "platform_level";
}

function runMain() {
  const opts = parseCliArgs(process.argv.slice(2));
  validateCliOpts(opts);

  // HARD GATE 1: Verify exact cleared Part B V4 compiled inspector SHA-256 digests BEFORE running any controls or writing any clearance label!
  const verifiedInspector = verifyClearedInspectorArtifact(opts.inspectorDir);

  const manifest = JSON.parse(readFileSync(join(opts.fixturesDir, "manifest.sha256.json"), "utf8"));
  validateManifestStructure(manifest);

  const fixtureById = new Map();
  const computedFixtureHashes = new Map();
  for (const fx of manifest.fixtures) {
    const p = join(opts.fixturesDir, fx.file);
    const liveHash = sha256File(p);
    if (liveHash !== fx.sha256) {
      throw new Error(`Fixture integrity failure: ${fx.file} disk SHA-256 ${liveHash} !== manifest ${fx.sha256}`);
    }
    fixtureById.set(fx.id, fx);
    computedFixtureHashes.set(fx.id, liveHash);
  }

  const exiftoolVersion = execFileSync("exiftool", ["-ver"], { encoding: "utf8" }).trim();
  const c2patoolVersion = execFileSync("c2patool", ["--version"], { encoding: "utf8" }).trim();
  const trustStoreSha256 = opts.trustAnchorsPem && existsSync(opts.trustAnchorsPem) ? sha256File(opts.trustAnchorsPem) : null;

  const toolVersionConfig = {
    dockerImage: "removedog-processor:dev",
    dockerImageDigest: opts.dockerImageDigest,
    exiftoolVersion,
    exiftoolFlags: "-json -G1 -n -a -u",
    c2patoolVersion,
    c2paTrustStoreMode: trustStoreSha256 ? "configured_pem" : "not_configured",
    c2paTrustStorePath: trustStoreSha256 ? opts.trustAnchorsPem : null,
    c2paTrustStoreSha256: trustStoreSha256,
    c2paTrustEkuConfig: opts.trustEkuCfg && existsSync(opts.trustEkuCfg) ? opts.trustEkuCfg : null,
    localInspectorSurface: verifiedInspector.clearanceLabel,
    localInspectorVersion: verifiedInspector.version,
    localInspectorVerifiedFiles: verifiedInspector.verifiedFileCount,
    localInspectorCliSha256: verifiedInspector.digests["dist/cli.js"],
    localInspectorJumbfSha256: verifiedInspector.digests["dist/jumbf.js"]
  };

  // Strict fail-closed 1:1 named 5-control validation when --controls-dir is explicitly passed (Fix V3-P2a)
  if (opts.controlsDirRequested) {
    if (!opts.controlsDir || !existsSync(opts.controlsDir) || !statSync(opts.controlsDir).isDirectory()) {
      throw new Error(`Requested --controls-dir does not exist or is not a directory: ${opts.controlsDir || "(empty)"}`);
    }
    const ctrlFiles = readdirSync(opts.controlsDir).filter((f) => /\.(jpe?g|png)$/i.test(f)).sort();
    const controlResults = [];
    const outcomeCounts = Object.fromEntries(REQUIRED_CONTROL_OUTCOMES.map((k) => [k, 0]));
    let controlFailures = 0;

    const recordControl = (outcomeName, actual, expected) => {
      outcomeCounts[outcomeName] = (outcomeCounts[outcomeName] || 0) + 1;
      const mismatches = Object.entries(expected).filter(([k, v]) => actual[k] !== v);
      const passed = mismatches.length === 0;
      if (!passed) controlFailures++;
      controlResults.push({ outcome: outcomeName, passed, actual, expected, mismatches });
    };

    for (const file of ctrlFiles) {
      const fullPath = join(opts.controlsDir, file);
      const [fixtureId, , surface] = basename(file, extname(file)).split("__");
      const fx = fixtureById.get(fixtureId);
      if (!fx) continue;

      const res = inspectSingleFile({
        fullPath, fixture: fx, canaries: manifest.canaries, computedDiskFixtureSha256: computedFixtureHashes.get(fixtureId),
        trustAnchorsPem: opts.trustAnchorsPem, trustEkuCfg: opts.trustEkuCfg, inspectorCli: opts.inspectorCli
      });
      const states = {
        container_presence: res.c2pa.container_presence,
        cryptographic_signature_status: res.c2pa.cryptographic_signature_status,
        trust_anchor_status: res.c2pa.trust_anchor_status,
        parser_error_status: res.parserErrorStatus
      };

      if (surface === "ctrl-clean-absent") {
        recordControl("clean_absent", states, { container_presence: "absent", cryptographic_signature_status: "not_applicable", trust_anchor_status: "not_applicable", parser_error_status: "ok" });
      } else if (surface === "ctrl-healthy-signed") {
        recordControl("healthy_trusted", states, { container_presence: "present", cryptographic_signature_status: "valid", trust_anchor_status: "trusted", parser_error_status: "ok" });
        if (opts.negativeTrustAnchorsPem && existsSync(opts.negativeTrustAnchorsPem)) {
          const negRes = inspectSingleFile({
            fullPath, fixture: fx, canaries: manifest.canaries, computedDiskFixtureSha256: computedFixtureHashes.get(fixtureId),
            trustAnchorsPem: opts.negativeTrustAnchorsPem, trustEkuCfg: opts.trustEkuCfg, inspectorCli: opts.inspectorCli
          });
          recordControl("healthy_untrusted", {
            container_presence: negRes.c2pa.container_presence,
            cryptographic_signature_status: negRes.c2pa.cryptographic_signature_status,
            trust_anchor_status: negRes.c2pa.trust_anchor_status,
            parser_error_status: negRes.parserErrorStatus
          }, { container_presence: "present", cryptographic_signature_status: "valid", trust_anchor_status: "untrusted", parser_error_status: "ok" });
        }
      } else if (surface === "ctrl-tampered-hash") {
        recordControl("tampered_binding", states, { container_presence: "present", cryptographic_signature_status: "invalid", trust_anchor_status: "unverifiable", parser_error_status: "ok" });
      } else if (surface === "ctrl-corrupt-jumbf") {
        recordControl("corrupt_claim", states, { container_presence: "present_corrupt", cryptographic_signature_status: "unverifiable", trust_anchor_status: "unverifiable", parser_error_status: "c2pa_parse_error" });
      }
    }

    const syntheticRegressions = runClassifierOwnEntrySelfChecks();
    const missingOutcomes = REQUIRED_CONTROL_OUTCOMES.filter((k) => outcomeCounts[k] === 0);
    const duplicateOutcomes = REQUIRED_CONTROL_OUTCOMES.filter((k) => outcomeCounts[k] > 1);
    const allPassed =
      controlFailures === 0 &&
      missingOutcomes.length === 0 &&
      duplicateOutcomes.length === 0 &&
      syntheticRegressions.allPassed;

    const controlReportJson = JSON.stringify({
      generatedAtUtc: new Date().toISOString(),
      toolVersionConfig,
      requiredOutcomes: REQUIRED_CONTROL_OUTCOMES,
      outcomeCounts,
      missingOutcomes,
      duplicateOutcomes,
      syntheticRegressions,
      allPassed,
      controlResults
    }, null, 2) + "\n";

    if (opts.controlReportPath) {
      writeFileSync(opts.controlReportPath, controlReportJson);
    }
    if (!opts.controlReportPath || (opts.resultsDir && existsSync(opts.resultsDir))) {
      writeFileSync(join(opts.resultsDir, "control-validation-report.json"), controlReportJson);
    }

    if (!allPassed) {
      throw new Error(`Control suite failed: failures=${controlFailures}, missing=[${missingOutcomes.join(",")}], duplicate=[${duplicateOutcomes.join(",")}], syntheticOwnEntryPassed=${syntheticRegressions.allPassed}`);
    }

    if (opts.controlsOnly) {
      console.log(`Control suite PASSED: ${controlResults.length}/5 real controls + ${syntheticRegressions.results.length}/4 synthetic own-entry regressions.`);
      return;
    }
  }

  // Process snapshot corpora + raw-whitespace RFC-4180 CSVs + strict 1:1 attempt_id 5-tuple & outcome join validation
  const records = [];
  const noOutputAttempts = [];
  const attemptUnitsBySnapshot = {};
  const anomaliesBySnapshot = {};

  for (const snapshotWindow of Object.keys(SNAPSHOT_BOUNDS)) {
    const snapshotDir = join(opts.corpusRoot, snapshotWindow);
    attemptUnitsBySnapshot[snapshotWindow] = [];
    anomaliesBySnapshot[snapshotWindow] = {
      duplicateAttemptCaptures: [],
      mismatchedOrOrphanCaptures: [],
      unloggedFiles: [],
      missingRegisteredCaptures: []
    };
    if (!existsSync(snapshotDir)) continue;

    const captureCsvPath = join(snapshotDir, "capture-log.csv");
    const attemptsCsvPath = join(snapshotDir, "attempts-log.csv");
    const rawCaptureRows = existsSync(captureCsvPath) ? parseRfc4180Csv(readFileSync(captureCsvPath, "utf8")) : [];
    const rawAttemptRows = existsSync(attemptsCsvPath) ? parseRfc4180Csv(readFileSync(attemptsCsvPath, "utf8")) : [];

    // Enforce unique attempt_id in attempts-log.csv (trim only structured ID/date/enum columns; preserve raw reason_detail)
    const attemptById = new Map();
    for (const row of rawAttemptRows) {
      const aid = (row.attempt_id ?? "").trim();
      if (!aid) throw new Error(`${snapshotWindow}/attempts-log.csv row missing attempt_id`);
      if (attemptById.has(aid)) throw new Error(`Duplicate attempt_id in ${snapshotWindow}/attempts-log.csv: ${aid}`);
      attemptById.set(aid, {
        attemptId: aid,
        slug: (row.platform_slug ?? "").trim(),
        attemptedAtUtc: (row.attempted_at_utc ?? "").trim(),
        region: (row.region ?? "").trim() || "UNSPECIFIED",
        workflowSurface: (row.workflow_surface ?? "").trim() || "unspecified_surface",
        assetRole: (row.asset_role ?? "").trim() || "unspecified_role",
        fixtureId: (row.fixture_id ?? "").trim() || "none_platform_gated",
        outcomeStatus: (row.outcome_status ?? "").trim() || "failed_download_unavailable",
        reasonDetail: row.reason_detail !== "" ? row.reason_detail : null
      });
    }

    // Parse capture-log.csv (preserve exact raw_ui_text whitespace! Track both filename duplicates and attempt_id duplicates!)
    const captureMap = new Map();
    const duplicateFilenameCounts = new Map();
    const captureCountByAttemptId = new Map();
    for (const row of rawCaptureRows) {
      const slugCol = (row.platform_slug ?? "").trim();
      const fileCol = (row.filename ?? "").trim();
      const key = `${slugCol}/${fileCol}`;
      const explicitAid = (row.attempt_id ?? "").trim();
      duplicateFilenameCounts.set(key, (duplicateFilenameCounts.get(key) || 0) + 1);
      if (explicitAid) captureCountByAttemptId.set(explicitAid, (captureCountByAttemptId.get(explicitAid) || 0) + 1);
      captureMap.set(key, {
        explicitAttemptId: explicitAid || null,
        attemptId: explicitAid || `implicit-${snapshotWindow}-${key}`,
        capturedAtUtc: (row.captured_at_utc ?? "").trim(),
        recordedInputSha256: (row.recorded_input_sha256 ?? "").trim(),
        region: (row.region ?? "").trim() || "UNSPECIFIED",
        testTier: (row.test_tier ?? "").trim() || "tier1_direct",
        workflowSurface: (row.workflow_surface ?? "").trim() || null,
        assetRole: (row.asset_role ?? "").trim() || null,
        cdnHost: (row.cdn_host ?? "").trim() || null,
        uiLabelObserved: {
          checked: (row.ui_checked ?? "").trim() === "true",
          provenancePinVisible: (row.provenance_pin_visible ?? "").trim() || "not_checked",
          aiLabelVisible: (row.ai_label_visible ?? "").trim() || "not_checked",
          // Preserves exact leading/trailing spaces per RFC-4180 Section 2 (NEVER .trim()!)
          rawUiText: row.raw_ui_text !== "" ? row.raw_ui_text : null
        },
        partnerConsentRef: row.partner_consent_ref !== "" ? row.partner_consent_ref : null,
        partnerLicense: row.partner_license !== "" ? row.partner_license : null
      });
    }

    const validJoinedAttemptIds = new Set();
    const platformDirs = readdirSync(snapshotDir).filter((d) => statSync(join(snapshotDir, d)).isDirectory()).sort();

    for (const slug of platformDirs) {
      const dirPath = join(snapshotDir, slug);
      const files = readdirSync(dirPath).filter((f) => !f.startsWith(".") && /\.(jpe?g|png|webp|avif|heic)$/i.test(f)).sort();

      for (const file of files) {
        const fullPath = join(dirPath, file);
        const [fixtureId, roleToken = "deriv", surfaceToken = "default", repToken = "r1"] = basename(file, extname(file)).split("__");
        const fx = fixtureById.get(fixtureId);
        if (!fx) { console.error(`[WARN] Unrecognized fixture ID: ${snapshotWindow}/${slug}/${file}`); continue; }

        const key = `${slug}/${file}`;
        const logEntry = captureMap.get(key);
        const fileDupCount = duplicateFilenameCounts.get(key) || 0;
        const attemptId = logEntry?.attemptId || `unlogged-${snapshotWindow}-${key}`;
        const explicitAid = logEntry?.explicitAttemptId || null;
        const assetRole = logEntry?.assetRole || (roleToken === "direct" ? "highest_res_or_direct_url" : "feed_or_transformed_derivative");
        const workflowSurface = logEntry?.workflowSurface || surfaceToken;
        const region = logEntry?.region || "UNSPECIFIED";

        // Validate 1:1 registered attempt_id join BEFORE suppressing registered attempt or admitting to measured cohort!
        let joinRejectionStatus = null;
        let joinRejectionReason = null;
        const registeredAttempt = explicitAid ? attemptById.get(explicitAid) : null;
        const aidCaptureCount = explicitAid ? (captureCountByAttemptId.get(explicitAid) || 0) : 0;

        if (!logEntry) {
          joinRejectionStatus = "rejected_unlogged";
          joinRejectionReason = `No capture-log.csv row found for ${snapshotWindow}/${key}`;
        } else if (explicitAid && aidCaptureCount > 1) {
          joinRejectionStatus = "rejected_duplicate_attempt_id";
          joinRejectionReason = `Duplicate capture rows (${aidCaptureCount}) reference attempt_id=${explicitAid}`;
        } else if (fileDupCount > 1) {
          joinRejectionStatus = "rejected_duplicate_log";
          joinRejectionReason = `Duplicate capture-log.csv rows (${fileDupCount}) for ${key}`;
        } else if (!explicitAid || !registeredAttempt) {
          joinRejectionStatus = "rejected_orphan_attempt_id";
          joinRejectionReason = explicitAid
            ? `Capture references unregistered attempt_id=${explicitAid} not found in ${snapshotWindow}/attempts-log.csv`
            : `Capture row missing required attempt_id registered in ${snapshotWindow}/attempts-log.csv`;
        } else {
          const diffs = [];
          if (!ALLOWED_CAPTURE_OUTCOMES.has(registeredAttempt.outcomeStatus)) {
            diffs.push(`outcome_status=${registeredAttempt.outcomeStatus} does not permit captured output`);
          }
          if (registeredAttempt.slug !== slug) diffs.push(`slug(${slug} !== ${registeredAttempt.slug})`);
          if (registeredAttempt.fixtureId !== fixtureId) diffs.push(`fixtureId(${fixtureId} !== ${registeredAttempt.fixtureId})`);
          if (registeredAttempt.region !== region) diffs.push(`region(${region} !== ${registeredAttempt.region})`);
          if (registeredAttempt.workflowSurface !== workflowSurface) diffs.push(`workflowSurface(${workflowSurface} !== ${registeredAttempt.workflowSurface})`);
          if (registeredAttempt.assetRole !== assetRole) diffs.push(`assetRole(${assetRole} !== ${registeredAttempt.assetRole})`);

          if (diffs.length > 0) {
            joinRejectionStatus = "rejected_attempt_join_mismatch";
            joinRejectionReason = `Capture does not match registered attempt_id=${explicitAid}: ${diffs.join("; ")}`;
          } else {
            // Exact 1:1 validated join -> only now may this capture represent and suppress the registered attempt row!
            validJoinedAttemptIds.add(explicitAid);
          }
        }

        const computedDiskFixtureSha256 = computedFixtureHashes.get(fixtureId);
        const gate = validateCaptureRecord({
          snapshotWindow, logEntry, duplicateCount: fileDupCount, computedDiskFixtureSha256
        });

        const inspected = inspectSingleFile({
          fullPath, fixture: fx, canaries: manifest.canaries, computedDiskFixtureSha256,
          trustAnchorsPem: opts.trustAnchorsPem, trustEkuCfg: opts.trustEkuCfg, inspectorCli: opts.inspectorCli
        });

        let recordStatus = joinRejectionStatus || gate.status;
        if (!joinRejectionStatus && gate.accepted && !inspected.exifRes.ok) recordStatus = "failed_parser_error";
        const rejectionReason = joinRejectionReason || gate.reason || (!inspected.exifRes.ok ? inspected.exifRes.error : null);

        const repMatch = /^r(\d+)$/i.exec(repToken);
        const replicateIndex = repMatch ? Number(repMatch[1]) : 1;

        const rec = {
          schemaVersion: "3.2.0",
          studyVersion: "2026-2027-v1",
          attemptId,
          recordStatus,
          rejectionReason,
          snapshotWindow,
          capturedAtUtc: logEntry?.capturedAtUtc || null,
          entityType: "platform",
          slug,
          testTier: logEntry?.testTier || "tier1_direct",
          region,
          workflowSurface,
          assetRole,
          fixtureId,
          replicates: { replicateIndex, totalReplicates: 1 },
          sourceFile: `${snapshotWindow}/${slug}/${file}`,
          inputFormat: fx.format,
          outputFormat: inspected.outputFormat,
          formatChanged: inspected.exifRes.ok ? (inspected.outputFormat !== fx.format) : null,
          computedDiskFixtureSha256,
          recordedInputSha256: logEntry?.recordedInputSha256 || null,
          inputHashVerified: Boolean(logEntry?.recordedInputSha256 && logEntry.recordedInputSha256.toLowerCase() === computedDiskFixtureSha256.toLowerCase()),
          outputSha256: inspected.outputSha256,
          bytesIdentical: inspected.bytesIdentical,
          cdnHost: logEntry?.cdnHost || null,
          toolVersionConfig,
          states: {
            container_presence: inspected.c2pa.container_presence,
            cryptographic_signature_status: inspected.c2pa.cryptographic_signature_status,
            trust_anchor_status: inspected.c2pa.trust_anchor_status,
            parser_error_status: inspected.parserErrorStatus,
            test_eligibility_status: recordStatus === "accepted_measured" ? "eligible_measured" : recordStatus
          },
          c2paDetail: {
            signatureCheck: inspected.c2pa.signatureCheck,
            dataHashBindingCheck: inspected.c2pa.dataHashBindingCheck,
            activeManifest: inspected.c2pa.activeManifest,
            issuer: inspected.c2pa.issuer,
            pass1FailureCodes: inspected.c2pa.pass1FailureCodes,
            pass2TrustFailureCodes: inspected.c2pa.pass2TrustFailureCodes
          },
          byteRetention: inspected.byteRetention,
          uiLabelObserved: logEntry?.uiLabelObserved || { checked: false, provenancePinVisible: "not_checked", aiLabelVisible: "not_checked", rawUiText: null },
          partnerProvenanceCheck: logEntry?.testTier === "tier2_partner_verified"
            ? {
                consentRefPresent: Boolean(logEntry.partnerConsentRef),
                licensePresent: Boolean(logEntry.partnerLicense),
                inputSha256Matched: Boolean(logEntry.recordedInputSha256 && logEntry.recordedInputSha256.toLowerCase() === computedDiskFixtureSha256.toLowerCase())
              }
            : null,
          toolErrors: inspected.toolErrors
        };
        records.push(rec);

        // Route into canonical 1-per-registered-attempt units OR explicit anomalies (NEVER inflate counts or erase failed registered attempts!)
        if (joinRejectionStatus === "rejected_duplicate_attempt_id") {
          anomaliesBySnapshot[snapshotWindow].duplicateAttemptCaptures.push({ attemptId, sourceFile: rec.sourceFile, reason: rejectionReason });
        } else if (joinRejectionStatus === "rejected_attempt_join_mismatch" || joinRejectionStatus === "rejected_orphan_attempt_id" || joinRejectionStatus === "rejected_duplicate_log") {
          anomaliesBySnapshot[snapshotWindow].mismatchedOrOrphanCaptures.push({ attemptId, recordStatus, sourceFile: rec.sourceFile, reason: rejectionReason });
        } else if (joinRejectionStatus === "rejected_unlogged") {
          anomaliesBySnapshot[snapshotWindow].unloggedFiles.push({ attemptId, sourceFile: rec.sourceFile, reason: rejectionReason });
        } else {
          attemptUnitsBySnapshot[snapshotWindow].push({
            attemptId, slug, fixtureId, inputFormat: fx.format, workflowSurface,
            bucket: recordStatus === "accepted_measured" ? "measured" : (recordStatus === "failed_parser_error" ? "unknown" : "rejectedInvalid"),
            record: rec
          });
        }
      }
    }

    // Reconcile every registered attempts-log row that did NOT achieve a valid 1:1 capture join
    for (const [aid, aRow] of attemptById.entries()) {
      if (validJoinedAttemptIds.has(aid)) continue;
      const inputFormat = formatFromFixtureId(aRow.fixtureId, fixtureById);
      const dupConflict = (captureCountByAttemptId.get(aid) || 0) > 1;
      const isCaptureOutcome = ALLOWED_CAPTURE_OUTCOMES.has(aRow.outcomeStatus);

      if (dupConflict && isCaptureOutcome) {
        // Registered captured_with_output attempt invalidated by duplicate captures -> counted EXACTLY ONCE as rejectedInvalid!
        attemptUnitsBySnapshot[snapshotWindow].push({
          attemptId: aid, slug: aRow.slug, fixtureId: aRow.fixtureId, inputFormat,
          workflowSurface: aRow.workflowSurface, bucket: "rejectedInvalid", record: null
        });
      } else {
        // Original failed / access-gated / missing-output attempt stays 100% intact (even if a bogus capture tried to hijack its ID!)
        if (isCaptureOutcome) {
          anomaliesBySnapshot[snapshotWindow].missingRegisteredCaptures.push({
            attemptId: aid, slug: aRow.slug, fixtureId: aRow.fixtureId,
            reason: `Registered attempt_id=${aid} declared outcome_status=${aRow.outcomeStatus} but had no valid joined capture on disk`
          });
        }
        const noOut = {
          attemptId: aid,
          snapshotWindow,
          slug: aRow.slug,
          attemptedAtUtc: aRow.attemptedAtUtc,
          region: aRow.region,
          workflowSurface: aRow.workflowSurface,
          assetRole: aRow.assetRole,
          fixtureId: aRow.fixtureId,
          inputFormat,
          outcomeStatus: aRow.outcomeStatus,
          reasonDetail: aRow.reasonDetail
        };
        noOutputAttempts.push(noOut);
        attemptUnitsBySnapshot[snapshotWindow].push({
          attemptId: aid, slug: aRow.slug, fixtureId: aRow.fixtureId, inputFormat,
          workflowSurface: aRow.workflowSurface, bucket: "failedOrNoOutput", record: null
        });
      }
    }
  }

  // Replicate totals
  const repCounts = new Map();
  for (const r of records) {
    const k = `${r.snapshotWindow}|${r.slug}|${r.workflowSurface}|${r.region}|${r.fixtureId}|${r.assetRole}`;
    repCounts.set(k, (repCounts.get(k) || 0) + 1);
  }
  for (const r of records) {
    const k = `${r.snapshotWindow}|${r.slug}|${r.workflowSurface}|${r.region}|${r.fixtureId}|${r.assetRole}`;
    r.replicates.totalReplicates = repCounts.get(k);
  }

  // Paired Pre- vs Post-Jan-1 Deltas ONLY on identical (slug, workflowSurface, region, fixtureId, assetRole)
  const accepted = records.filter((r) => r.recordStatus === "accepted_measured");
  const preMap = new Map(), postMap = new Map();
  for (const r of accepted) {
    const pairKey = `${r.slug}|${r.workflowSurface}|${r.region}|${r.fixtureId}|${r.assetRole}`;
    if (r.snapshotWindow === "pre_effective_baseline_2026_12") preMap.set(pairKey, r);
    if (r.snapshotWindow === "post_jan1_followup_2027_01") postMap.set(pairKey, r);
  }
  const pairedDeltas = [];
  for (const [pairKey, pre] of preMap.entries()) {
    const post = postMap.get(pairKey);
    if (!post) continue;
    pairedDeltas.push({
      pairKey, slug: pre.slug, workflowSurface: pre.workflowSurface, region: pre.region, fixtureId: pre.fixtureId, assetRole: pre.assetRole,
      preCapturedAtUtc: pre.capturedAtUtc, postCapturedAtUtc: post.capturedAtUtc,
      c2paContainerChanged: pre.states.container_presence !== post.states.container_presence,
      c2paSignatureChanged: pre.states.cryptographic_signature_status !== post.states.cryptographic_signature_status,
      iptcDstChanged: pre.byteRetention.iptcDigitalSourceType !== post.byteRetention.iptcDigitalSourceType,
      gpsCanaryChanged: pre.byteRetention.exifGpsCanary !== post.byteRetention.exifGpsCanary,
      thumbCanaryChanged: pre.byteRetention.exifThumbnailCanary !== post.byteRetention.exifThumbnailCanary,
      preStates: pre.states, postStates: post.states
    });
  }

  // Canonical deduplicated 1-unit-per-attempt denominator builder: attempted === measured + failedOrNoOutput + rejectedInvalid + unknown
  const buildUnitSlice = (units, metricIsMeasuredFn = null) => {
    let measured = 0, failedOrNoOutput = 0, rejectedInvalid = 0, unknown = 0;
    for (const u of units) {
      if (u.bucket === "failedOrNoOutput") failedOrNoOutput++;
      else if (u.bucket === "rejectedInvalid") rejectedInvalid++;
      else if (u.bucket === "unknown") unknown++;
      else if (metricIsMeasuredFn && u.record && !metricIsMeasuredFn(u.record)) unknown++;
      else measured++;
    }
    return {
      attempted: measured + failedOrNoOutput + rejectedInvalid + unknown,
      measured,
      failedOrNoOutput,
      rejectedInvalid,
      unknown
    };
  };

  const bySnapshot = {};
  for (const snap of Object.keys(SNAPSHOT_BOUNDS)) {
    const units = attemptUnitsBySnapshot[snap] || [];
    const anom = anomaliesBySnapshot[snap] || {
      duplicateAttemptCaptures: [],
      mismatchedOrOrphanCaptures: [],
      unloggedFiles: [],
      missingRegisteredCaptures: []
    };

    const attemptedSlugs = new Set(units.map((u) => u.slug));
    const measuredSlugs = new Set(units.filter((u) => u.bucket === "measured").map((u) => u.slug));

    const byFormat = {};
    for (const fmt of ["jpeg", "png", "platform_level"]) {
      const fUnits = units.filter((u) => u.inputFormat === fmt);
      if (fmt === "platform_level" && fUnits.length === 0) continue;
      byFormat[fmt] = buildUnitSlice(fUnits);
    }

    const allSurfaces = [...new Set(units.map((u) => u.workflowSurface))].sort();
    const bySurface = {};
    for (const surf of allSurfaces) {
      bySurface[surf] = buildUnitSlice(units.filter((u) => u.workflowSurface === surf));
    }

    const metricSlice = (fixturePred, measuredPred) => buildUnitSlice(
      units.filter((u) => fixturePred(u.fixtureId)),
      measuredPred
    );

    const totals = buildUnitSlice(units);
    bySnapshot[snap] = {
      boundsUtc: SNAPSHOT_BOUNDS[snap],
      platformsAttempted: attemptedSlugs.size,
      platformsMeasured: measuredSlugs.size,
      filesAttempted: totals.attempted,
      filesMeasured: totals.measured,
      filesFailedOrNoOutput: totals.failedOrNoOutput,
      filesRejectedInvalid: totals.rejectedInvalid,
      filesUnknown: totals.unknown,
      rejectedDuplicateCaptureCount: anom.duplicateAttemptCaptures.length,
      rejectedMismatchedOrOrphanCaptureCount: anom.mismatchedOrOrphanCaptures.length,
      rejectedUnloggedFileCount: anom.unloggedFiles.length,
      missingRegisteredCaptureCount: anom.missingRegisteredCaptures.length,
      byFormat,
      bySurface,
      byMetric: {
        cleanControl: metricSlice((id) => id.startsWith("f00"), (r) => r.byteRetention.cleanControlVerified !== "unknown"),
        c2paContainerAndSig: metricSlice((id) => id.startsWith("f01"), (r) => r.states.parser_error_status !== "c2pa_parse_error"),
        c2paTrustAnchor: metricSlice((id) => id.startsWith("f01"), (r) => r.states.trust_anchor_status !== "unknown" && r.states.trust_anchor_status !== "unverifiable"),
        iptcDigitalSourceType: metricSlice((id) => id.startsWith("f01") || id.startsWith("f02"), (r) => r.byteRetention.iptcDigitalSourceType !== "unknown"),
        xmpCanary: metricSlice((id) => id.startsWith("f01") || id.startsWith("f02"), (r) => r.byteRetention.xmpCanary !== "unknown"),
        gpsCanary: metricSlice((id) => id.startsWith("f03"), (r) => r.byteRetention.exifGpsCanary !== "unknown"),
        serialCanary: metricSlice((id) => id.startsWith("f03"), (r) => r.byteRetention.exifDeviceSerialCanary !== "unknown"),
        thumbnailCanary: metricSlice((id) => id.startsWith("f03"), (r) => r.byteRetention.exifThumbnailCanary !== "unknown"),
        promptCanary: metricSlice((id) => id.startsWith("f04"), (r) => r.byteRetention.promptChunksCanary !== "unknown")
      }
    };
  }

  const denominators = {
    policyInventoryTotal: { total: 71, aiTools: 39, socialPlatforms: 20, commercePlatforms: 12, track1AiGeneratorEmpiricalStatus: "DEFERRED_TO_STUDY_2" },
    priorityPlatformCohortCandidates: TOP_12_PLATFORMS.length,
    pairedPrePostExactMatches: pairedDeltas.length,
    bySnapshot
  };

  writeFileSync(join(opts.resultsDir, "denominators.json"), JSON.stringify(denominators, null, 2) + "\n");
  writeFileSync(join(opts.resultsDir, "paired-deltas.json"), JSON.stringify({ generatedAtUtc: new Date().toISOString(), pairedCount: pairedDeltas.length, pairedDeltas }, null, 2) + "\n");
  writeFileSync(join(opts.resultsDir, "study-results.json"), JSON.stringify({
    schemaVersion: "3.2.0",
    studyVersion: "2026-2027-v1",
    generatedAtUtc: new Date().toISOString(),
    sha256ScopeNotice: "SHA-256 proves byte identity after capture only; it does not establish collection provenance.",
    nonLegalNotice: "Container-behavior observations on tested surfaces only; not legal compliance or statutory violation determinations.",
    denominators,
    anomaliesBySnapshot,
    noOutputAttempts,
    records
  }, null, 2) + "\n");

  const rowHeaders = [
    "attempt_id", "record_status", "rejection_reason", "snapshot_window", "slug", "test_tier", "region", "workflow_surface", "asset_role",
    "fixture_id", "replicate", "input_format", "output_format", "format_changed", "input_hash_verified", "bytes_identical",
    "computed_disk_fixture_sha256", "output_sha256", "container_presence", "cryptographic_signature_status",
    "trust_anchor_status", "parser_error_status", "iptc_digital_source_type", "xmp_canary", "exif_gps_canary",
    "exif_serial_canary", "exif_thumbnail_canary", "prompt_chunks_canary", "clean_control_verified",
    "ui_provenance_pin", "ui_ai_label", "raw_ui_text", "cdn_host", "captured_at_utc"
  ];
  writeFileSync(join(opts.resultsDir, "platform-survival-rows.csv"), [
    rowHeaders.join(","),
    ...records.map((r) => [
      r.attemptId, r.recordStatus, r.rejectionReason, r.snapshotWindow, r.slug, r.testTier, r.region, r.workflowSurface, r.assetRole,
      r.fixtureId, `${r.replicates.replicateIndex}/${r.replicates.totalReplicates}`, r.inputFormat, r.outputFormat, r.formatChanged, r.inputHashVerified, r.bytesIdentical,
      r.computedDiskFixtureSha256, r.outputSha256, r.states.container_presence, r.states.cryptographic_signature_status,
      r.states.trust_anchor_status, r.states.parser_error_status, r.byteRetention.iptcDigitalSourceType, r.byteRetention.xmpCanary, r.byteRetention.exifGpsCanary,
      r.byteRetention.exifDeviceSerialCanary, r.byteRetention.exifThumbnailCanary, r.byteRetention.promptChunksCanary, r.byteRetention.cleanControlVerified,
      r.uiLabelObserved.provenancePinVisible, r.uiLabelObserved.aiLabelVisible, r.uiLabelObserved.rawUiText, r.cdnHost, r.capturedAtUtc
    ].map(csvCell).join(","))
  ].join("\n") + "\n");

  const rollupHeaders = [
    "snapshot_window", "slug", "category", "verified_policy_class", "eligibility_or_status",
    "attempts_total", "measured_total", "no_output_total", "f00_clean", "f01_container", "f01_crypto_sig", "f01_trust",
    "f02_iptc_dst", "f03_gps_canary", "f03_serial_canary", "f03_thumb_canary", "f04_prompt_canary"
  ];
  const uniq = (list, fn) => {
    const vals = [...new Set(list.map(fn).filter((v) => v && v !== "not_applicable"))];
    return vals.length === 0 ? "[TO BE MEASURED]" : vals.join("|");
  };
  const rollupRows = [];
  for (const snap of Object.keys(SNAPSHOT_BOUNDS)) {
    const snapUnits = attemptUnitsBySnapshot[snap] || [];
    for (const p of TOP_12_PLATFORMS) {
      const pUnits = snapUnits.filter((u) => u.slug === p.slug);
      const pNoOut = noOutputAttempts.filter((a) => a.snapshotWindow === snap && a.slug === p.slug);
      const pAcc = records.filter((r) => r.snapshotWindow === snap && r.slug === p.slug && r.recordStatus === "accepted_measured");
      if (pAcc.length === 0) {
        const status = pUnits.length > 0 ? (pNoOut[0]?.outcomeStatus || "attempted_zero_accepted") : p.defaultUntested;
        rollupRows.push([snap, p.slug, p.category, p.policyClass, status, pUnits.length, 0, pNoOut.length, "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]", "[TO BE MEASURED]"].map(csvCell).join(","));
      } else {
        rollupRows.push([
          snap, p.slug, p.category, p.policyClass, "eligible_measured", pUnits.length, pAcc.length, pNoOut.length,
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f00")), (r) => r.byteRetention.cleanControlVerified),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f01")), (r) => r.states.container_presence),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f01")), (r) => r.states.cryptographic_signature_status),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f01")), (r) => r.states.trust_anchor_status),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f02") || r.fixtureId.startsWith("f01")), (r) => r.byteRetention.iptcDigitalSourceType),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f03")), (r) => r.byteRetention.exifGpsCanary),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f03")), (r) => r.byteRetention.exifDeviceSerialCanary),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f03")), (r) => r.byteRetention.exifThumbnailCanary),
          uniq(pAcc.filter((r) => r.fixtureId.startsWith("f04")), (r) => r.byteRetention.promptChunksCanary)
        ].map(csvCell).join(","));
      }
    }
  }
  writeFileSync(join(opts.resultsDir, "platform-rollup.csv"), [rollupHeaders.join(","), ...rollupRows].join("\n") + "\n");
  console.log(`Verified ${records.length} output files + ${noOutputAttempts.length} no-output attempts (${accepted.length} accepted_measured, ${pairedDeltas.length} exact pre/post pairs).`);
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  try {
    runMain();
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
}
