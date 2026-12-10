// RemoveDog Study #1 — Offline Synthetic CC0-1.0 Fixture & Control Generator (Rev 3.2)
// Materialized faithfully from docs/seo-hq/PR-STUDY-1-EXECUTION-KIT.md (96/100 PASS).
// Executed offline inside removedog-processor:dev (--network none --read-only).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

function loadSharp() {
  const anchors = [
    join(process.cwd(), "package.json"),
    "/app/processor/package.json",
    "/app/package.json",
    import.meta.url
  ];
  for (const anchor of anchors) {
    try {
      const req = createRequire(anchor);
      return req("sharp");
    } catch {
      // try next resolution anchor
    }
  }
  throw new Error("Unable to resolve 'sharp'. Run inside removedog-processor:dev or from repository root.");
}

export const FIXTURE_SPEC = [
  { id: "f00-jpg", family: "fixture-00-clean-control", file: "fixture-00-clean-control.jpg", format: "jpeg", deterministicBytes: true,  expects: { cleanControl: true,  c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f00-png", family: "fixture-00-clean-control", file: "fixture-00-clean-control.png", format: "png",  deterministicBytes: true,  expects: { cleanControl: true,  c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f01-jpg", family: "fixture-01-c2pa-signed",   file: "fixture-01-c2pa-signed.jpg",   format: "jpeg", deterministicBytes: false, expects: { cleanControl: false, c2pa: true,  iptcDigitalSourceType: true,  xmp: true,  exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f01-png", family: "fixture-01-c2pa-signed",   file: "fixture-01-c2pa-signed.png",   format: "png",  deterministicBytes: false, expects: { cleanControl: false, c2pa: true,  iptcDigitalSourceType: true,  xmp: true,  exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f02-jpg", family: "fixture-02-iptc-xmp-only", file: "fixture-02-iptc-xmp-only.jpg", format: "jpeg", deterministicBytes: true,  expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: true,  xmp: true,  exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f02-png", family: "fixture-02-iptc-xmp-only", file: "fixture-02-iptc-xmp-only.png", format: "png",  deterministicBytes: true,  expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: true,  xmp: true,  exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: false } },
  { id: "f03-jpg", family: "fixture-03-exif-gps-privacy", file: "fixture-03-exif-gps-privacy.jpg", format: "jpeg", deterministicBytes: true, expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: true, exifSerial: true, exifThumbnail: true, promptChunks: false } },
  { id: "f03-png", family: "fixture-03-exif-gps-privacy", file: "fixture-03-exif-gps-privacy.png", format: "png",  deterministicBytes: true, expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: true, exifSerial: true, exifThumbnail: true, promptChunks: false } },
  { id: "f04-png", family: "fixture-04-prompt-chunks", file: "fixture-04-prompt-chunks.png", format: "png",  deterministicBytes: true,  expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: true } },
  { id: "f04-jpg", family: "fixture-04-prompt-chunks", file: "fixture-04-prompt-chunks.jpg", format: "jpeg", deterministicBytes: true,  expects: { cleanControl: false, c2pa: false, iptcDigitalSourceType: false, xmp: false, exifGps: false, exifSerial: false, exifThumbnail: false, promptChunks: true } }
];

const A1111_PARAMS = [
  "A minimalist ceramic coffee mug on a white wooden table, natural daylight, studio product photograph",
  "Negative prompt: watermark, blurry",
  "Steps: 28, Sampler: DPM++ 2M Karras, CFG scale: 7, Seed: 20261209, Size: 1600x900, Model: synthetic_benchmark_v1"
].join("\n");

const COMFY_PROMPT = JSON.stringify({
  "1": { class_type: "CheckpointLoaderSimple", inputs: { ckpt_name: "synthetic_benchmark_v1.safetensors" } },
  "2": { class_type: "CLIPTextEncode", inputs: { text: "A minimalist ceramic coffee mug on a white wooden table" } },
  "3": { class_type: "KSampler", inputs: { seed: 20261209, steps: 28, cfg: 7, sampler_name: "dpmpp_2m" } }
});

const COMFY_WORKFLOW = JSON.stringify({
  last_node_id: 3,
  last_link_id: 2,
  nodes: [{ id: 1, type: "CheckpointLoaderSimple" }, { id: 3, type: "KSampler", widgets_values: [20261209, "fixed", 28, 7] }],
  version: 0.4
});

const ZTXT_COMMENT = "removedog-ztxt-prompt-canary-2026";

const C_ENV = { ...process.env, LC_ALL: "C" };

export function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c ^= buf[i];
    for (let k = 0; k < 8; k++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1));
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function pngChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

export function insertBeforeFirstIdat(pngBuf, chunks) {
  let offset = 8;
  while (offset + 12 <= pngBuf.length) {
    const len = pngBuf.readUInt32BE(offset);
    const type = pngBuf.subarray(offset + 4, offset + 8).toString("ascii");
    if (type === "IDAT") {
      return Buffer.concat([pngBuf.subarray(0, offset), ...chunks, pngBuf.subarray(offset)]);
    }
    offset += 12 + len;
  }
  throw new Error("PNG IDAT chunk not found");
}

function runCmd(bin, args) {
  return execFileSync(bin, args, {
    encoding: "utf8",
    env: C_ENV,
    maxBuffer: 10 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"]
  });
}

function generateTestCerts(certsDir, workTmp) {
  mkdirSync(certsDir, { recursive: true });
  const rootKey = join(certsDir, "test-root-ca.key");
  const rootCrt = join(certsDir, "test-root-ca.crt");
  const signerKey = join(certsDir, "test-signer.key");
  const signerCrt = join(certsDir, "test-signer.crt");
  const signerChain = join(certsDir, "test-signer-chain.pem");
  const unrelatedCrt = join(certsDir, "unrelated-root-ca.crt");
  const ekuCfg = join(certsDir, "c2pa-eku.cfg");

  const signerCsr = join(workTmp, "test-signer.csr");
  const leafExt = join(workTmp, "leaf.ext");
  const caSrl = join(workTmp, "ca.srl");
  const unrelatedKey = join(workTmp, "unrelated-ca.key");

  // 1) Clearly labeled offline research ES256 Root CA
  runCmd("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", rootKey]);
  runCmd("openssl", [
    "req", "-x509", "-new", "-key", rootKey, "-sha256", "-days", "365",
    "-subj", "/CN=RemoveDog Research Test Root CA/O=RemoveDog Research (TEST ONLY)",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", rootCrt
  ]);

  // 2) Clearly labeled offline research ES256 Fixture Signer leaf cert
  runCmd("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", signerKey]);
  runCmd("openssl", [
    "req", "-new", "-key", signerKey,
    "-subj", "/CN=RemoveDog Research Fixture Signer/O=RemoveDog Research (TEST ONLY)",
    "-out", signerCsr
  ]);
  writeFileSync(leafExt, [
    "basicConstraints=critical,CA:FALSE",
    "keyUsage=critical,digitalSignature",
    "extendedKeyUsage=emailProtection",
    "subjectKeyIdentifier=hash",
    "authorityKeyIdentifier=keyid,issuer"
  ].join("\n") + "\n");
  runCmd("openssl", [
    "x509", "-req", "-in", signerCsr,
    "-CA", rootCrt, "-CAkey", rootKey,
    "-CAcreateserial", "-CAserial", caSrl,
    "-out", signerCrt, "-days", "365", "-sha256",
    "-extfile", leafExt
  ]);
  writeFileSync(signerChain, Buffer.concat([readFileSync(signerCrt), readFileSync(rootCrt)]));

  // 3) Unrelated Root CA (negative trust control) + C2PA EKU config
  runCmd("openssl", ["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", unrelatedKey]);
  runCmd("openssl", [
    "req", "-x509", "-new", "-key", unrelatedKey, "-sha256", "-days", "365",
    "-subj", "/CN=Unrelated Benchmark Anchor CA/O=Negative Control",
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-out", unrelatedCrt
  ]);
  writeFileSync(ekuCfg, "1.3.6.1.5.5.7.3.4\n");

  return { rootCrt, signerKey, signerChain, unrelatedCrt, ekuCfg };
}

export function buildControlBinaries({ outDir, controlsDir }) {
  mkdirSync(controlsDir, { recursive: true });
  const cleanSrc = join(outDir, "fixture-00-clean-control.jpg");
  const signedSrc = join(outDir, "fixture-01-c2pa-signed.jpg");

  const ctrlClean = join(controlsDir, "f00-jpg__direct__ctrl-clean-absent__r1.jpg");
  const ctrlHealthy = join(controlsDir, "f01-jpg__direct__ctrl-healthy-signed__r1.jpg");
  const ctrlTampered = join(controlsDir, "f01-jpg__deriv__ctrl-tampered-hash__r1.jpg");
  const ctrlCorrupt = join(controlsDir, "f01-jpg__deriv__ctrl-corrupt-jumbf__r1.jpg");

  copyFileSync(cleanSrc, ctrlClean);
  copyFileSync(signedSrc, ctrlHealthy);
  copyFileSync(signedSrc, ctrlTampered);

  // Tamper post-sign EXIF software tag -> preserves C2PA container, invalidates dataHash binding
  runCmd("exiftool", ["-q", "-overwrite_original", "-IFD0:Software=TamperControlTest", ctrlTampered]);

  // Corrupt 20 bytes inside c2pa.claim payload -> local inspector still sees JUMBF/APP11 candidate, c2patool parse fails
  const corruptBuf = Buffer.from(readFileSync(signedSrc));
  const claimIdx = corruptBuf.indexOf(Buffer.from("c2pa.claim", "ascii"));
  if (claimIdx <= 0) {
    throw new Error("Could not locate c2pa.claim marker inside fixture-01-c2pa-signed.jpg");
  }
  for (let i = claimIdx + 16; i < claimIdx + 36; i++) {
    corruptBuf[i] ^= 0xff;
  }
  writeFileSync(ctrlCorrupt, corruptBuf);
  for (const p of [ctrlClean, ctrlHealthy, ctrlTampered, ctrlCorrupt]) {
    chmodSync(p, 0o644);
  }

  return [
    "f00-jpg__direct__ctrl-clean-absent__r1.jpg",
    "f01-jpg__direct__ctrl-healthy-signed__r1.jpg",
    "f01-jpg__deriv__ctrl-tampered-hash__r1.jpg",
    "f01-jpg__deriv__ctrl-corrupt-jumbf__r1.jpg"
  ];
}

export async function generateStudyFixtures({
  outDir = "/out",
  certsDir = "/certs",
  controlsDir = "",
  tmpBaseDir = "/tmp"
} = {}) {
  const sharp = loadSharp();
  mkdirSync(outDir, { recursive: true });
  const workTmp = mkdtempSync(join(tmpBaseDir, "study1-gen-"));

  try {
    // 1) Generate offline labeled research ES256 Root CA + Signer + Unrelated Root CA + EKU config
    const certs = generateTestCerts(certsDir, workTmp);

    // 2) Synthesize 1600x900 synthetic geometric canvas (CC0-1.0, zero faces/PII/copyrighted art)
    const canvasPng = await sharp({
      create: { width: 1600, height: 900, channels: 3, background: { r: 28, g: 52, b: 92 } }
    })
      .composite([
        { input: { create: { width: 700, height: 420, channels: 3, background: { r: 232, g: 184, b: 56 } } }, left: 120, top: 120 },
        { input: { create: { width: 520, height: 420, channels: 3, background: { r: 52, g: 168, b: 132 } } }, left: 960, top: 360 }
      ])
      .png({ compressionLevel: 9 })
      .toBuffer();

    const f00Jpg = join(outDir, "fixture-00-clean-control.jpg");
    const f00Png = join(outDir, "fixture-00-clean-control.png");
    await sharp(canvasPng).jpeg({ quality: 92, chromaSubsampling: "4:4:4" }).toFile(f00Jpg);
    writeFileSync(f00Png, canvasPng);

    // 160x90 EXIF thumbnail canary
    const thumbBuf = await sharp(canvasPng).resize(160, 90).jpeg({ quality: 75 }).toBuffer();
    const thumbPath = join(workTmp, "thumb.jpg");
    writeFileSync(thumbPath, thumbBuf);

    // Fixture 04 PNG: 4 prompt chunks strictly BEFORE first IDAT (zero ExifTool:Warning)
    const promptChunks = [
      pngChunk("tEXt", Buffer.concat([Buffer.from("parameters", "latin1"), Buffer.from([0]), Buffer.from(A1111_PARAMS, "latin1")])),
      pngChunk("tEXt", Buffer.concat([Buffer.from("prompt", "latin1"), Buffer.from([0]), Buffer.from(COMFY_PROMPT, "latin1")])),
      pngChunk("iTXt", Buffer.concat([Buffer.from("workflow", "latin1"), Buffer.from([0]), Buffer.from([1, 0, 0, 0]), deflateSync(Buffer.from(COMFY_WORKFLOW, "utf8"), { level: 9 })])),
      pngChunk("zTXt", Buffer.concat([Buffer.from("Comment", "latin1"), Buffer.from([0]), Buffer.from([0]), deflateSync(Buffer.from(ZTXT_COMMENT, "latin1"), { level: 9 })]))
    ];
    writeFileSync(join(outDir, "fixture-04-prompt-chunks.png"), insertBeforeFirstIdat(canvasPng, promptChunks));

    const canaries = {
      digitalSourceType: "http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia",
      xmpF01: {
        description: "RemoveDog 2026-2027 Synthetic C2PA Fixture 01 (CC0-1.0)",
        credit: "RemoveDog Research (CC0-1.0)"
      },
      xmpF02: {
        description: "RemoveDog 2026-2027 Synthetic IPTC/XMP Fixture 02 (CC0-1.0)",
        credit: "RemoveDog Research (CC0-1.0)",
        creatorTool: "RemoveDog Synthetic Benchmark Generator 2.0",
        rights: "CC0 1.0 Universal (Public Domain Dedication)"
      },
      gps: { lat: 0, latRef: "N", lon: 0, lonRef: "E", alt: 0, altRef: 0 },
      cameraCanary: {
        make: "SyntheticTestCam",
        model: "RemoveDog-Canary-2026",
        software: "SyntheticEditor 1.0",
        artist: "Synthetic Test Creator (CC0)",
        serialNumber: "SYNTH-TEST-000001",
        userComment: "privacy-canary-removedog-2026"
      },
      thumbSha256: createHash("sha256").update(thumbBuf).digest("hex"),
      a1111Params: A1111_PARAMS,
      comfyPrompt: COMFY_PROMPT,
      comfyWorkflow: COMFY_WORKFLOW,
      ztxtComment: ZTXT_COMMENT
    };

    // 3) Fixture 01: ExifTool FIRST, c2patool 0.9.12 SECOND
    const f1PreJpg = join(workTmp, "f1-pre.jpg");
    const f1PrePng = join(workTmp, "f1-pre.png");
    copyFileSync(f00Jpg, f1PreJpg);
    copyFileSync(f00Png, f1PrePng);

    runCmd("exiftool", [
      "-q", "-overwrite_original",
      `-XMP-iptcExt:DigitalSourceType=${canaries.digitalSourceType}`,
      `-XMP-dc:Description=${canaries.xmpF01.description}`,
      `-XMP-photoshop:Credit=${canaries.xmpF01.credit}`,
      `-IPTC:Credit=${canaries.xmpF01.credit}`,
      f1PreJpg
    ]);
    runCmd("exiftool", [
      "-q", "-overwrite_original",
      `-XMP-iptcExt:DigitalSourceType=${canaries.digitalSourceType}`,
      `-XMP-dc:Description=${canaries.xmpF01.description}`,
      `-XMP-photoshop:Credit=${canaries.xmpF01.credit}`,
      f1PrePng
    ]);

    const manifest01Path = join(outDir, "manifest-01.json");
    writeFileSync(manifest01Path, JSON.stringify({
      alg: "es256",
      private_key: certs.signerKey,
      sign_cert: certs.signerChain,
      claim_generator: "removedog_benchmark_harness/3.1",
      title: "RemoveDog Synthetic C2PA Fixture 01 (CC0-1.0)",
      assertions: [
        {
          label: "c2pa.actions",
          data: {
            actions: [
              {
                action: "c2pa.created",
                digitalSourceType: canaries.digitalSourceType,
                softwareAgent: "RemoveDog Synthetic Benchmark Generator 3.1"
              }
            ]
          }
        }
      ]
    }, null, 2) + "\n");

    runCmd("c2patool", [f1PreJpg, "-m", manifest01Path, "-o", join(outDir, "fixture-01-c2pa-signed.jpg"), "-f"]);
    runCmd("c2patool", [f1PrePng, "-m", manifest01Path, "-o", join(outDir, "fixture-01-c2pa-signed.png"), "-f"]);

    // 4) Fixture 02: IPTC + XMP only (zero C2PA)
    const f02Jpg = join(outDir, "fixture-02-iptc-xmp-only.jpg");
    const f02Png = join(outDir, "fixture-02-iptc-xmp-only.png");
    copyFileSync(f00Jpg, f02Jpg);
    copyFileSync(f00Png, f02Png);

    runCmd("exiftool", [
      "-q", "-overwrite_original",
      `-XMP-iptcExt:DigitalSourceType=${canaries.digitalSourceType}`,
      `-IPTC:Credit=${canaries.xmpF02.credit}`,
      `-XMP-photoshop:Credit=${canaries.xmpF02.credit}`,
      `-XMP-xmp:CreatorTool=${canaries.xmpF02.creatorTool}`,
      `-XMP-dc:Rights=${canaries.xmpF02.rights}`,
      `-XMP-dc:Description=${canaries.xmpF02.description}`,
      f02Jpg
    ]);
    runCmd("exiftool", [
      "-q", "-overwrite_original",
      `-XMP-iptcExt:DigitalSourceType=${canaries.digitalSourceType}`,
      `-XMP-photoshop:Credit=${canaries.xmpF02.credit}`,
      `-XMP-xmp:CreatorTool=${canaries.xmpF02.creatorTool}`,
      `-XMP-dc:Rights=${canaries.xmpF02.rights}`,
      `-XMP-dc:Description=${canaries.xmpF02.description}`,
      f02Png
    ]);

    // 5) Fixture 03: Synthetic EXIF + Null-Island GPS (0,0) + Serial (0xA431) + Hashed 160x90 Thumbnail
    const f03Jpg = join(outDir, "fixture-03-exif-gps-privacy.jpg");
    const f03Png = join(outDir, "fixture-03-exif-gps-privacy.png");
    copyFileSync(f00Jpg, f03Jpg);
    copyFileSync(f00Png, f03Png);

    runCmd("exiftool", [
      "-q", "-overwrite_original",
      "-GPSLatitude=0", "-GPSLatitudeRef=N",
      "-GPSLongitude=0", "-GPSLongitudeRef=E",
      "-GPSAltitude=0", "-GPSAltitudeRef=0",
      `-IFD0:Make=${canaries.cameraCanary.make}`,
      `-IFD0:Model=${canaries.cameraCanary.model}`,
      `-IFD0:Software=${canaries.cameraCanary.software}`,
      `-IFD0:Artist=${canaries.cameraCanary.artist}`,
      `-ExifIFD:SerialNumber=${canaries.cameraCanary.serialNumber}`,
      `-ExifIFD:UserComment=${canaries.cameraCanary.userComment}`,
      "-ExifIFD:DateTimeOriginal=2026:12:09 00:00:00",
      `-ThumbnailImage<=${thumbPath}`,
      f03Jpg, f03Png
    ]);

    // 6) Fixture 04 JPEG counterpart: exact A1111 parameters in ExifIFD:UserComment
    const f04Jpg = join(outDir, "fixture-04-prompt-chunks.jpg");
    copyFileSync(f00Jpg, f04Jpg);
    runCmd("exiftool", [
      "-q", "-overwrite_original",
      `-ExifIFD:UserComment=${A1111_PARAMS}`,
      f04Jpg
    ]);

    // 7) Emit canonical 10-file manifest.sha256.json (+ identical manifest.json alias) & SHA256SUMS.txt
    const fixtures = FIXTURE_SPEC.map((entry) => {
      const fullPath = join(outDir, entry.file);
      chmodSync(fullPath, 0o644);
      const buf = readFileSync(fullPath);
      return {
        ...entry,
        byteLength: buf.length,
        width: 1600,
        height: 900,
        sha256: createHash("sha256").update(buf).digest("hex")
      };
    });

    const manifestPayload = {
      schemaVersion: "3.1.0",
      studyVersion: "2026-2027-v1",
      license: "CC0-1.0",
      fixtureCount: fixtures.length,
      generatedAtUtc: new Date().toISOString(),
      sha256Note: "SHA-256 digests establish byte identity of these fixtures; they do not establish collection provenance of external captures.",
      tools: {
        exiftoolVersion: runCmd("exiftool", ["-ver"]).trim(),
        c2patoolVersion: runCmd("c2patool", ["--version"]).trim(),
        nodeVersion: process.version
      },
      canaries,
      fixtures
    };

    const manifestJson = JSON.stringify(manifestPayload, null, 2) + "\n";
    writeFileSync(join(outDir, "manifest.sha256.json"), manifestJson);
    writeFileSync(join(outDir, "manifest.json"), manifestJson);
    writeFileSync(join(outDir, "SHA256SUMS.txt"), fixtures.map((f) => `${f.sha256}  ${f.file}`).join("\n") + "\n");

    // 8) Optionally generate the 4 control binaries covering all 5 named verifier outcomes
    let controlsGenerated = [];
    if (controlsDir) {
      controlsGenerated = buildControlBinaries({ outDir, controlsDir });
    }

    return { manifestPayload, controlsGenerated };
  } finally {
    if (existsSync(workTmp)) {
      rmSync(workTmp, { recursive: true, force: true });
    }
  }
}

function parseCliArgs(argv) {
  const opts = {
    outDir: "/out",
    certsDir: "/certs",
    controlsDir: "",
    tmpBaseDir: "/tmp"
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], v = argv[i + 1];
    if (a === "--out-dir" || a === "--fixtures-dir") { opts.outDir = v; i++; }
    else if (a === "--certs-dir") { opts.certsDir = v; i++; }
    else if (a === "--controls-dir") { opts.controlsDir = v; i++; }
    else if (a === "--tmp-dir") { opts.tmpBaseDir = v; i++; }
  }
  return opts;
}

async function runMain() {
  const opts = parseCliArgs(process.argv.slice(2));
  const { manifestPayload, controlsGenerated } = await generateStudyFixtures(opts);
  const ctrlMsg = controlsGenerated.length > 0 ? ` + ${controlsGenerated.length} control binaries (5 named outcomes)` : "";
  console.log(`Generated ${manifestPayload.fixtureCount} CC0-1.0 fixtures + offline test CA + manifest.sha256.json + manifest.json + SHA256SUMS.txt${ctrlMsg}.`);
}

if (process.argv[1] && resolve(fileURLToPath(import.meta.url)) === resolve(process.argv[1])) {
  runMain().catch((err) => {
    console.error(err instanceof Error ? err.stack || err.message : String(err));
    process.exit(1);
  });
}
