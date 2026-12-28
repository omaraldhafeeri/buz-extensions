#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { validateManifestObject } from "./validate.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const USER_AGENT = "buz-extensions-updater/1.0 (+https://github.com/omaraldhafeeri/buz-extensions)";
const SHA256_RE = /^[a-f0-9]{64}$/;

async function fetchJson(url) {
  const res = await fetch(url, {
    headers: {
      "User-Agent": USER_AGENT,
      Accept: "application/json",
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return res.json();
}

async function fetchText(url) {
  const res = await fetch(url, {
    headers: { "User-Agent": USER_AGENT },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return res.text();
}

/**
 * Parses standard SHA256SUMS / SHASUMS256.txt files into a Map<filename, sha256>.
 */
export function parseShasums256(text) {
  const map = new Map();
  for (const rawLine of String(text || "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^([a-fA-F0-9]{64})\s+\*?(.+)$/.exec(line);
    if (match) {
      const hash = match[1].toLowerCase();
      const filename = path.posix.basename(match[2].trim());
      map.set(filename, hash);
    }
  }
  return map;
}

/**
 * Parses rustup release-stable.toml to extract the stable version string.
 */
export function parseRustupReleaseToml(tomlText) {
  const match = /^\s*version\s*=\s*"([^"]+)"/m.exec(String(tomlText || ""));
  return match ? match[1].trim() : null;
}

/**
 * Selects the latest stable Go release and maps all 6 Buz platform keys.
 */
export function selectLatestGoRelease(releases) {
  const stable = (Array.isArray(releases) ? releases : []).find((r) => r && r.stable === true);
  if (!stable || typeof stable.version !== "string") {
    throw new Error("No stable Go release found in upstream feed");
  }
  const version = stable.version.replace(/^go/, "");
  const files = Array.isArray(stable.files) ? stable.files : [];

  const targetMap = [
    ["windows-x86_64", "windows", "amd64", "archive", "zip"],
    ["windows-aarch64", "windows", "arm64", "archive", "zip"],
    ["linux-x86_64", "linux", "amd64", "archive", "tar.gz"],
    ["linux-aarch64", "linux", "arm64", "archive", "tar.gz"],
    ["macos-aarch64", "darwin", "arm64", "archive", "tar.gz"],
    ["macos-x86_64", "darwin", "amd64", "archive", "tar.gz"],
  ];

  const platforms = {};
  for (const [buzKey, os, arch, kind, ext] of targetMap) {
    const f = files.find(
      (item) =>
        item.os === os &&
        item.arch === arch &&
        item.kind === kind &&
        typeof item.filename === "string" &&
        item.filename.endsWith(`.${ext}`)
    );
    if (!f || !SHA256_RE.test(f.sha256 || "")) {
      throw new Error(`Go ${version}: missing verified file for ${buzKey}`);
    }
    platforms[buzKey] = {
      url: `https://go.dev/dl/${f.filename}`,
      sha256: f.sha256.toLowerCase(),
      archive_type: ext,
      bin_subpath: "go/bin",
      strip_components: 0,
    };
  }

  return { version, platforms };
}

/**
 * Selects the latest Node.js LTS release from https://nodejs.org/dist/index.json.
 */
export function selectLatestNodeLts(indexEntries, shasumsMap) {
  const ltsEntry = (Array.isArray(indexEntries) ? indexEntries : []).find(
    (entry) => entry && entry.lts && entry.lts !== false && typeof entry.version === "string"
  );
  if (!ltsEntry) {
    throw new Error("No active Node.js LTS release found in upstream feed");
  }
  const tag = ltsEntry.version; // e.g. "v24.24.0"
  const version = tag.replace(/^v/, "");
  const checksumUrl = `https://nodejs.org/dist/${tag}/SHASUMS256.txt`;

  const targets = [
    ["windows-x86_64", `node-${tag}-win-x64.zip`, "zip", `node-${tag}-win-x64`],
    ["windows-aarch64", `node-${tag}-win-arm64.zip`, "zip", `node-${tag}-win-arm64`],
    ["linux-x86_64", `node-${tag}-linux-x64.tar.xz`, "tar.xz", `node-${tag}-linux-x64/bin`],
    ["linux-aarch64", `node-${tag}-linux-arm64.tar.xz`, "tar.xz", `node-${tag}-linux-arm64/bin`],
    ["macos-aarch64", `node-${tag}-darwin-arm64.tar.gz`, "tar.gz", `node-${tag}-darwin-arm64/bin`],
    ["macos-x86_64", `node-${tag}-darwin-x64.tar.gz`, "tar.gz", `node-${tag}-darwin-x64/bin`],
  ];

  const platforms = {};
  for (const [buzKey, filename, archiveType, binSubpath] of targets) {
    const sha256 = shasumsMap?.get(filename);
    const entry = {
      url: `https://nodejs.org/dist/${tag}/${filename}`,
      checksum_url: checksumUrl,
      checksum_filename: filename,
      archive_type: archiveType,
      bin_subpath: binSubpath,
      strip_components: 0,
    };
    if (sha256 && SHA256_RE.test(sha256)) {
      entry.sha256 = sha256;
    }
    platforms[buzKey] = entry;
  }

  return {
    version,
    released_at: typeof ltsEntry.date === "string" ? ltsEntry.date : new Date().toISOString().slice(0, 10),
    platforms,
  };
}

/**
 * Selects the latest Eclipse Temurin LTS assets from Adoptium API v3.
 */
export function selectLatestJavaTemurin(assets) {
  const list = Array.isArray(assets) ? assets : [];
  const targets = [
    ["windows-x86_64", "windows", "x64", "zip"],
    ["windows-aarch64", "windows", "aarch64", "zip"],
    ["linux-x86_64", "linux", "x64", "tar.gz"],
    ["linux-aarch64", "linux", "aarch64", "tar.gz"],
    ["macos-aarch64", "mac", "aarch64", "tar.gz"],
    ["macos-x86_64", "mac", "x64", "tar.gz"],
  ];

  let version = null;
  let releasedAt = null;
  const platforms = {};

  for (const [buzKey, os, arch, archiveType] of targets) {
    const hit = list.find(
      (a) =>
        a?.binary?.os === os &&
        a?.binary?.architecture === arch &&
        a?.binary?.image_type === "jdk" &&
        a?.binary?.package?.link
    );
    if (!hit) continue;
    const pkg = hit.binary.package;
    const semver = hit.version?.semver || hit.release_name?.replace(/^jdk-/, "") || "25";
    if (!version) version = semver;
    if (!releasedAt && typeof hit.binary.updated_at === "string") {
      releasedAt = hit.binary.updated_at.slice(0, 10);
    }
    const binSubpath =
      os === "mac"
        ? `jdk-${semver}/Contents/Home/bin`
        : `jdk-${semver}/bin`;
    const entry = {
      url: pkg.link,
      archive_type: archiveType,
      bin_subpath: binSubpath,
      strip_components: 0,
    };
    if (pkg.checksum && SHA256_RE.test(pkg.checksum)) {
      entry.sha256 = pkg.checksum.toLowerCase();
    }
    if (pkg.checksum_link) {
      entry.checksum_url = pkg.checksum_link;
      entry.checksum_filename = pkg.name;
    }
    platforms[buzKey] = entry;
  }

  if (!version || Object.keys(platforms).length === 0) {
    throw new Error("No valid Temurin JDK assets found in Adoptium feed");
  }
  return {
    version,
    released_at: releasedAt || new Date().toISOString().slice(0, 10),
    platforms,
  };
}

/**
 * Selects the latest astral-sh/python-build-standalone release for a given minor prefix (e.g. "3.14").
 */
export function selectLatestPythonStandalone(release, minorPrefix = "3.14") {
  const tag = release?.tag_name;
  const assets = Array.isArray(release?.assets) ? release.assets : [];
  if (!tag || assets.length === 0) {
    throw new Error("Invalid python-build-standalone release payload");
  }

  const re = new RegExp(`^cpython-(${minorPrefix.replace(".", "\\.")}\\.\\d+)\\+${tag}-([^.]+)-install_only_stripped\\.tar\\.gz$`);
  const tripleToBuz = {
    "x86_64-pc-windows-msvc": ["windows-x86_64", "python"],
    "aarch64-pc-windows-msvc": ["windows-aarch64", "python"],
    "x86_64-unknown-linux-gnu": ["linux-x86_64", "python/bin"],
    "aarch64-unknown-linux-gnu": ["linux-aarch64", "python/bin"],
    "aarch64-apple-darwin": ["macos-aarch64", "python/bin"],
    "x86_64-apple-darwin": ["macos-x86_64", "python/bin"],
  };

  let pyVer = null;
  const platforms = {};

  for (const asset of assets) {
    const m = re.exec(asset.name || "");
    if (!m) continue;
    const [, ver, triple] = m;
    const mapped = tripleToBuz[triple];
    if (!mapped) continue;
    const [buzKey, binSubpath] = mapped;
    pyVer = ver;
    const shaAsset = assets.find((a) => a.name === `${asset.name}.sha256`);
    const entry = {
      url: asset.browser_download_url,
      archive_type: "tar.gz",
      bin_subpath: binSubpath,
      strip_components: 0,
    };
    if (shaAsset?.browser_download_url) {
      entry.checksum_url = shaAsset.browser_download_url;
      entry.checksum_filename = asset.name;
    }
    platforms[buzKey] = entry;
  }

  if (!pyVer || Object.keys(platforms).length === 0) {
    throw new Error(`No matching Python ${minorPrefix}.x standalone builds found in release ${tag}`);
  }
  const releasedAt =
    typeof release.published_at === "string"
      ? release.published_at.slice(0, 10)
      : new Date().toISOString().slice(0, 10);

  return {
    version: `${pyVer}+${tag}`,
    released_at: releasedAt,
    platforms,
  };
}

/**
 * Merges upstream update into an existing manifest and verifies Zero-Trust validity
 * before returning the updated manifest object.
 */
export function buildUpdatedManifest(existingManifest, update, expectedId) {
  const next = {
    ...existingManifest,
    version: update.version,
    released_at: update.released_at || new Date().toISOString().slice(0, 10),
    platforms: {
      ...existingManifest.platforms,
      ...update.platforms,
    },
  };
  const errors = validateManifestObject(next, expectedId);
  if (errors.length > 0) {
    throw new Error(`Zero-Trust validation rejected update for '${expectedId}': ${errors.join("; ")}`);
  }
  return next;
}

async function fetchUpdateForLanguage(langId) {
  switch (langId) {
    case "go": {
      const releases = await fetchJson("https://go.dev/dl/?mode=json");
      return selectLatestGoRelease(releases);
    }
    case "nodejs": {
      const entries = await fetchJson("https://nodejs.org/dist/index.json");
      const lts = entries.find((e) => e && e.lts && e.lts !== false);
      if (!lts) throw new Error("No Node.js LTS found");
      const shasumsText = await fetchText(`https://nodejs.org/dist/${lts.version}/SHASUMS256.txt`);
      return selectLatestNodeLts(entries, parseShasums256(shasumsText));
    }
    case "java": {
      const assets = await fetchJson(
        "https://api.adoptium.net/v3/assets/latest/25/hotspot?image_type=jdk"
      );
      return selectLatestJavaTemurin(assets);
    }
    case "python": {
      const release = await fetchJson(
        "https://api.github.com/repos/astral-sh/python-build-standalone/releases/latest"
      );
      return selectLatestPythonStandalone(release, "3.14");
    }
    case "rust": {
      const toml = await fetchText("https://static.rust-lang.org/rustup/release-stable.toml");
      const version = parseRustupReleaseToml(toml);
      if (!version) throw new Error("Could not parse rustup version from release-stable.toml");
      return {
        version,
        released_at: new Date().toISOString().slice(0, 10),
        platforms: {},
      };
    }
    default:
      return null;
  }
}

async function main() {
  const args = process.argv.slice(2);
  const apply = args.includes("--apply");
  const langArg = args.find((a) => a.startsWith("--lang="));
  const selectedLangs = langArg
    ? langArg.slice("--lang=".length).split(",").map((s) => s.trim()).filter(Boolean)
    : ["go", "nodejs", "java", "python", "rust"];

  const summary = [];
  for (const langId of selectedLangs) {
    const manifestPath = path.join(REPO_ROOT, "languages", langId, "manifest.json");
    if (!fs.existsSync(manifestPath)) {
      console.warn(`[skip] languages/${langId}/manifest.json not found`);
      continue;
    }
    const current = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    try {
      const update = await fetchUpdateForLanguage(langId);
      if (!update) continue;
      if (update.version === current.version) {
        console.log(`[up-to-date] ${langId}: ${current.version}`);
        continue;
      }
      const next = buildUpdatedManifest(current, update, langId);
      summary.push({ langId, from: current.version, to: next.version });
      if (apply) {
        fs.writeFileSync(manifestPath, JSON.stringify(next, null, 2) + "\n", "utf8");
        console.log(`[updated] ${langId}: ${current.version} -> ${next.version}`);
      } else {
        console.log(`[dry-run] ${langId}: ${current.version} -> ${next.version}`);
      }
    } catch (err) {
      console.error(`[error] ${langId}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  console.log(
    summary.length > 0
      ? `Language update check finished: ${summary.length} update(s) ${apply ? "applied" : "available"}.`
      : "Language update check finished: all checked toolchains are up to date."
  );
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
