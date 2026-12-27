#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export const TRUSTED_HOSTS = new Set([
  "go.dev",
  "github.com",
  "static.rust-lang.org",
  "adoptium.net",
  "api.adoptium.net",
  "llvm.org",
  "www.rust-lang.org",
  "nodejs.org",
]);

export const FORBIDDEN_EXTENSIONS = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ps1",
  ".bat",
  ".cmd",
  ".exe",
  ".msi",
  ".pkg",
  ".dll",
  ".so",
  ".dylib",
  ".py",
  ".rb",
]);

const VALID_PLATFORMS = new Set([
  "windows-x86_64",
  "windows-aarch64",
  "linux-x86_64",
  "linux-aarch64",
  "macos-x86_64",
  "macos-aarch64",
]);

const VALID_ARCHIVE_TYPES = new Set(["zip", "tar.gz", "tar.xz", "binary"]);
const VALID_CATEGORIES = new Set(["language", "theme", "mentor", "tool", "agent"]);
const SHA256_RE = /^[a-f0-9]{64}$/;
const ID_RE = /^[a-z0-9][a-z0-9-]{0,48}$/;

export function validateUrl(urlStr, fieldName) {
  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    return `${fieldName}: invalid URL (${urlStr})`;
  }
  if (parsed.protocol !== "https:") {
    return `${fieldName}: must use https:// (got ${parsed.protocol})`;
  }
  if (!TRUSTED_HOSTS.has(parsed.hostname)) {
    return `${fieldName}: untrusted host '${parsed.hostname}'`;
  }
  return null;
}

export function validateManifestObject(manifest, expectedDirId = null) {
  const errors = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return ["Manifest must be a JSON object"];
  }

  if (manifest.schema_version !== 1) {
    errors.push("schema_version must be 1");
  }
  if (typeof manifest.id !== "string" || !ID_RE.test(manifest.id)) {
    errors.push(`invalid id '${manifest.id}'`);
  }
  if (expectedDirId && manifest.id !== expectedDirId) {
    errors.push(`manifest.id ('${manifest.id}') must match folder name ('${expectedDirId}')`);
  }
  if (typeof manifest.name !== "string" || manifest.name.trim().length === 0) {
    errors.push("name must be a non-empty string");
  }
  if (!VALID_CATEGORIES.has(manifest.category)) {
    errors.push(`invalid category '${manifest.category}'`);
  }
  if (typeof manifest.version !== "string" || manifest.version.trim().length === 0) {
    errors.push("version must be a non-empty string");
  }
  if (typeof manifest.description !== "string" || manifest.description.trim().length < 10) {
    errors.push("description must be at least 10 characters");
  }
  if (manifest.official_source !== true) {
    errors.push("official_source must be true (Zero Trust policy)");
  }

  const hpErr = validateUrl(manifest.homepage, "homepage");
  if (hpErr) errors.push(hpErr);

  // Reject any script/command execution keys
  for (const forbiddenKey of ["install_script", "post_install", "pre_install", "shell", "exec"]) {
    if (forbiddenKey in manifest) {
      errors.push(`forbidden executable key '${forbiddenKey}' is not allowed under Zero Trust`);
    }
  }

  const isDeclarativePlugin = manifest.is_plugin === true;

  if (isDeclarativePlugin) {
    if (!manifest.contributes || typeof manifest.contributes !== "object" || Array.isArray(manifest.contributes)) {
      errors.push("declarative plug-ins (is_plugin: true) must define a contributes object");
    } else {
      const c = manifest.contributes;
      const safeCmdRe = /^[a-zA-Z0-9._-]{1,64}$/;
      const unsafeArgRe = /(?:[;&|`$<>\r\n\0]|\.\.[\\/])/;
      if (Array.isArray(c.themes)) {
        for (const t of c.themes) {
          if (!t || typeof t !== "object" || t.schemaVersion !== "1.0" || !ID_RE.test(t.id ?? "")) {
            errors.push("contributes.themes entries must have schemaVersion '1.0' and a valid id");
          }
        }
      }
      if (Array.isArray(c.mcpServers)) {
        for (const s of c.mcpServers) {
          if (!s || typeof s !== "object" || !ID_RE.test(s.id ?? "")) {
            errors.push("contributes.mcpServers entries must have a valid id");
            continue;
          }
          if (typeof s.command !== "string" || !safeCmdRe.test(s.command.trim())) {
            errors.push(`contributes.mcpServers '${s.id}': unsafe command '${s.command}'`);
          }
          if (!Array.isArray(s.args) || s.args.some((a) => typeof a !== "string" || unsafeArgRe.test(a))) {
            errors.push(`contributes.mcpServers '${s.id}': unsafe args`);
          }
        }
      }
      if (Array.isArray(c.formatters)) {
        for (const f of c.formatters) {
          if (!f || typeof f !== "object" || !ID_RE.test(f.id ?? "")) {
            errors.push("contributes.formatters entries must have a valid id");
            continue;
          }
          if (typeof f.command !== "string" || !safeCmdRe.test(f.command.trim())) {
            errors.push(`contributes.formatters '${f.id}': unsafe command '${f.command}'`);
          }
          if (!Array.isArray(f.args) || f.args.some((a) => typeof a !== "string" || unsafeArgRe.test(a))) {
            errors.push(`contributes.formatters '${f.id}': unsafe args`);
          }
          if (!Array.isArray(f.extensions) || f.extensions.length === 0) {
            errors.push(`contributes.formatters '${f.id}': must declare file extensions`);
          }
        }
      }
    }
  } else {
    if (!manifest.detect || !Array.isArray(manifest.detect.binaries) || manifest.detect.binaries.length === 0) {
      errors.push("detect.binaries must be a non-empty array");
    }
    if (!manifest.detect || !Array.isArray(manifest.detect.version_args) || manifest.detect.version_args.length === 0) {
      errors.push("detect.version_args must be a non-empty array");
    }
  }

  if (!isDeclarativePlugin && (!manifest.platforms || typeof manifest.platforms !== "object" || Object.keys(manifest.platforms).length === 0)) {
    errors.push("platforms must define at least one OS/arch target");
  } else if (manifest.platforms && typeof manifest.platforms === "object" && Object.keys(manifest.platforms).length > 0) {
    for (const [platformKey, entry] of Object.entries(manifest.platforms)) {
      if (!VALID_PLATFORMS.has(platformKey)) {
        errors.push(`unsupported platform key '${platformKey}'`);
        continue;
      }
      const urlErr = validateUrl(entry.url, `platforms.${platformKey}.url`);
      if (urlErr) errors.push(urlErr);

      if (!VALID_ARCHIVE_TYPES.has(entry.archive_type)) {
        errors.push(`platforms.${platformKey}.archive_type invalid: '${entry.archive_type}'`);
      }

      const hasSha = typeof entry.sha256 === "string" && entry.sha256.length > 0;
      const hasChecksumUrl = typeof entry.checksum_url === "string" && entry.checksum_url.length > 0;

      if (!hasSha && !hasChecksumUrl) {
        errors.push(`platforms.${platformKey}: must provide sha256 or official checksum_url`);
      }
      if (hasSha && !SHA256_RE.test(entry.sha256)) {
        errors.push(`platforms.${platformKey}.sha256 must be 64 lowercase hex characters`);
      }
      if (hasChecksumUrl) {
        const csErr = validateUrl(entry.checksum_url, `platforms.${platformKey}.checksum_url`);
        if (csErr) errors.push(csErr);
      }
      if (typeof entry.bin_subpath !== "string" || entry.bin_subpath.includes("..")) {
        errors.push(`platforms.${platformKey}.bin_subpath must not contain '..'`);
      }
    }
  }

  return errors;
}

export function scanExtensionFolders(rootDir = REPO_ROOT) {
  const categoryDirs = ["languages", "themes", "mentors", "tools", "agents"];
  const manifests = [];
  const errors = [];

  for (const catDir of categoryDirs) {
    const absCat = path.join(rootDir, catDir);
    if (!fs.existsSync(absCat)) continue;

    const entries = fs.readdirSync(absCat, { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const extDir = path.join(absCat, entry.name);
      const files = fs.readdirSync(extDir, { withFileTypes: true });

      // Zero Trust check: NO executable/script files allowed inside extension directories
      for (const f of files) {
        const ext = path.extname(f.name).toLowerCase();
        if (FORBIDDEN_EXTENSIONS.has(ext)) {
          errors.push(`${catDir}/${entry.name}/${f.name}: forbidden executable/script file`);
        }
      }

      const manifestPath = path.join(extDir, "manifest.json");
      if (!fs.existsSync(manifestPath)) {
        errors.push(`${catDir}/${entry.name}: missing manifest.json`);
        continue;
      }

      try {
        const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
        const manifestErrors = validateManifestObject(parsed, entry.name);
        if (manifestErrors.length > 0) {
          for (const e of manifestErrors) {
            errors.push(`${catDir}/${entry.name}/manifest.json: ${e}`);
          }
        } else {
          manifests.push({
            relPath: `${catDir}/${entry.name}/manifest.json`,
            manifest: parsed,
          });
        }
      } catch (err) {
        errors.push(`${catDir}/${entry.name}/manifest.json: invalid JSON (${err.message})`);
      }
    }
  }

  return { manifests, errors };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { manifests, errors } = scanExtensionFolders(REPO_ROOT);
  if (errors.length > 0) {
    console.error("Zero-Trust validation FAILED:");
    for (const e of errors) console.error(`  - ${e}`);
    process.exit(1);
  }
  console.log(`Zero-Trust validation PASSED (${manifests.length} extensions verified).`);
}
