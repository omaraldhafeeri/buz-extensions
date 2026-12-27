#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { scanExtensionFolders } from "./validate.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

export function buildIndex(rootDir = REPO_ROOT) {
  const { manifests, errors } = scanExtensionFolders(rootDir);
  if (errors.length > 0) {
    throw new Error(`Cannot build index due to validation errors:\n${errors.join("\n")}`);
  }

  const sorted = [...manifests].sort((a, b) => a.manifest.id.localeCompare(b.manifest.id));

  const index = {
    schema_version: 1,
    registry_name: "Buz IDE Official Extensions",
    generated_at: "2026-12-27T11:50:00Z",
    count: sorted.length,
    extensions: sorted.map(({ relPath, manifest }) => ({
      id: manifest.id,
      name: manifest.name,
      subtitle: manifest.subtitle ?? null,
      category: manifest.category,
      version: manifest.version,
      released_at: manifest.released_at ?? null,
      description: manifest.description,
      publisher: manifest.publisher,
      homepage: manifest.homepage,
      license: manifest.license,
      official_source: manifest.official_source,
      requires: manifest.requires ?? [],
      manifest_path: relPath,
      ...(manifest.is_plugin ? { is_plugin: true } : {}),
      ...(typeof manifest.default_enabled === "boolean" ? { default_enabled: manifest.default_enabled } : {}),
      detect: manifest.detect ?? { binaries: [], version_args: [] },
      run_commands: manifest.run_commands ?? {},
      env: manifest.env ?? {},
      platforms: manifest.platforms ?? {},
      ...(manifest.contributes ? { contributes: manifest.contributes } : {}),
    })),
  };

  const outPath = path.join(rootDir, "index.json");
  fs.writeFileSync(outPath, `${JSON.stringify(index, null, 2)}\n`, "utf8");
  return index;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const index = buildIndex(REPO_ROOT);
  console.log(`Built index.json with ${index.count} verified extensions.`);
}
