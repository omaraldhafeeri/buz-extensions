import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildUpdatedManifest,
  parseRustupReleaseToml,
  parseShasums256,
  selectLatestGoRelease,
  selectLatestJavaTemurin,
  selectLatestNodeLts,
  selectLatestPythonStandalone,
} from "../scripts/update-languages.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const MOCK_SHA = "a".repeat(64);

test("parseShasums256 extracts lowercase hashes keyed by basename", () => {
  const sample = `
${"A".repeat(64)}  node-v24.25.0-win-x64.zip
${"b".repeat(64)} *./node-v24.25.0-linux-x64.tar.xz
# comment line
`;
  const map = parseShasums256(sample);
  assert.equal(map.get("node-v24.25.0-win-x64.zip"), "a".repeat(64));
  assert.equal(map.get("node-v24.25.0-linux-x64.tar.xz"), "b".repeat(64));
});

test("parseRustupReleaseToml extracts stable rustup version", () => {
  const toml = `schema-version = '2'\nversion = "1.30.0"\n`;
  assert.equal(parseRustupReleaseToml(toml), "1.30.0");
});

test("selectLatestGoRelease maps all 6 platforms and passes Zero-Trust buildUpdatedManifest", () => {
  const mockGoFeed = [
    {
      version: "go1.28.0",
      stable: true,
      files: [
        { os: "windows", arch: "amd64", kind: "archive", filename: "go1.28.0.windows-amd64.zip", sha256: MOCK_SHA },
        { os: "windows", arch: "arm64", kind: "archive", filename: "go1.28.0.windows-arm64.zip", sha256: MOCK_SHA },
        { os: "linux", arch: "amd64", kind: "archive", filename: "go1.28.0.linux-amd64.tar.gz", sha256: MOCK_SHA },
        { os: "linux", arch: "arm64", kind: "archive", filename: "go1.28.0.linux-arm64.tar.gz", sha256: MOCK_SHA },
        { os: "darwin", arch: "arm64", kind: "archive", filename: "go1.28.0.darwin-arm64.tar.gz", sha256: MOCK_SHA },
        { os: "darwin", arch: "amd64", kind: "archive", filename: "go1.28.0.darwin-amd64.tar.gz", sha256: MOCK_SHA },
      ],
    },
  ];
  const update = selectLatestGoRelease(mockGoFeed);
  assert.equal(update.version, "1.28.0");
  assert.equal(Object.keys(update.platforms).length, 6);

  const currentGo = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "languages/go/manifest.json"), "utf8")
  );
  const updated = buildUpdatedManifest(currentGo, update, "go");
  assert.equal(updated.version, "1.28.0");
  assert.equal(updated.platforms["windows-x86_64"].sha256, MOCK_SHA);
});

test("selectLatestNodeLts skips non-LTS Current releases and embeds SHASUMS256 hashes", () => {
  const mockIndex = [
    { version: "v25.1.0", date: "2026-12-20", lts: false },
    { version: "v24.25.0", date: "2026-12-18", lts: "Krypton" },
  ];
  const shasums = parseShasums256(
    `${MOCK_SHA}  node-v24.25.0-win-x64.zip\n${MOCK_SHA}  node-v24.25.0-linux-x64.tar.xz`
  );
  const update = selectLatestNodeLts(mockIndex, shasums);
  assert.equal(update.version, "24.25.0");
  assert.equal(update.platforms["windows-x86_64"].sha256, MOCK_SHA);
  assert.equal(
    update.platforms["windows-x86_64"].checksum_url,
    "https://nodejs.org/dist/v24.25.0/SHASUMS256.txt"
  );

  const currentNode = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "languages/nodejs/manifest.json"), "utf8")
  );
  const updated = buildUpdatedManifest(currentNode, update, "nodejs");
  assert.equal(updated.version, "24.25.0");
});

test("selectLatestJavaTemurin and selectLatestPythonStandalone produce valid Zero-Trust updates", () => {
  const mockJava = [
    {
      release_name: "jdk-25.0.6+1",
      version: { semver: "25.0.6+1" },
      binary: {
        os: "windows",
        architecture: "x64",
        image_type: "jdk",
        updated_at: "2026-12-20T00:00:00Z",
        package: {
          name: "OpenJDK25U-jdk_x64_windows_hotspot_25.0.6_1.zip",
          link: "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.6%2B1/OpenJDK25U-jdk_x64_windows_hotspot_25.0.6_1.zip",
          checksum: MOCK_SHA,
          checksum_link: "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.6%2B1/OpenJDK25U-jdk_x64_windows_hotspot_25.0.6_1.zip.sha256.txt",
        },
      },
    },
  ];
  const javaUpdate = selectLatestJavaTemurin(mockJava);
  assert.equal(javaUpdate.version, "25.0.6+1");
  assert.equal(javaUpdate.platforms["windows-x86_64"].sha256, MOCK_SHA);

  const mockPy = {
    tag_name: "20261220",
    published_at: "2026-12-20T10:00:00Z",
    assets: [
      {
        name: "cpython-3.14.12+20261220-x86_64-pc-windows-msvc-install_only_stripped.tar.gz",
        browser_download_url: "https://github.com/astral-sh/python-build-standalone/releases/download/20261220/cpython-3.14.12+20261220-x86_64-pc-windows-msvc-install_only_stripped.tar.gz",
      },
      {
        name: "cpython-3.14.12+20261220-x86_64-pc-windows-msvc-install_only_stripped.tar.gz.sha256",
        browser_download_url: "https://github.com/astral-sh/python-build-standalone/releases/download/20261220/cpython-3.14.12+20261220-x86_64-pc-windows-msvc-install_only_stripped.tar.gz.sha256",
      },
    ],
  };
  const pyUpdate = selectLatestPythonStandalone(mockPy, "3.14");
  assert.equal(pyUpdate.version, "3.14.12+20261220");
  assert.ok(pyUpdate.platforms["windows-x86_64"].checksum_url.endsWith(".sha256"));
});

test("buildUpdatedManifest blocks untrusted host URLs under Zero-Trust", () => {
  const currentGo = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "languages/go/manifest.json"), "utf8")
  );
  assert.throws(
    () =>
      buildUpdatedManifest(
        currentGo,
        {
          version: "1.28.0",
          platforms: {
            "windows-x86_64": {
              url: "https://evil-mirror.example.com/go.zip",
              sha256: MOCK_SHA,
              archive_type: "zip",
              bin_subpath: "go/bin",
            },
          },
        },
        "go"
      ),
    /untrusted host/i
  );
});
