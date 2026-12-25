# Buz Extensions

Official Zero-Trust extensions registry for **Buz IDE**.

## Zero-Trust Design
- **No executable install scripts** (`.sh`, `.ps1`, `.bat`, `.exe`, etc.) are allowed anywhere in this repository.
- Every extension is defined purely by a declarative `manifest.json` pointing exclusively to **official HTTPS upstream releases** with **SHA-256 verification**.
- Buz IDE's sandboxed Rust installer handles downloading, SHA-256 verification, isolated extraction (`~/.buz-ide/toolchains/<id>`), and terminal/PATH integration.

## Included Core Languages (v0.1)
| Extension | Version | Official Upstream Source |
| :--- | :--- | :--- |
| **Go** | `1.27.5` | `https://go.dev/dl/` |
| **Java (Eclipse Temurin LTS)** | `25.0.5.1+2` | `https://adoptium.net/temurin/releases` |
| **Python (Standalone CPython)** | `3.14.11+20261215` | `https://github.com/astral-sh/python-build-standalone/releases` |
| **Rust (rustup + Cargo)** | `1.29.2` | `https://static.rust-lang.org/rustup/` |
| **C / C++ (GCC / LLVM)** | `16.2.0-r3` (Win) / `23.1.8` (Linux/macOS) | WinLibs MinGW-w64 & LLVM Foundation |

## Verify & Rebuild Index
Requires Node.js >= 18 (zero external npm dependencies):

```bash
npm run verify
```
