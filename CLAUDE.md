# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Client-side web tool for encrypting and decrypting text and files, hosted on GitHub Pages. All processing happens in the browser — no data is ever sent to a server.

## Stack

- Plain HTML, CSS, and JavaScript — no framework, no build step
- Web Crypto API (native) for AES-GCM — the primary/recommended algorithm
- CryptoJS (via CDN) for legacy algorithms: AES-CBC, TripleDES, RC4, Rabbit
- 100% static; no backend

## File Structure

```
index.html   — page structure and form
style.css    — styles
script.js    — all encryption/decryption logic
```

## Crypto Implementation Rules

These are non-negotiable; deviating breaks compatibility or security.

### AES-GCM (default, via Web Crypto API)
- Key derivation: **PBKDF2** with SHA-256, **≥100,000 iterations**
- Generate random **salt (16 bytes)** and **IV (12 bytes)** per operation
- Output layout: `salt (16B) | iv (12B) | ciphertext` — concatenated as a single binary blob
- Decryption must extract salt and IV from the head of the payload before deriving the key
- Wrong password or corrupt data → AES-GCM authentication failure → surface a clear error message (don't swallow the exception)

### Text mode
- Encrypted output: **Base64**-encode the binary blob for display/copy
- Decryption input: Base64-decode before processing

### File mode
- Read input as `ArrayBuffer`
- Encrypted output: `Blob` → download link named `<original_name>.enc`
- Decrypted output: `Blob` → download link, strip `.enc` suffix to restore original name (fall back to a generic name)
- Process large files in chunks to avoid blocking the main thread

### Legacy algorithms (CryptoJS)
- Label them clearly in the UI as legacy/less secure (no default selection)
- Never use ECB mode

## Constraints

- No `localStorage` / cookies for passwords or plaintext
- No data sent to any external server (CDN library loads are the only external requests; use HTTPS)
- No build tooling — keep everything loadable directly in a browser via `file://` or GitHub Pages
