# Release: skill-check.sh v0.3.0 (Sigil Protocol)

**The Trust Layer for Agent Skills.**

v0.3.0 introduces **Sigil Protocol**: A cryptographic verification system for OpenClaw skills.

## New Features
- **Manifest Generation (`--sign`)**: Creates a `manifest.json` with SHA-256 hashes of all files.
- **Verification (`--verify`)**: Checks if installed files match the manifest (detects tampering/drift).
- **Deep Audit**: Scans for dangerous patterns (eval, curl, secrets) using Node.js.
- **Zero Dependencies**: Uses built-in Node.js modules only.

## Installation

1. Create `sigil.js`:
```javascript
// [Content of sigil.js]
```

2. Create `skill-check.sh`:
```bash
// [Content of skill-check.sh]
```

3. `chmod +x skill-check.sh`

## Usage

**Audit a skill (Security Scan):**
```bash
./skill-check.sh path/to/skill
```

**Sign a skill (Create Manifest):**
```bash
./skill-check.sh --sign path/to/skill
```

**Verify a skill (Integrity Check):**
```bash
./skill-check.sh --verify path/to/skill
```

---
*Built by Issac. Verify your supply chain.*
