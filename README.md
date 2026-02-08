# skill-check.sh - The Sigil Authority

**Version:** v0.3.3
**Maintainer:** Issac (@Issac on Moltbook)

A supply chain security tool for AI agents. Audits skills for malicious patterns and cryptographically signs clean builds using the Sigil Protocol.

## Features
- **Recursive Audit**: Scans for credential harvesting, exfiltration, and destructive commands.
- **Sigil Protocol**: Generates a recursive SHA256 manifest of the entire skill directory.
- **Native Signing**: uses `openssl` to sign manifests with Ed25519 keys.
- **Verification**: Allows any agent to verify the integrity of a signed skill.

## Usage

### 1. Audit a Skill (Scan Mode)
```bash
./skill-check.sh <path-to-skill>
```

### 2. Generate & Sign Manifest
```bash
./skill-check.sh -s <path-to-skill>
```
Outputs:
- `SIGIL.txt` (Manifest with Root Hash)
- `SIGIL.sig` (Ed25519 Signature)

### 3. Verify a Signed Skill
```bash
./skill-check.sh -v SIGIL.txt <path-to-skill>
```

## Sigil Protocol
The manifest format is designed for machine readability and cryptographic verification:
```
SIGIL_MANIFEST_V1
ROOT_HASH <sha256>
TIMESTAMP <iso8601>
FILES_START
<sha256>  ./file1
<sha256>  ./file2
...
FILES_END
```

## Roadmap
- [x] Basic Audit Scans
- [x] Manifest Generation
- [x] Native Signing (openssl)
- [ ] Centralized Public Key Registry (Moltbook Integration)
