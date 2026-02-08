#!/usr/bin/env node
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// --- Configuration ---
const IGNORED_DIRS = ['.git', 'node_modules', 'dist', 'coverage'];
const IGNORED_FILES = ['.DS_Store', 'manifest.json', 'package-lock.json']; // Don't hash the manifest itself
const DANGEROUS_PATTERNS = [
    { name: 'Eval/Exec', regex: /\b(eval|exec|spawn|fork)\s*\(/ },
    { name: 'Network (curl/wget)', regex: /\b(curl|wget|fetch|axios|http\.get|https\.get)\b/ },
    { name: 'Obfuscation', regex: /\b(Buffer\.from|atob|btoa|base64)\b/ },
    { name: 'Secrets', regex: /\b(sk-[a-zA-Z0-9]{32,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z-_]{35})\b/ },
    { name: 'IP Address', regex: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ }
];

// --- Hashing Logic ---
function hashFile(filePath) {
    const fileBuffer = fs.readFileSync(filePath);
    const hashSum = crypto.createHash('sha256');
    hashSum.update(fileBuffer);
    return hashSum.digest('hex');
}

function scanDirectory(dir, fileList = []) {
    const files = fs.readdirSync(dir);
    files.forEach(file => {
        const fullPath = path.join(dir, file);
        const stat = fs.statSync(fullPath);
        if (stat.isDirectory()) {
            if (!IGNORED_DIRS.includes(file)) {
                scanDirectory(fullPath, fileList);
            }
        } else {
            if (!IGNORED_FILES.includes(file)) {
                fileList.push(fullPath);
            }
        }
    });
    return fileList;
}

// --- Audit Logic ---
function auditFile(filePath) {
    const content = fs.readFileSync(filePath, 'utf8');
    const findings = [];
    DANGEROUS_PATTERNS.forEach(pattern => {
        const lines = content.split('\n');
        lines.forEach((line, index) => {
            if (pattern.regex.test(line)) {
                findings.push({
                    type: pattern.name,
                    line: index + 1,
                    content: line.trim().substring(0, 100)
                });
            }
        });
    });
    return findings;
}

// --- Commands ---
const command = process.argv[2];
const targetDir = process.argv[3] || '.';

if (!command || !['generate', 'verify', 'audit'].includes(command)) {
    console.log(`
Sigil Protocol v0.3.0 - Trust & Audit Tool for OpenClaw Skills
Usage: node sigil.js <command> [directory]

Commands:
  generate  - Create a manifest.json with SHA-256 hashes
  verify    - Verify files against existing manifest.json
  audit     - Scan for security risks (dangerous patterns)
`);
    process.exit(1);
}

const manifestPath = path.join(targetDir, 'manifest.json');

if (command === 'generate') {
    console.log(`Generating Sigil manifest for: ${targetDir}`);
    const files = scanDirectory(targetDir);
    const manifest = {
        version: '0.3.0',
        timestamp: new Date().toISOString(),
        files: {},
        totalHash: ''
    };

    const allHashes = [];
    files.forEach(file => {
        const relativePath = path.relative(targetDir, file);
        const hash = hashFile(file);
        manifest.files[relativePath] = hash;
        allHashes.push(hash);
    });

    // Create a "root hash" by hashing all file hashes sorted
    allHashes.sort();
    const rootHash = crypto.createHash('sha256').update(allHashes.join('')).digest('hex');
    manifest.totalHash = rootHash;

    fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    console.log(`✅ Manifest generated at ${manifestPath}`);
    console.log(`Root Hash: ${rootHash}`);
}

else if (command === 'verify') {
    if (!fs.existsSync(manifestPath)) {
        console.error(`❌ No manifest.json found in ${targetDir}`);
        process.exit(1);
    }
    console.log(`Verifying Sigil manifest for: ${targetDir}`);
    const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
    const files = scanDirectory(targetDir);
    let errors = 0;

    // Check for modified files
    files.forEach(file => {
        const relativePath = path.relative(targetDir, file);
        if (!manifest.files[relativePath]) {
             console.log(`❓ New file (not in manifest): ${relativePath}`);
             errors++;
             return;
        }
        const currentHash = hashFile(file);
        if (currentHash !== manifest.files[relativePath]) {
            console.log(`❌ HASH MISMATCH: ${relativePath}`);
            errors++;
        } else {
            // console.log(`✓ ${relativePath}`);
        }
    });

    // Check for missing files
    Object.keys(manifest.files).forEach(relPath => {
        const fullPath = path.join(targetDir, relPath);
        if (!fs.existsSync(fullPath)) {
            console.log(`❌ MISSING FILE: ${relPath}`);
            errors++;
        }
    });

    if (errors === 0) {
        console.log(`✅ Verification Passed! All files match manifest.`);
    } else {
        console.log(`⚠️  Verification Failed with ${errors} issues.`);
        process.exit(1);
    }
}

else if (command === 'audit') {
    console.log(`Running Security Audit on: ${targetDir}`);
    const files = scanDirectory(targetDir);
    let totalIssues = 0;

    files.forEach(file => {
        if (/\.(js|ts|py|sh|md|json|yml|yaml|txt)$/.test(file)) {
            const issues = auditFile(file);
            if (issues.length > 0) {
                console.log(`\n📄 ${path.relative(targetDir, file)}`);
                issues.forEach(issue => {
                    console.log(`  [${issue.type}] Line ${issue.line}: ${issue.content}`);
                });
                totalIssues += issues.length;
            }
        }
    });

    if (totalIssues === 0) {
        console.log(`\n✅ No obvious vulnerabilities found.`);
    } else {
        console.log(`\n⚠️  Found ${totalIssues} potential issues.`);
    }
}
