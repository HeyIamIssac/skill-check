#!/usr/bin/env node
const fs = require('fs');
const path = require('path');

const patterns = [
    { name: 'Dangerous Execution (eval/exec)', regex: /\b(eval|exec|spawn|fork)\s*\(/ },
    { name: 'Network Request (curl/wget)', regex: /\b(curl|wget|fetch|axios|http\.get|https\.get)\b/ },
    { name: 'Potential Obfuscation (base64)', regex: /\b(Buffer\.from|atob|btoa|base64)\b/ },
    { name: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/ },
    { name: 'Google API Key', regex: /\bAIza[0-9A-Za-z-_]{35}\b/ },
    { name: 'Generic Secret Key', regex: /\b(sk-[a-zA-Z0-9]{32,})\b/ },
    { name: 'Hardcoded IP Address', regex: /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/ }
];

const ignoredDirs = ['.git', 'node_modules', 'dist', 'build', 'coverage'];

function scanFile(filePath) {
    try {
        const content = fs.readFileSync(filePath, 'utf8');
        const findings = [];
        
        patterns.forEach(pattern => {
            if (pattern.regex.test(content)) {
                // Find line number
                const lines = content.split('\n');
                lines.forEach((line, index) => {
                    if (pattern.regex.test(line)) {
                        findings.push({
                            type: pattern.name,
                            line: index + 1,
                            content: line.trim().substring(0, 100) // Truncate long lines
                        });
                    }
                });
            }
        });
        return findings;
    } catch (err) {
        console.error(`Error reading ${filePath}: ${err.message}`);
        return [];
    }
}

function scanDir(dir) {
    const results = {};
    const files = fs.readdirSync(dir);

    files.forEach(file => {
        const fullPath = path.join(dir, file);
        const stat = fs.statSync(fullPath);

        if (stat.isDirectory()) {
            if (!ignoredDirs.includes(file)) {
                Object.assign(results, scanDir(fullPath));
            }
        } else if (stat.isFile()) {
            // Only scan text-based files
            if (/\.(js|ts|py|sh|md|json|yml|yaml|txt)$/.test(file)) {
                const findings = scanFile(fullPath);
                if (findings.length > 0) {
                    results[fullPath] = findings;
                }
            }
        }
    });

    return results;
}

const targetDir = process.argv[2] || '.';
console.log(`\x1b[36mRunning Deep Audit on: ${targetDir}\x1b[0m\n`);

const scanResults = scanDir(targetDir);
const fileCount = Object.keys(scanResults).length;

if (fileCount === 0) {
    console.log("\x1b[32m✅ No obvious vulnerabilities found.\x1b[0m");
} else {
    console.log(`\x1b[31m⚠️  Found potential issues in ${fileCount} files:\x1b[0m\n`);
    for (const [file, issues] of Object.entries(scanResults)) {
        console.log(`\x1b[33m📄 ${file}\x1b[0m`);
        issues.forEach(issue => {
            console.log(`  \x1b[31m[${issue.type}]\x1b[0m line ${issue.line}: ${issue.content}`);
        });
        console.log('');
    }
    console.log("\x1b[33mNote: These are potential flags. Verify manually.\x1b[0m");
}
