#!/usr/bin/env node

const fs = require('fs');
const path = require('path');

const IGNORE_DIRS = new Set(['node_modules', '.git', 'dist', 'build', 'coverage']);
const SENSITIVE_FILES = new Set(['.env', '.env.local', '.env.production', 'id_rsa', 'credentials.json']);

const SECRET_PATTERNS = [
  { name: 'AWS Access Key ID', regex: /AKIA[0-9A-Z]{16}/g, severity: 'HIGH' },
  { name: 'Anthropic / OpenAI API Key', regex: /sk-[a-zA-Z0-9_-]{32,}/g, severity: 'HIGH' },
  { name: 'GitHub Personal Access Token', regex: /ghp_[a-zA-Z0-9]{36}/g, severity: 'HIGH' },
  { name: 'Generic Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g, severity: 'CRITICAL' },
  { name: 'Hardcoded Bearer / Auth Token', regex: /(?:authorization|bearer|api_key|secret_key)\s*[:=]\s*['"][a-zA-Z0-9._-]{20,}['"]/gi, severity: 'MEDIUM' },
  { name: 'Database Connection URI with Credentials', regex: /(?:postgres|mysql|mongodb(?:\+srv)?):\/\/[^:\s]+:[^@\s]+@[^\s'"]+/gi, severity: 'HIGH' }
];

const findings = [];

function checkFilePermissions(filePath, fileName) {
  if (process.platform === 'win32') return;
  try {
    const stats = fs.statSync(filePath);
    const mode = stats.mode & 0o777;
    if (SENSITIVE_FILES.has(fileName) && (mode & 0o044)) {
      findings.push({
        file: filePath,
        line: 0,
        rule: `World/Group Readable Sensitive File (chmod ${mode.toString(8)})`,
        severity: 'MEDIUM'
      });
    }
  } catch (_) {}
}

function scanFile(filePath) {
  const fileName = path.basename(filePath);
  checkFilePermissions(filePath, fileName);

  let content;
  try {
    content = fs.readFileSync(filePath, 'utf8');
  } catch (_) {
    return;
  }

  const lines = content.split(/\r?\n/);
  lines.forEach((lineText, idx) => {
    if (lineText.includes('envguard-ignore')) return;

    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      if (pattern.regex.test(lineText)) {
        findings.push({
          file: filePath,
          line: idx + 1,
          rule: pattern.name,
          severity: pattern.severity
        });
      }
    }
  });
}

function walkDirectory(dir) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch (_) {
    return;
  }

  for (const entry of entries) {
    if (IGNORE_DIRS.has(entry.name)) continue;
    const fullPath = path.join(dir, entry.name);

    if (entry.isDirectory()) {
      walkDirectory(fullPath);
    } else if (entry.isFile()) {
      scanFile(fullPath);
    }
  }
}

const targetDir = path.resolve(process.argv[2] || '.');
console.log(`\n[EnvGuard] Starting security audit in: ${targetDir}\n`);

walkDirectory(targetDir);

if (findings.length === 0) {
  console.log('[OK] No exposed secrets or insecure file permissions detected.');
  process.exit(0);
} else {
  console.log(`[ALERT] Found ${findings.length} potential security issue(s):\n`);
  for (const item of findings) {
    const loc = item.line > 0 ? `:${item.line}` : '';
    console.log(`  [${item.severity}] ${item.rule} -> ${item.file}${loc}`);
  }
  console.log('');
  process.exit(1);
}
