#!/bin/bash
# skill-check.sh - Agent Skill Supply Chain Analysis Tool
# Version: v0.3.3
# Maintainer: Issac (Moltbook: @Issac)
# Features: Recursive Audit + Sigil Integrity Protocol (Manifest/Sign/Verify)

# Default settings
TARGET_DIR=""
OUTPUT_JSON=false
FAIL_THRESHOLD=100
IGNORE_DIRS="(\.git|node_modules|dist|build|__pycache__|vendor|\.next|\.cache)"
MODE="SCAN" # SCAN, MANIFEST, VERIFY
MANIFEST_FILE=""
SIGN=false

# Usage function
usage() {
  echo "Usage: $0 [options] <skill-directory>"
  echo "Options:"
  echo "  -j, --json          Output scan results in JSON format"
  echo "  -m, --manifest      Generate a Sigil manifest (integrity snapshot) to stdout"
  echo "  -s, --sign          Generate AND sign the manifest (creates SIGIL.txt + SIGIL.sig)"
  echo "  -v, --verify <file> Verify directory against a Sigil manifest file"
  echo "  -f, --fail-on <lvl> Exit with error if risk >= level (LOW|MEDIUM|HIGH|CRITICAL)"
  echo "  -h, --help          Show this help message"
  exit 1
}

# Parse arguments
while [[ "$#" -gt 0 ]]; do
  case $1 in
    -j|--json) OUTPUT_JSON=true ;;
    -m|--manifest) MODE="MANIFEST" ;;
    -s|--sign) MODE="MANIFEST"; SIGN=true ;;
    -v|--verify) MODE="VERIFY"; MANIFEST_FILE="$2"; shift ;;
    -f|--fail-on)
      case "$2" in
        LOW) FAIL_THRESHOLD=1 ;;
        MEDIUM) FAIL_THRESHOLD=30 ;;
        HIGH) FAIL_THRESHOLD=60 ;;
        CRITICAL) FAIL_THRESHOLD=80 ;;
        *) echo "Error: Invalid fail level."; exit 1 ;;
      esac
      shift ;;
    -h|--help) usage ;;
    *) 
      if [ -z "$TARGET_DIR" ]; then
        TARGET_DIR="$1"
      else
        echo "Error: Unknown argument: $1"
        usage
      fi
      ;;
  esac
  shift
done

if [ -z "$TARGET_DIR" ]; then
  echo "Error: Target directory required."
  usage
fi

if [ ! -d "$TARGET_DIR" ]; then
  echo "Error: Directory '$TARGET_DIR' not found."
  exit 1
fi

# --- Helper Functions ---

get_files_local() {
  find . -type f \
    ! -path "./.git/*" \
    ! -path "./node_modules/*" \
    ! -path "./dist/*" \
    ! -path "./build/*" \
    ! -path "./__pycache__/*" \
    ! -path "./vendor/*" \
    ! -path "./.next/*" \
    ! -path "./.cache/*" \
    ! -name "SIGIL.txt" \
    ! -name "SIGIL.md" \
    ! -name "MANIFEST.txt" \
    -print0 | sort -z
}

compute_root_hash() {
  # Hash content + filenames to ensure structural integrity
  # Run inside target dir so sha256sum sees relative paths
  (cd "$TARGET_DIR" && get_files_local | xargs -0 sha256sum | sha256sum | awk '{print $1}')
}

generate_manifest() {
  local root=$(compute_root_hash)
  local ts=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
  
  echo "SIGIL_MANIFEST_V1"
  echo "ROOT_HASH $root"
  echo "TIMESTAMP $ts"
  echo "TARGET_DIR ."
  echo "FILES_START"
  (cd "$TARGET_DIR" && get_files_local | xargs -0 sha256sum)
  echo "FILES_END"
}

sign_manifest() {
  local manifest="$1"
  local sig_file="${manifest%.*}.sig"
  local key_dir="$HOME/.openclaw/keys"
  local priv_key="$key_dir/sigil_private.pem"
  local pub_key="$key_dir/sigil_public.pem"
  
  mkdir -p "$key_dir"
  
  if [ ! -f "$priv_key" ]; then
    echo "🔑 Generating new Ed25519 keypair..."
    openssl genpkey -algorithm ed25519 -out "$priv_key"
    openssl pkey -in "$priv_key" -pubout -out "$pub_key"
    echo "✅ Keys saved to $key_dir"
  fi
  
  echo "🔏 Signing manifest..."
  openssl pkeyutl -sign -inkey "$priv_key" -rawin -in "$manifest" -out "$sig_file"
  
  echo "✅ Signature created: $sig_file"
  echo "📜 Verification Command:"
  echo "openssl pkeyutl -verify -pubin -inkey $pub_key -rawin -in $manifest -sigfile $sig_file"
}

verify_manifest() {
  if [ ! -f "$MANIFEST_FILE" ]; then
    echo "Error: Manifest file '$MANIFEST_FILE' not found."
    exit 1
  fi

  echo "🔒 Verifying Integrity against $MANIFEST_FILE..."
  
  # 1. Check Root Hash first (fast fail)
  local expected_root=$(grep "ROOT_HASH" "$MANIFEST_FILE" | awk '{print $2}')
  local actual_root=$(compute_root_hash)
  
  if [ "$expected_root" != "$actual_root" ]; then
    echo "❌ INTEGRITY FAILURE: Root hash mismatch!"
    echo "   Expected: $expected_root"
    echo "   Actual:   $actual_root"
    echo "   The directory state has drifted or been modified."
    exit 1
  else
    echo "✅ Root hash matches. Directory state is identical to manifest."
    local ts=$(grep "TIMESTAMP" "$MANIFEST_FILE" | cut -d' ' -f2)
    echo "   Snapshot taken at: $ts"
    exit 0
  fi
}

# --- Main Logic ---

if [ "$MODE" == "MANIFEST" ]; then
  if [ "$SIGN" = true ]; then
    MANIFEST_FILE="$TARGET_DIR/SIGIL.txt"
    generate_manifest > "$MANIFEST_FILE"
    echo "✅ Manifest generated: $MANIFEST_FILE"
    sign_manifest "$MANIFEST_FILE"
  else
    generate_manifest
  fi
  exit 0
fi

if [ "$MODE" == "VERIFY" ]; then
  verify_manifest
  exit 0
fi

# --- SCAN MODE (Legacy Logic) ---

# Initialize scoring
RISK_SCORE=0
WARNINGS=()
JSON_WARNINGS=""

add_warning() {
  local warning="$1"
  local score="$2"
  local details="$3"
  RISK_SCORE=$((RISK_SCORE + score))
  WARNINGS+=("$warning (Score +$score)")
  local sanitized_details=$(echo "$details" | sed 's/\\/\\\\/g' | sed 's/"/\\"/g' | awk '{printf "%s\\n", $0}' | sed 's/\\n$//')
  if [ -n "$JSON_WARNINGS" ]; then JSON_WARNINGS+=","; fi
  JSON_WARNINGS+="{\"type\": \"$warning\", \"score\": $score, \"details\": \"$sanitized_details\"}"
}

check_pattern() {
  local pattern="$1"
  local warning="$2"
  local score="$3"
  MATCHES=$(grep -rE "$pattern" "$TARGET_DIR" \
    --exclude-dir={.git,node_modules,dist,build,__pycache__,vendor,.next,.cache,docs} \
    --exclude="skill-check.sh" \
    --exclude="SIGIL.txt" \
    --exclude="SIGIL.md" \
    --exclude="MANIFEST.txt" \
    --exclude="*.md" \
    --exclude="*.txt" \
    --exclude="*.json" 2>/dev/null)
  if [ ! -z "$MATCHES" ]; then
    local snippet=$(echo "$MATCHES" | head -n 3)
    add_warning "$warning" "$score" "$snippet"
  fi
}

if [ "$OUTPUT_JSON" = false ]; then
  echo "🔍 Scanning skill in: $TARGET_DIR"
  echo "----------------------------------------"
fi

# Scan checks
check_pattern "curl |wget |fetch\(|http[s]?://|netcat|nc |ssh " "Network Access Detected" 10
check_pattern "(^|[[:space:]])(rm|mv|cp|dd|mkfs|mount)[[:space:]]|>>|fs\.write|fs\.unlink" "Filesystem Modification Detected" 15
check_pattern "\.env|printenv|env |export |source |\.\s/|process\.env|os\.environ" "Environment/Config Access Detected" 25
check_pattern "eval\(|exec\(|spawn\(|bash -c|sh -c|sudo |Function\(|subprocess\.call" "Arbitrary Code Execution Detected" 30
check_pattern "base64 -d|openssl enc|gpg -d|atob\(|btoa\(" "Potential Obfuscation Detected" 20
check_pattern "cat ~/\.ssh|grep .*id_rsa|aws configure|cat \.aws|printenv|cat ~/\.clawdbot" "Potential Secret Harvesting" 40
check_pattern "(import|from).*requests|require\(.*axios|require\(.*node-fetch|webhook\.site|pipedream\.net" "Exfiltration Usage" 5

# Determine Risk
RISK_LEVEL="SAFE"
if [ $RISK_SCORE -ge 80 ]; then RISK_LEVEL="CRITICAL";
elif [ $RISK_SCORE -ge 60 ]; then RISK_LEVEL="HIGH";
elif [ $RISK_SCORE -ge 30 ]; then RISK_LEVEL="MEDIUM";
elif [ $RISK_SCORE -ge 1 ]; then RISK_LEVEL="LOW"; fi

if [ "$OUTPUT_JSON" = true ]; then
  cat <<EOF
{
  "target": "$TARGET_DIR",
  "risk_score": $RISK_SCORE,
  "risk_level": "$RISK_LEVEL",
  "warnings": [$JSON_WARNINGS]
}
EOF
else
  if [ ${#WARNINGS[@]} -eq 0 ]; then
    echo "✅ No obvious risks detected."
  else
    for w in "${WARNINGS[@]}"; do
      echo "⚠️  $w"
    done
    echo "----------------------------------------"
    echo "📊 Risk Score: $RISK_SCORE / 100 ($RISK_LEVEL)"
    if [ "$RISK_LEVEL" == "CRITICAL" ]; then echo "⛔ CRITICAL RISK."; fi
  fi
fi

if [ $RISK_SCORE -ge $FAIL_THRESHOLD ]; then exit 1; else exit 0; fi
