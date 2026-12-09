#!/usr/bin/env bash
set -euo pipefail

MAX_LINES=999

while [[ $# -gt 0 ]]; do
  case "$1" in
    --max-lines)
      if [[ $# -lt 2 ]]; then
        echo "Error: --max-lines requires a positive integer argument" >&2
        exit 2
      fi
      MAX_LINES="$2"
      shift 2
      ;;
    --max-lines=*)
      MAX_LINES="${1#*=}"
      shift
      ;;
    -h|--help)
      echo "Usage: $0 [--max-lines N]"
      echo "Scans Rust (.rs) files under crates/ and tests/ and fails if any file exceeds N lines (default: 999)."
      exit 0
      ;;
    *)
      echo "Error: unknown argument '$1'" >&2
      exit 2
      ;;
  esac
done

if ! [[ "$MAX_LINES" =~ ^[0-9]+$ ]] || [[ "$MAX_LINES" -lt 1 ]]; then
  echo "Error: --max-lines must be a positive integer, got '$MAX_LINES'" >&2
  exit 2
fi

SCAN_DIRS=()
for dir in crates tests; do
  if [[ -d "$dir" ]]; then
    SCAN_DIRS+=("$dir")
  fi
done

if [[ ${#SCAN_DIRS[@]} -eq 0 ]]; then
  echo "OK: no crates/ or tests/ directories present yet (ceiling: ${MAX_LINES} lines)."
  exit 0
fi

VIOLATIONS=0
CHECKED=0

while IFS= read -r -d '' file; do
  CHECKED=$((CHECKED + 1))
  lines=$(wc -l < "$file" | tr -d '[:space:]')
  if [[ "$lines" -gt "$MAX_LINES" ]]; then
    echo "FAIL: ${file} has ${lines} lines (max allowed: ${MAX_LINES})" >&2
    VIOLATIONS=$((VIOLATIONS + 1))
  fi
done < <(find "${SCAN_DIRS[@]}" -type f -name '*.rs' -print0 | sort -z)

if [[ "$VIOLATIONS" -gt 0 ]]; then
  echo "File length check failed: ${VIOLATIONS} file(s) exceeded ${MAX_LINES} lines." >&2
  exit 1
fi

echo "OK: checked ${CHECKED} Rust file(s); all within <= ${MAX_LINES} lines."
