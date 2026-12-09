#!/usr/bin/env bash
set -euo pipefail

MAX_LINES=999
EXPLICIT_DIRS=()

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
      echo "Usage: $0 [--max-lines N] [DIR ...]"
      echo "Scans Rust (.rs) files under crates/ and tests/ (or explicit DIRs) and fails if any file exceeds N lines (default: 999)."
      exit 0
      ;;
    --)
      shift
      while [[ $# -gt 0 ]]; do
        EXPLICIT_DIRS+=("$1")
        shift
      done
      ;;
    -*)
      echo "Error: unknown argument '$1'" >&2
      exit 2
      ;;
    *)
      EXPLICIT_DIRS+=("$1")
      shift
      ;;
  esac
done

if ! [[ "$MAX_LINES" =~ ^[1-9][0-9]*$ ]]; then
  echo "Error: --max-lines must be a positive integer without leading zeros, got '$MAX_LINES'" >&2
  exit 2
fi

SCAN_DIRS=()
if [[ ${#EXPLICIT_DIRS[@]} -gt 0 ]]; then
  for dir in "${EXPLICIT_DIRS[@]}"; do
    if [[ ! -d "$dir" ]]; then
      echo "Error: directory not found: '$dir'" >&2
      exit 2
    fi
    SCAN_DIRS+=("$dir")
  done
else
  REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  cd "$REPO_ROOT"
  for dir in crates tests; do
    if [[ -d "$dir" ]]; then
      SCAN_DIRS+=("$dir")
    fi
  done
  if [[ ${#SCAN_DIRS[@]} -eq 0 ]]; then
    echo "OK: no crates/ or tests/ directories present yet (ceiling: ${MAX_LINES} lines)."
    exit 0
  fi
fi

# Pipe directly (no process substitution) so `set -o pipefail` propagates find/sort errors
# identically on macOS Bash 3.2 and Linux GNU Bash.
find "${SCAN_DIRS[@]}" \( -name .git -o -name target \) -prune -o \( -type f -o -type l \) -name '*.rs' -print0 \
  | LC_ALL=C sort -z \
  | {
      VIOLATIONS=0
      CHECKED=0

      while IFS= read -r -d '' file; do
        if [[ -L "$file" && -d "$file" ]]; then
          continue
        fi

        CHECKED=$((CHECKED + 1))
        if [[ -L "$file" && ! -f "$file" ]]; then
          printf 'FAIL: %s is a broken symlink\n' "$file" >&2
          VIOLATIONS=$((VIOLATIONS + 1))
          continue
        fi

        lines=$(awk 'END { print NR + 0 }' < "$file")
        if [[ "$lines" -gt "$MAX_LINES" ]]; then
          printf 'FAIL: %s has %s lines (max allowed: %s)\n' "$file" "$lines" "$MAX_LINES" >&2
          VIOLATIONS=$((VIOLATIONS + 1))
        fi
      done

      if [[ "$VIOLATIONS" -gt 0 ]]; then
        printf 'File length check failed: %s violation(s) across %s Rust file(s) (ceiling: %s lines).\n' \
          "$VIOLATIONS" "$CHECKED" "$MAX_LINES" >&2
        exit 1
      fi

      printf 'OK: checked %s Rust file(s); all within <= %s lines.\n' "$CHECKED" "$MAX_LINES"
    }
