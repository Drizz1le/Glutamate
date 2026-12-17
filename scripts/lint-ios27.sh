#!/usr/bin/env bash
# lint-ios27.sh — catch common build errors in ios27 without Xcode
# Checks: undeclared cross-file function calls, missing includes,
#         type consistency, and known wrong identifiers.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IOS27="$ROOT/Application/Dopamine/Exploits/ios27"
LIBJB="$ROOT/BaseBin/libjailbreak/src"
TMPDIR="$ROOT/scripts/.lint-tmp"
mkdir -p "$TMPDIR"
trap 'rm -rf "$TMPDIR"' EXIT
ERRORS=0

err() { echo "ERROR: $*" >&2; ERRORS=$((ERRORS + 1)); }
warn() { echo "WARN:  $*" >&2; }

# ── 1. Every function defined in igmp.c that ios27.m calls must be declared in igmp.h ──
echo "=== Check: igmp.c functions called from ios27.m are declared in igmp.h ==="

# Extract non-static function definitions from igmp.c (return_type name(...))
grep -nE '^(int|void|uint64_t|uint32_t|int64_t|bool|kern_return_t) +[a-z_]+\(' "$IOS27/igmp.c" \
  | grep -v '^[0-9]*:static ' \
  | sed -E 's/^[0-9]+:(int|void|uint64_t|uint32_t|int64_t|bool|kern_return_t) +([a-z_]+)\(.*/\2/' \
  | sort -u > "$TMPDIR/igmp_defs.txt"

# Extract function declarations from igmp.h
grep -oE '[a-z_]+\(' "$IOS27/igmp.h" | sed 's/($//' | sort -u > "$TMPDIR/igmp_decls.txt"

while IFS= read -r func; do
  # Check if ios27.m calls this function
  if grep -qw "$func" "$IOS27/ios27.m" 2>/dev/null; then
    if ! grep -qw "$func" "$TMPDIR/igmp_decls.txt" 2>/dev/null; then
      err "ios27.m calls $func() but it's not declared in igmp.h"
    fi
  fi
done < "$TMPDIR/igmp_defs.txt"

# ── 2. Check known wrong type names ──
echo "=== Check: known wrong type names ==="
if grep -n 'VTEncodedSampleInfoFlags' "$IOS27/ios27.m" 2>/dev/null; then
  err "ios27.m uses VTEncodedSampleInfoFlags (should be VTEncodeInfoFlags)"
fi

# ── 3. Check required includes in ios27.m ──
echo "=== Check: required includes ==="
# sysctlbyname needs sys/sysctl.h
if grep -q 'sysctlbyname' "$IOS27/ios27.m" && ! grep -q '#include <sys/sysctl.h>' "$IOS27/ios27.m"; then
  err "ios27.m uses sysctlbyname() but missing #include <sys/sysctl.h>"
fi

# socket functions need sys/socket.h
if grep -q 'socket(' "$IOS27/ios27.m" && ! grep -q '#include <sys/socket.h>' "$IOS27/ios27.m"; then
  err "ios27.m uses socket() but missing #include <sys/socket.h>"
fi

# mach functions need mach/mach.h
if grep -q 'mach_task_self\|IOConnectCall' "$IOS27/ios27.m" && ! grep -q '#include <mach/mach.h>' "$IOS27/ios27.m"; then
  err "ios27.m uses mach calls but missing #include <mach/mach.h>"
fi

# pipe needs unistd.h
if grep -q 'pipe(' "$IOS27/igmp.c" && ! grep -q '#include <unistd.h>' "$IOS27/igmp.c"; then
  err "igmp.c uses pipe() but missing #include <unistd.h>"
fi

# errno needs errno.h
if grep -q 'errno' "$IOS27/igmp.c" && ! grep -q '#include <errno.h>' "$IOS27/igmp.c"; then
  err "igmp.c uses errno but missing #include <errno.h>"
fi

# ── 4. Check igmp.c includes in ios27.m ──
echo "=== Check: igmp.h included in ios27.m ==="
if ! grep -q '#include "igmp.h"\|#import "igmp.h"' "$IOS27/ios27.m"; then
  err "ios27.m does not include igmp.h"
fi

# ── 5. Check for mismatched braces (rough) ──
echo "=== Check: brace balance ==="
for f in "$IOS27/igmp.c" "$IOS27/igmp.h" "$IOS27/ios27.m"; do
  opens=$(grep -o '{' "$f" | wc -l)
  closes=$(grep -o '}' "$f" | wc -l)
  if [ "$opens" -ne "$closes" ]; then
    err "$(basename "$f"): mismatched braces (opens=$opens closes=$closes)"
  fi
done

# ── 6. Check that #include targets exist (local includes only) ──
echo "=== Check: local #include targets exist ==="
for f in "$IOS27/igmp.c" "$IOS27/igmp.h" "$IOS27/ios27.m"; do
  grep -n '#include "' "$f" 2>/dev/null | sed 's/.*#include "\([^"]*\)".*/\1/' | while read -r inc; do
    if [ ! -f "$IOS27/$inc" ]; then
      warn "$(basename "$f"): #include \"$inc\" — file not in ios27 dir (may resolve via -I)"
    fi
  done || true
done

# ── 7. Check for duplicate function declarations in igmp.h ──
echo "=== Check: no duplicate declarations in igmp.h ==="
grep -oE '[a-z_]+\(' "$IOS27/igmp.h" | sed 's/($//' | sort | uniq -d | while read -r dup; do
  err "igmp.h: duplicate declaration of $dup()"
done || true

# ── 8. Cross-check info.h field references ──
echo "=== Check: koffsetof fields exist in info.h ==="
for f in "$IOS27/igmp.c" "$IOS27/ios27.m"; do
  grep -oE 'koffsetof\([a-z_]+, *[a-z_]+\)' "$f" 2>/dev/null | while read -r call; do
    struct=$(echo "$call" | sed -E 's/koffsetof\(([a-z_]+),.*/\1/')
    field=$(echo "$call" | sed -E 's/koffsetof\([a-z_]+, *([a-z_]+)\)/\1/')
    if [ -f "$LIBJB/info.h" ]; then
      if ! grep -q "\"$field\"" "$LIBJB/info.h" 2>/dev/null; then
        warn "$(basename "$f"): koffsetof($struct, $field) — \"$field\" not found as string in info.h"
      fi
    fi
  done || true
done

# ── 9. Check pbxproj: ios27 target must not link against itself ──
echo "=== Check: ios27 target does not self-link ==="
PBXPROJ="$ROOT/Application/Dopamine.xcodeproj/project.pbxproj"
if [ -f "$PBXPROJ" ]; then
  # Extract file refs inside the ios27 Frameworks build phase (between its { and })
  if sed -n '/9A00000D2DIOS27A.*Frameworks/,/);/p' "$PBXPROJ" | grep -q 'ios27\.framework'; then
    err "pbxproj: ios27 target's Frameworks phase links ios27.framework (circular self-link)"
  fi
fi

# ── 10. Check pbxproj: no duplicate UUIDs across different isa types ──
echo "=== Check: no duplicate UUIDs in pbxproj ==="
if [ -f "$PBXPROJ" ]; then
  # Extract all UUID assignments (UUID /* comment */ = {isa = TYPE)
  grep -oE '^\t\t[A-Z0-9]{24} /\*' "$PBXPROJ" 2>/dev/null | awk '{print $1}' | sort | uniq -d | while read -r dup; do
    err "pbxproj: UUID $dup appears multiple times as a top-level object"
  done || true
fi

echo ""
if [ "$ERRORS" -gt 0 ]; then
  echo "FAILED: $ERRORS error(s) found"
  exit 1
else
  echo "PASSED: no errors found"
  exit 0
fi
