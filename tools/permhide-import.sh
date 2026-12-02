#!/system/bin/sh
# permhide-import.sh — build /data/system/perm_hide.list from a Duck Detector report.
#
# Reads the "UID permission visibility (experimental)" finding in the report, takes the
# flagged app UIDs, resolves each to its package name via /data/system/packages.list, and
# merges them into /data/system/perm_hide.list (keeping any entries already there).
#
# Run as root:
#   sh permhide-import.sh /sdcard/Download/duck_detector_report_XXXX.txt
#
# Options:
#   --replace   overwrite the list instead of merging (default: merge/append)
#   --dry-run   print what would be added, write nothing
#
# The module re-reads the list live, so the new entries take effect on the next scan
# with no reboot and no reinstall.

set -eu

LIST=/data/system/perm_hide.list
PKGS=/data/system/packages.list
REPLACE=0
DRYRUN=0
REPORT=""

for a in "$@"; do
    case "$a" in
        --replace) REPLACE=1 ;;
        --dry-run) DRYRUN=1 ;;
        -*) echo "unknown option: $a" >&2; exit 2 ;;
        *)  REPORT="$a" ;;
    esac
done

if [ -z "$REPORT" ] || [ ! -f "$REPORT" ]; then
    echo "usage: sh permhide-import.sh [--replace] [--dry-run] <duck_detector_report.txt>" >&2
    exit 2
fi
if [ ! -r "$PKGS" ]; then
    echo "error: cannot read $PKGS (run as root)" >&2
    exit 1
fi

# Flagged app UIDs: taken from the "UIDs: <csv>" summary of the permission-visibility
# finding (the authoritative list; this deliberately excludes the scanner's own UID and
# any "UID=..." lines elsewhere in the report). Range 10000-19999 only; de-duplicated.
UIDS=$(grep -oE 'UIDs: [0-9, ]+' "$REPORT" 2>/dev/null | grep -oE '1[0-9]{4}' | sort -un || true)

if [ -z "$UIDS" ]; then
    echo "No flagged app UIDs found in: $REPORT"
    echo "(nothing to do — the report may have no UID-permission-visibility finding)"
    exit 0
fi

# Resolve UID -> package via packages.list ("<pkg> <uid> ...").
NEW=""
for u in $UIDS; do
    pkg=$(awk -v u="$u" '$2==u{print $1; exit}' "$PKGS")
    if [ -n "$pkg" ]; then
        NEW="$NEW$pkg
"
    else
        echo "  (uid $u has no package in packages.list — skipped)" >&2
    fi
done

# Merge with existing list unless --replace.
if [ "$REPLACE" -eq 0 ] && [ -f "$LIST" ]; then
    OLD=$(grep -vE '^[[:space:]]*(#|$)' "$LIST" 2>/dev/null || true)
    MERGED=$(printf '%s\n%s\n' "$OLD" "$NEW" | sed '/^[[:space:]]*$/d' | sort -u)
else
    MERGED=$(printf '%s\n' "$NEW" | sed '/^[[:space:]]*$/d' | sort -u)
fi

COUNT=$(printf '%s\n' "$MERGED" | sed '/^$/d' | wc -l | tr -d ' ')

if [ "$DRYRUN" -eq 1 ]; then
    echo "[dry-run] would write $COUNT package(s) to $LIST:"
    printf '%s\n' "$MERGED"
    exit 0
fi

printf '%s\n' "$MERGED" > "$LIST"
chown system:system "$LIST" 2>/dev/null || true
chmod 600 "$LIST" 2>/dev/null || true

echo "Wrote $COUNT package(s) to $LIST:"
printf '%s\n' "$MERGED"
echo "Done. Re-run the scan (no reboot needed)."
