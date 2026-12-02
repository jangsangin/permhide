# PermHide — LSPosed module

Closes the one leak the kernel UID filter can't reach: the **permission-visibility**
side channel. A scanner enumerates "which UID holds permission X" and cross-checks it
against `getPackagesForUid` (already hidden by HMA). For a hidden app the first query
still leaks its UID, so the mismatch reveals it. PermHide answers that query as if the
hidden apps held nothing, so both sides agree again.

## What it hooks (process `android` only)

- **checkPermission / checkUidPermission** — the UID-direct permission check. When an
  app asks whether a *different, hidden* UID holds a permission, PermHide returns DENIED.
- **getPackagesHoldingPermissions** — hidden packages are dropped from the result list.

Scope guard: filters only when the **caller is an ordinary app** (uid ≥ 10000) asking
about a *different* UID. Self-checks and system/root callers pass through untouched, so
the hidden apps keep their own permissions and your launcher/settings are unaffected.
Every callback is wrapped so a signature mismatch on a given Android version can never
crash system_server — worst case the hook does nothing.

## Hidden list

`/data/system/perm_hide.list` — one **package name** per line, `#` for comments.
Resolved to UIDs via `packages.list` and re-read on mtime change (no reboot, no
reinstall to edit). Keep it matched to the apps you hide in HMA.

### Build it automatically from a Duck Detector report

`tools/permhide-import.sh` reads a report's "UID permission visibility" finding, resolves
the flagged UIDs to package names, and writes/merges the list for you:

```
su
sh tools/permhide-import.sh /sdcard/Download/duck_detector_report_XXXX.txt
```

- merges with any existing entries by default; `--replace` to overwrite; `--dry-run` to preview.
- takes effect on the next scan, no reboot needed.

### Or by hand

```
su
cp perm_hide.list /data/system/perm_hide.list
chown system:system /data/system/perm_hide.list
chmod 600 /data/system/perm_hide.list
```

## Build the APK (GitHub Actions)

Push and run the **Build PermHide** workflow (Actions tab); the debug APK is attached as
an artifact. No gradle wrapper jar is committed — the workflow installs Gradle itself.
Locally: `gradle assembleDebug` → `app/build/outputs/apk/debug/`.

## Install / activate

1. Install the APK.
2. In LSPosed: enable the module, tick scope **System Framework (android)**.
3. Reboot (system_server hooks need a fresh boot).
4. Create `/data/system/perm_hide.list` (import script above).
5. Re-run the scan.

The LSPosed log shows `PermHide: active in system_server, N method(s) hooked; hidden=M`
at boot — confirm N > 0 and M = your list size.

## Safety

- This hooks system_server. If a boot ever hangs, disable the module from LSPosed and
  reboot. Confirm a clean boot with the module on and an empty list first, then populate it.
- Not a root-detection bypass guarantee; a privacy hook for your own device.
