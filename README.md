# PermHide — LSPosed module

Closes the one leak the kernel UID filter can't reach: the **permission-visibility**
side channel. A scanner app enumerates "which UIDs hold permission X" and cross-checks
it against `getPackagesForUid` (already hidden by HMA). For a hidden app the first
query still leaks its UID, so the mismatch reveals it. PermHide hooks that first query
in `system_server` and drops the hidden apps from it, so both sides agree again.

## What it hooks

- Process: `android` (system framework) only.
- Method: `getPackagesHoldingPermissions` on the PackageManager computer/service
  (whichever class exists on this Android version).
- Scope guard: only filters when the **caller is an ordinary app** (uid ≥ 10000).
  System, root, launcher and settings are never filtered, so your apps still appear
  in your own launcher and in Settings.
- Every callback is wrapped in try/catch — a signature mismatch can never crash
  system_server; worst case the hook simply does nothing.

## Hidden list

`/data/system/perm_hide.list` — one package name per line, `#` for comments.
Re-read automatically on mtime change (no reboot to edit). Match it to your HMA list.
See `perm_hide.list.example`.

```
su
cp /sdcard/perm_hide.list /data/system/perm_hide.list
chown system:system /data/system/perm_hide.list
chmod 600 /data/system/perm_hide.list
```

## Build (GitHub Actions)

Push to a repo and run the **Build PermHide** workflow (Actions tab). The debug APK is
attached as an artifact. No gradle wrapper jar is committed — the workflow installs
Gradle itself.

Locally: `gradle assembleDebug` → `app/build/outputs/apk/debug/`.

## Install / activate

1. Install the APK.
2. In LSPosed: enable the module, tick scope **System Framework (android)**.
3. Reboot (system_server hooks need a fresh boot).
4. Put your list at `/data/system/perm_hide.list`.
5. Re-run the scan.

## Safety

- This hooks system_server. If a boot ever hangs, disable the module from LSPosed
  (or boot to safe mode / remove the module zip) and reboot.
- Start with the module OFF, confirm a clean boot with it ON and an **empty** list
  first, then add packages.

## If the warning persists

The exact API a given scanner uses isn't guaranteed to be `getPackagesHoldingPermissions`.
If the UID discrepancy is still flagged after this is active, the scanner is reading the
permission another way. Capture what it calls (e.g. `logcat` around the scan, or the
module log via `XposedBridge.log`) and add that method name to `TARGET_METHODS` in
`PermHide.java` — the app-caller guard and result filter already cover the common
return types (`ParceledListSlice` / `List<PackageInfo|ApplicationInfo>`).

Not a root-detection bypass guarantee; a privacy hook for your own device.
