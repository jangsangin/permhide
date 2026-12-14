// SPDX-License-Identifier: GPL-2.0-only
package com.leseraphim.permhide;

import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.os.Binder;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import de.robv.android.xposed.IXposedHookLoadPackage;
import de.robv.android.xposed.XC_MethodHook;
import de.robv.android.xposed.XposedBridge;
import de.robv.android.xposed.XposedHelpers;
import de.robv.android.xposed.callbacks.XC_LoadPackage.LoadPackageParam;

/**
 * PermHide — hides chosen apps from per-UID permission enumeration in system_server,
 * so a scanner that asks "does UID X hold permission P" and cross-checks it against
 * getPackagesForUid (already hidden by HMA) no longer finds the "permission present,
 * no package" mismatch for the hidden apps.
 *
 * Two fronts, all gated to app callers only and wrapped so a signature mismatch on a
 * given Android version can never crash system_server:
 *   1) UID-direct permission check (checkPermission / checkUidPermission) -> DENIED
 *      when an app asks about a different, hidden UID; self and system callers pass through.
 *   2) bulk package/permission enumerations (getPackagesHoldingPermissions,
 *      getInstalledPackages/getInstalledApplications + *AsUser) -> hidden packages dropped
 *      from the returned list, so per-UID granted permissions read from
 *      PackageInfo.requestedPermissionsFlags cannot leak a hidden app.
 *
 * Hidden set: package names in /data/system/perm_hide.list, resolved to app-IDs via
 * /data/system/packages.list (re-read on mtime change; no reboot to edit the list).
 */
public class PermHide implements IXposedHookLoadPackage {

    private static final String TAG = "PermHide";
    private static final String LIST_PATH = "/data/system/perm_hide.list";
    private static final String PKGS_PATH = "/data/system/packages.list";
    private static final int PERMISSION_DENIED = -1;

    private static final String[] PKG_HOLDING_CLASSES = {
            "com.android.server.pm.ComputerEngine",
            "com.android.server.pm.PackageManagerService$ComputerEngine",
            "com.android.server.pm.PackageManagerService$IPackageManagerImpl",
            "com.android.server.pm.PackageManagerService",
    };
    private static final String[] AM_CLASSES = {
            "com.android.server.am.ActivityManagerService",
    };
    private static final String[] PERMMGR_CLASSES = {
            "com.android.server.pm.permission.PermissionManagerServiceImpl",
            "com.android.server.pm.permission.PermissionManagerService",
    };

    private static volatile Set<Integer> sHiddenAppIds = new HashSet<>();
    private static volatile long sStamp = -1L;

    /* diagnostic throttle: log the first few hits per hooked method name */
    private static final java.util.Map<String, Integer> sDiagCount =
            new java.util.concurrent.ConcurrentHashMap<>();
    private static final int DIAG_MAX = 3;

    /* ---- hidden app-id resolution ---- */

    private static Set<Integer> hiddenAppIds() {
        try {
            File lf = new File(LIST_PATH), pf = new File(PKGS_PATH);
            long stamp = (lf.exists() ? lf.lastModified() : 0L)
                    ^ (pf.exists() ? pf.lastModified() * 31 : 0L);
            if (stamp != sStamp) {
                Set<String> names = new HashSet<>();
                if (lf.exists()) {
                    try (BufferedReader r = new BufferedReader(new FileReader(lf))) {
                        String line;
                        while ((line = r.readLine()) != null) {
                            line = line.trim();
                            if (!line.isEmpty() && !line.startsWith("#")) names.add(line);
                        }
                    }
                }
                Set<Integer> ids = new HashSet<>();
                if (!names.isEmpty() && pf.exists()) {
                    try (BufferedReader r = new BufferedReader(new FileReader(pf))) {
                        String line;
                        while ((line = r.readLine()) != null) {
                            // packages.list: "<pkg> <uid> <debug> <dataDir> <seinfo> ..."
                            int sp = line.indexOf(' ');
                            if (sp <= 0) continue;
                            String pkg = line.substring(0, sp);
                            if (!names.contains(pkg)) continue;
                            int sp2 = line.indexOf(' ', sp + 1);
                            String uidStr = (sp2 > 0) ? line.substring(sp + 1, sp2)
                                                      : line.substring(sp + 1);
                            try {
                                ids.add(Integer.parseInt(uidStr.trim()) % 100000);
                            } catch (NumberFormatException ignored) {
                            }
                        }
                    }
                }
                sHiddenAppIds = ids;
                sStamp = stamp;
            }
        } catch (Throwable ignored) {
        }
        return sHiddenAppIds;
    }

    /* ---- hook installation ---- */

    @Override
    public void handleLoadPackage(LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;

        int n = 0;
        n += hookByName(lp, AM_CLASSES, "checkPermission", sDenyUidPerm);
        n += hookByName(lp, PERMMGR_CLASSES, "checkUidPermission", sDenyUidPerm);
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getPackagesHoldingPermissions", sFilterList);
        // Newer Duck Detector builds read per-UID granted permissions straight from
        // PackageInfo.requestedPermissionsFlags via getInstalledPackages(GET_PERMISSIONS),
        // bypassing checkUidPermission. Drop hidden packages from the bulk enumerations too so
        // the permission view stays consistent with getPackagesForUid (which HMA hides).
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getInstalledPackages", sFilterList);
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getInstalledPackagesAsUser", sFilterList);
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getInstalledApplications", sFilterList);
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getInstalledApplicationsAsUser", sFilterList);

        XposedBridge.log(TAG + ": active in system_server, " + n + " method(s) hooked; hidden="
                + hiddenAppIds().size());
    }

    private static int hookByName(LoadPackageParam lp, String[] classes, String method,
                                  XC_MethodHook cb) {
        int count = 0;
        for (String cn : classes) {
            Class<?> cls;
            try {
                cls = XposedHelpers.findClass(cn, lp.classLoader);
            } catch (Throwable t) {
                continue;
            }
            for (Method m : declaredUpTo(cls, 3)) {
                if (!m.getName().equals(method)) continue;
                try {
                    XposedBridge.hookMethod(m, cb);
                    count++;
                    XposedBridge.log(TAG + ":hook " + m.getDeclaringClass().getName()
                            + "#" + method);
                } catch (Throwable t) {
                    XposedBridge.log(TAG + ": hook failed " + cn + "#" + method + ": " + t);
                }
            }
        }
        return count;
    }

    private static List<Method> declaredUpTo(Class<?> cls, int depth) {
        List<Method> out = new ArrayList<>();
        Class<?> c = cls;
        int d = 0;
        while (c != null && d++ < depth) {
            try {
                out.addAll(Arrays.asList(c.getDeclaredMethods()));
            } catch (Throwable ignored) {
            }
            c = c.getSuperclass();
        }
        return out;
    }

    /* ---- hook 1: UID-direct permission check -> DENIED for hidden uids ---- */

    private static final XC_MethodHook sDenyUidPerm = new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            try {
                int callingApp = Binder.getCallingUid() % 100000;
                if (callingApp < 10000) return; // only app callers

                Set<Integer> hide = hiddenAppIds();
                if (hide.isEmpty()) return;

                Integer queriedUid = uidArgOf(param.method.getName(), param.args);
                if (queriedUid == null) return;
                int queriedApp = queriedUid % 100000;
                if (queriedApp < 10000) return;        // only app targets
                if (queriedApp == callingApp) return;  // never a self-check
                if (!hide.contains(queriedApp)) return;

                String dm = param.method.getName();
                Integer dseen = sDiagCount.get("deny:" + dm);
                if (dseen == null || dseen < DIAG_MAX) {
                    sDiagCount.put("deny:" + dm, (dseen == null ? 1 : dseen + 1));
                    XposedBridge.log(TAG + "-DIAG deny " + dm + " caller=" + callingApp
                            + " target=" + queriedApp);
                }

                param.setResult(PERMISSION_DENIED);
            } catch (Throwable ignored) {
            }
        }
    };

    /** checkPermission(String perm, int pid, int uid) -> last int; checkUidPermission(int uid, ...) -> first int. */
    private static Integer uidArgOf(String method, Object[] args) {
        if (args == null) return null;
        if ("checkUidPermission".equals(method)) {
            if (args.length >= 1 && args[0] instanceof Integer) return (Integer) args[0];
            return null;
        }
        for (int i = args.length - 1; i >= 0; i--) {
            if (args[i] instanceof Integer) return (Integer) args[i];
        }
        return null;
    }

    /* ---- hook 2: getPackagesHoldingPermissions -> drop hidden packages ---- */

    private static final XC_MethodHook sFilterList = new XC_MethodHook() {
        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            try {
                int callingApp = Binder.getCallingUid() % 100000;
                if (callingApp < 10000) return;
                Set<Integer> hide = hiddenAppIds();
                if (hide.isEmpty()) return;

                Object result = param.getResult();
                if (result == null) return;

                boolean isSlice = result.getClass().getName()
                        .equals("android.content.pm.ParceledListSlice");
                Object listObj = isSlice ? XposedHelpers.callMethod(result, "getList") : result;
                if (!(listObj instanceof List)) return;

                List<?> in = (List<?>) listObj;
                List<Object> keep = new ArrayList<>(in.size());
                int hiddenInInput = 0;
                for (Object o : in) {
                    int uid = uidOf(o);
                    if (uid >= 0 && hide.contains(uid % 100000)) hiddenInInput++;
                    if (uid < 0 || !hide.contains(uid % 100000)) keep.add(o);
                }

                String mName = param.method.getName();
                Integer seen = sDiagCount.get(mName);
                // Always log when hidden apps are present in a result (the interesting case);
                // otherwise throttle the noisy empty calls so early boot traffic can't bury
                // the detector's own scan.
                boolean interesting = hiddenInInput > 0;
                if (interesting || seen == null || seen < DIAG_MAX) {
                    sDiagCount.put(mName, (seen == null ? 1 : seen + 1));
                    XposedBridge.log(TAG + "-DIAG " + mName
                            + " cls=" + param.method.getDeclaringClass().getName()
                            + " caller=" + callingApp
                            + " in=" + in.size()
                            + " hiddenInInput=" + hiddenInInput
                            + " dropped=" + (in.size() - keep.size()));
                }

                if (keep.size() == in.size()) return;

                if (isSlice) {
                    param.setResult(XposedHelpers.newInstance(
                            XposedHelpers.findClass("android.content.pm.ParceledListSlice", null),
                            keep));
                } else {
                    param.setResult(keep);
                }
            } catch (Throwable ignored) {
            }
        }
    };

    private static int uidOf(Object o) {
        if (o instanceof PackageInfo) {
            ApplicationInfo ai = ((PackageInfo) o).applicationInfo;
            return ai != null ? ai.uid : -1;
        }
        if (o instanceof ApplicationInfo) return ((ApplicationInfo) o).uid;
        return -1;
    }
}
