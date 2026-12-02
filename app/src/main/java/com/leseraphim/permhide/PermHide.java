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
 *
 *  1) The UID-direct permission check — Context.checkPermission(perm, pid, uid) lands on
 *     ActivityManagerService.checkPermission / PermissionManager(.checkUidPermission).
 *     When an app asks about a *different*, hidden UID, we answer DENIED. A self-check
 *     (caller == queried uid) and any system/root caller are left untouched, so the
 *     hidden apps keep their own permissions and the system is unaffected.
 *
 *  2) getPackagesHoldingPermissions — list-returning path, filtered the same way (kept
 *     as belt-and-suspenders; a scanner may use either).
 *
 * Hidden set: package names in /data/system/perm_hide.list, resolved to app-IDs via
 * /data/system/packages.list (re-read on mtime change; no reboot to edit the list).
 */
public class PermHide implements IXposedHookLoadPackage {

    private static final String TAG = "PermHide";
    private static final String LIST_PATH = "/data/system/perm_hide.list";
    private static final String PKGS_PATH = "/data/system/packages.list";
    private static final int PERMISSION_DENIED = -1;

    /* Holder classes for each method, tried in order; missing ones skipped silently. */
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

    /* ---- DIAGNOSTIC: which system_server method does the scanner actually call? ----
     * Logs, once per (caller-uid, class#method), every curated permission/package/uid
     * call made by an app caller. One scan then names the real entry point in the log.
     * Remove once the method is known. */
    private static final String[] DIAG_CLASSES = {
            "com.android.server.pm.permission.PermissionManagerServiceImpl",
            "com.android.server.pm.permission.PermissionManagerService",
            "com.android.server.pm.ComputerEngine",
            "com.android.server.pm.PackageManagerService",
            "com.android.server.pm.PackageManagerService$IPackageManagerImpl",
            "com.android.server.am.ActivityManagerService",
            "com.android.server.appop.AppOpsService",
    };
    private static final Set<String> DIAG_METHODS = new HashSet<>(Arrays.asList(
            "checkPermission", "checkUidPermission", "checkPermissionForDataDelivery",
            "checkPermissionForPreflight", "getPackagesHoldingPermissions",
            "getInstalledPackages", "getInstalledApplications", "getPackagesForUid",
            "getNamesForUids", "getPackageGids", "getAppOpPermissionPackages",
            "getPermissionFlags", "getAllPermissionStates", "checkOperation",
            "checkOperationRaw", "checkPackage", "getPackagesForOps", "getUidOps",
            "getOpsForPackage", "noteOperation", "getGrantedPermissions"));
    private static final Set<String> sSeen = java.util.Collections.synchronizedSet(new HashSet<String>());

    @Override
    public void handleLoadPackage(LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;

        int n = 0;
        n += hookByName(lp, AM_CLASSES, "checkPermission", sDenyUidPerm);
        n += hookByName(lp, PERMMGR_CLASSES, "checkUidPermission", sDenyUidPerm);
        n += hookByName(lp, PKG_HOLDING_CLASSES, "getPackagesHoldingPermissions", sFilterList);

        // Diagnostic loggers (no filtering) across the candidate method set.
        int diag = 0;
        for (String cn : DIAG_CLASSES) {
            Class<?> cls;
            try {
                cls = XposedHelpers.findClass(cn, lp.classLoader);
            } catch (Throwable t) {
                continue;
            }
            for (Method m : declaredUpTo(cls, 3)) {
                if (!DIAG_METHODS.contains(m.getName())) continue;
                try {
                    XposedBridge.hookMethod(m, sDiag);
                    diag++;
                } catch (Throwable ignored) {
                }
            }
        }

        int hideCount = hiddenAppIds().size();
        XposedBridge.log(TAG + ": active in system_server, " + n + " filter + " + diag
                + " diag method(s) hooked; hidden app-ids=" + hideCount + " " + hiddenAppIds());
    }

    private static final XC_MethodHook sDiag = new XC_MethodHook() {
        @Override
        protected void beforeHookedMethod(MethodHookParam param) {
            try {
                int caller = Binder.getCallingUid();
                if (caller % 100000 < 10000) return; // app callers only
                String cls = param.method.getDeclaringClass().getSimpleName();
                String key = caller + "|" + cls + "#" + param.method.getName();
                if (!sSeen.add(key)) return; // once per (caller, method)
                XposedBridge.log(TAG + "/DIAG: caller=" + caller + " "
                        + cls + "#" + param.method.getName() + " args=" + summarize(param.args));
            } catch (Throwable ignored) {
            }
        }
    };

    private static String summarize(Object[] args) {
        if (args == null) return "[]";
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < args.length; i++) {
            if (i > 0) sb.append(", ");
            Object a = args[i];
            if (a == null) sb.append("null");
            else if (a instanceof Integer || a instanceof Long) sb.append(a);
            else if (a instanceof String) sb.append('"').append(a).append('"');
            else if (a instanceof String[]) sb.append("String[").append(((String[]) a).length).append(']');
            else sb.append(a.getClass().getSimpleName());
        }
        return sb.append(']').toString();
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
                if (queriedApp < 10000) return;           // only app targets
                if (queriedApp == callingApp) return;      // never a self-check
                if (!hide.contains(queriedApp)) return;    // only our hidden set

                param.setResult(PERMISSION_DENIED);
                XposedBridge.log(TAG + ": denied " + permArgOf(param.method.getName(), param.args)
                        + " for uid " + queriedUid + " to caller " + Binder.getCallingUid());
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": deny err: " + t);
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
        // checkPermission: uid is the last int argument
        for (int i = args.length - 1; i >= 0; i--) {
            if (args[i] instanceof Integer) return (Integer) args[i];
        }
        return null;
    }

    private static String permArgOf(String method, Object[] args) {
        if (args == null) return "?";
        for (Object a : args) if (a instanceof String) return (String) a;
        return "?";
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
                for (Object o : in) {
                    int uid = uidOf(o);
                    if (uid < 0 || !hide.contains(uid % 100000)) keep.add(o);
                }
                if (keep.size() == in.size()) return;

                if (isSlice) {
                    param.setResult(XposedHelpers.newInstance(
                            XposedHelpers.findClass("android.content.pm.ParceledListSlice", null),
                            keep));
                } else {
                    param.setResult(keep);
                }
            } catch (Throwable t) {
                XposedBridge.log(TAG + ": filter err: " + t);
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
