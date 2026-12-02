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
 * PermHide — hides a chosen set of packages from the per-UID permission-enumeration
 * path inside system_server, so an app that lists "which UIDs hold permission X" and
 * cross-checks that against getPackagesForUid (already hidden by HMA) no longer finds
 * a "permission present, no package" discrepancy for the hidden apps.
 *
 * Scope: system framework only (process "android"). Deliberately minimal — it hooks
 * ONLY getPackagesHoldingPermissions and only filters when the caller is an ordinary
 * app (uid >= 10000), so launcher / settings / system services are untouched. Every
 * callback is wrapped so a signature mismatch on a given Android version can never
 * crash system_server (worst case: the hook does nothing and the leak stays, exactly
 * the pre-module behaviour).
 *
 * Hidden list: /data/system/perm_hide.list, one package name per line, '#' comments.
 * Re-read automatically whenever the file's mtime changes (no reboot to edit the list).
 */
public class PermHide implements IXposedHookLoadPackage {

    private static final String TAG = "PermHide";
    private static final String LIST_PATH = "/data/system/perm_hide.list";

    /* Method names to filter. Keep getPackagesHoldingPermissions first; it is the
     * primary (and safest) target. More can be added here if testing shows the leak
     * uses another entry point — every one is still gated by the app-caller check. */
    private static final String[] TARGET_METHODS = {
            "getPackagesHoldingPermissions",
    };

    /* Candidate holders of those methods across Android 13..16+. Missing ones are
     * skipped silently; the real one on this build gets hooked. */
    private static final String[] TARGET_CLASSES = {
            "com.android.server.pm.ComputerEngine",
            "com.android.server.pm.PackageManagerService$ComputerEngine",
            "com.android.server.pm.PackageManagerService$IPackageManagerImpl",
            "com.android.server.pm.PackageManagerService",
    };

    private static volatile Set<String> sHidden = new HashSet<>();
    private static volatile long sMtime = -1L;

    private static Set<String> hidden() {
        try {
            File f = new File(LIST_PATH);
            long m = f.exists() ? f.lastModified() : 0L;
            if (m != sMtime) {
                Set<String> s = new HashSet<>();
                if (f.exists()) {
                    try (BufferedReader r = new BufferedReader(new FileReader(f))) {
                        String line;
                        while ((line = r.readLine()) != null) {
                            line = line.trim();
                            if (!line.isEmpty() && !line.startsWith("#")) s.add(line);
                        }
                    }
                }
                sHidden = s;
                sMtime = m;
            }
        } catch (Throwable ignored) {
        }
        return sHidden;
    }

    @Override
    public void handleLoadPackage(LoadPackageParam lp) {
        if (!"android".equals(lp.packageName)) return;

        int hooked = 0;
        for (String cn : TARGET_CLASSES) {
            Class<?> cls;
            try {
                cls = XposedHelpers.findClass(cn, lp.classLoader);
            } catch (Throwable t) {
                continue; // class absent on this build — fine
            }
            for (Method mth : collectMethods(cls)) {
                if (!isTarget(mth.getName())) continue;
                try {
                    XposedBridge.hookMethod(mth, sFilter);
                    hooked++;
                } catch (Throwable t) {
                    XposedBridge.log(TAG + ": hook failed " + cn + "#" + mth.getName() + ": " + t);
                }
            }
        }
        XposedBridge.log(TAG + ": active in system_server, " + hooked + " method(s) hooked");
    }

    private static boolean isTarget(String name) {
        for (String m : TARGET_METHODS) if (m.equals(name)) return true;
        return false;
    }

    private static List<Method> collectMethods(Class<?> cls) {
        List<Method> out = new ArrayList<>();
        Class<?> c = cls;
        int depth = 0;
        while (c != null && depth++ < 3) {
            try {
                out.addAll(Arrays.asList(c.getDeclaredMethods()));
            } catch (Throwable ignored) {
            }
            c = c.getSuperclass();
        }
        return out;
    }

    private static final XC_MethodHook sFilter = new XC_MethodHook() {
        @Override
        protected void afterHookedMethod(MethodHookParam param) {
            try {
                // Only filter for ordinary app callers; leave system/root seeing everything.
                int callingApp = Binder.getCallingUid() % 100000;
                if (callingApp < 10000) return;

                Set<String> hide = hidden();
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
                    String pkg = pkgOf(o);
                    if (pkg == null || !hide.contains(pkg)) keep.add(o);
                }
                if (keep.size() == in.size()) return; // nothing hidden in this result

                if (isSlice) {
                    Object slice = XposedHelpers.newInstance(
                            XposedHelpers.findClass("android.content.pm.ParceledListSlice", null),
                            keep);
                    param.setResult(slice);
                } else {
                    param.setResult(keep);
                }
            } catch (Throwable t) {
                // Never let a filter error propagate into system_server.
                XposedBridge.log(TAG + ": filter error: " + t);
            }
        }
    };

    private static String pkgOf(Object o) {
        if (o instanceof PackageInfo) return ((PackageInfo) o).packageName;
        if (o instanceof ApplicationInfo) return ((ApplicationInfo) o).packageName;
        return null;
    }
}
