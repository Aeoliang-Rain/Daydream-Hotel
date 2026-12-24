package org.daydream.nativeapp;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Atomic UI asset extraction cache keyed by (versionCode, apkLastUpdateTime).
 * Skips redundant multi-megabyte APK asset extraction on subsequent launches while
 * staging upgrades into a sibling directory before atomic renameTo replacement.
 */
final class AssetCache {
    @FunctionalInterface
    interface Extractor {
        void extractTo(File targetRoot) throws IOException;
    }

    private AssetCache() {}

    static String dirName(long versionCode) {
        return "ui-" + versionCode;
    }

    static String readyMarkerName(long versionCode, long apkLastUpdateTime) {
        return ".ready-" + versionCode + "-" + apkLastUpdateTime;
    }

    static boolean isReady(File targetDir, long versionCode, long apkLastUpdateTime) {
        if (targetDir == null || !targetDir.isDirectory()) {
            return false;
        }
        File marker = new File(targetDir, readyMarkerName(versionCode, apkLastUpdateTime));
        if (!marker.isFile()) {
            return false;
        }
        return hasCriticalEntries(targetDir);
    }

    static boolean hasCriticalEntries(File root) {
        File index = new File(root, "index.html");
        if (!index.isFile() || index.length() <= 0) {
            return false;
        }
        File assets = new File(root, "assets");
        if (!assets.isDirectory()) {
            return false;
        }
        String[] assetChildren = assets.list();
        if (assetChildren == null || assetChildren.length == 0) {
            return false;
        }
        File device = new File(root, "device");
        if (!device.isDirectory()) {
            return false;
        }
        String[] deviceChildren = device.list();
        return deviceChildren != null && deviceChildren.length > 0;
    }

    static File prepare(
            File baseDir, long versionCode, long apkLastUpdateTime, Extractor extractor)
            throws IOException {
        if (baseDir == null || (!baseDir.isDirectory() && !baseDir.mkdirs())) {
            throw new IOException("Base directory unavailable");
        }
        File targetDir = new File(baseDir, dirName(versionCode));
        if (isReady(targetDir, versionCode, apkLastUpdateTime)) {
            cleanupStaleDirs(baseDir, targetDir.getName());
            return targetDir;
        }

        File staging =
                new File(baseDir, "ui-staging-" + versionCode + "-" + UUID.randomUUID());
        if (!staging.mkdirs()) {
            throw new IOException("Unable to create staging directory");
        }
        File backup = null;
        boolean swapped = false;
        try {
            extractor.extractTo(staging);
            if (!hasCriticalEntries(staging)) {
                throw new IOException("Extracted UI bundle missing critical entries");
            }
            writeMarker(staging, versionCode, apkLastUpdateTime);

            if (targetDir.exists()) {
                backup = new File(baseDir, "ui-old-" + versionCode + "-" + UUID.randomUUID());
                if (!targetDir.renameTo(backup)) {
                    backup = null;
                    deleteRecursively(targetDir);
                }
            }
            if (!staging.renameTo(targetDir)) {
                if (backup != null && backup.exists() && !targetDir.exists()) {
                    backup.renameTo(targetDir);
                }
                throw new IOException("Atomic swap into target UI directory failed");
            }
            swapped = true;
        } finally {
            if (!swapped) {
                deleteRecursively(staging);
            }
            if (backup != null && swapped) {
                deleteRecursively(backup);
            }
        }
        cleanupStaleDirs(baseDir, targetDir.getName());
        return targetDir;
    }

    private static void writeMarker(File dir, long versionCode, long apkLastUpdateTime)
            throws IOException {
        File marker = new File(dir, readyMarkerName(versionCode, apkLastUpdateTime));
        byte[] payload = (versionCode + ":" + apkLastUpdateTime + "\n").getBytes(StandardCharsets.UTF_8);
        try (FileOutputStream out = new FileOutputStream(marker)) {
            out.write(payload);
            out.getFD().sync();
        }
    }

    static void cleanupStaleDirs(File baseDir, String keepName) {
        File[] children = baseDir.listFiles();
        if (children == null) {
            return;
        }
        for (File child : children) {
            String name = child.getName();
            if (name.startsWith("ui-") && !name.equals(keepName)) {
                deleteRecursively(child);
            }
        }
    }

    static void deleteRecursively(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        if (file.isDirectory()) {
            File[] children = file.listFiles();
            if (children != null) {
                for (File child : children) {
                    deleteRecursively(child);
                }
            }
        }
        file.delete();
    }
}
