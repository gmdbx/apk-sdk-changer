package io.github.gmdbx.apksdkchanger;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

final class ApkProcessor {
    static final int DEFAULT_TARGET = 37;
    private static final String MANIFEST = "AndroidManifest.xml";
    private static final int MAX_MANIFEST_SIZE = 8 * 1024 * 1024;

    private ApkProcessor() {}

    static void process(File source, File unsigned, File signed, Integer target,
                        ApkSigner.SignerConfig signer) throws Exception {
        try (ZipFile input = new ZipFile(source)) {
            byte[] manifest = readManifest(input);
            if (target != null) {
                AndroidManifestBlock xml = AndroidManifestBlock.load(new ByteArrayInputStream(manifest));
                if (xml.getManifestElement() == null) {
                    throw new IOException("Некорректный манифест APK.");
                }
                if (xml.isSplit()) {
                    throw new IOException("Выбери самостоятельный APK. Сплит-пакеты не поддерживаются.");
                }
                Integer minimum = xml.getMinSdkVersion();
                if (minimum != null && target < minimum) {
                    throw new IOException("Укажи targetSdkVersion не ниже minSdkVersion (" + minimum + ").");
                }
                xml.setTargetSdkVersion(target);
                xml.refreshFull();
                manifest = xml.getBytes();
            }
            repack(input, unsigned, manifest, target != null);
        }

        new ApkSigner.Builder(Collections.singletonList(signer))
                .setInputApk(unsigned)
                .setOutputApk(signed)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(true)
                .setV4SigningEnabled(false)
                .setLibraryPageAlignmentBytes(16384)
                .build()
                .sign();

        ApkVerifier.Result result = new ApkVerifier.Builder(signed).build().verify();
        if (!result.isVerified()) {
            throw new IOException("Проверка подписи APK завершилась ошибкой: " + result.getErrors());
        }
    }

    private static byte[] readManifest(ZipFile input) throws IOException {
        ZipEntry entry = input.getEntry(MANIFEST);
        if (entry == null || entry.getSize() > MAX_MANIFEST_SIZE) {
            throw new IOException("В архиве отсутствует корректный AndroidManifest.xml.");
        }
        try (InputStream stream = input.getInputStream(entry);
             ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int count;
            while ((count = stream.read(buffer)) != -1) {
                if (bytes.size() + count > MAX_MANIFEST_SIZE) {
                    throw new IOException("Слишком большой AndroidManifest.xml.");
                }
                bytes.write(buffer, 0, count);
            }
            return bytes.toByteArray();
        }
    }

    private static void repack(ZipFile input, File file, byte[] manifest, boolean edited)
            throws IOException {
        try (ZipOutputStream output = new ZipOutputStream(
                new BufferedOutputStream(new FileOutputStream(file)))) {
            byte[] buffer = new byte[64 * 1024];
            Enumeration<? extends ZipEntry> entries = input.entries();
            while (entries.hasMoreElements()) {
                ZipEntry original = entries.nextElement();
                String name = original.getName();
                if (isSignature(name)) {
                    continue;
                }

                boolean replace = edited && name.equals(MANIFEST);
                ZipEntry entry = new ZipEntry(name);
                // A fixed DOS-compatible date avoids an automatic extended timestamp field.
                entry.setTime(1_262_304_000_000L);
                entry.setMethod(original.getMethod());
                if (entry.getMethod() == ZipEntry.STORED) {
                    if (replace) {
                        CRC32 crc = new CRC32();
                        crc.update(manifest);
                        entry.setSize(manifest.length);
                        entry.setCrc(crc.getValue());
                    } else {
                        entry.setSize(original.getSize());
                        entry.setCrc(original.getCrc());
                    }
                }
                output.putNextEntry(entry);
                if (replace) {
                    output.write(manifest);
                } else {
                    try (InputStream data = input.getInputStream(original)) {
                        int count;
                        while ((count = data.read(buffer)) != -1) {
                            output.write(buffer, 0, count);
                        }
                    }
                }
                output.closeEntry();
            }
        }
    }

    private static boolean isSignature(String path) {
        String name = path.toUpperCase(Locale.ROOT);
        if (name.equals("STAMP-CERT-SHA256")) {
            return true;
        }
        if (!name.startsWith("META-INF/") || name.indexOf('/', 9) >= 0) {
            return false;
        }
        return name.equals("META-INF/MANIFEST.MF") || name.startsWith("META-INF/SIG-")
                || name.endsWith(".SF") || name.endsWith(".RSA")
                || name.endsWith(".DSA") || name.endsWith(".EC");
    }

}
