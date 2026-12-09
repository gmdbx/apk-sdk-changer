package io.github.gmdbx.apksdkchanger;

import com.android.apksig.ApkSigner;
import com.android.apksig.ApkVerifier;
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock;
import com.reandroid.arsc.chunk.xml.ResXmlAttribute;
import com.reandroid.arsc.chunk.xml.ResXmlElement;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.BufferedOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Collections;
import java.util.Enumeration;
import java.util.Iterator;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

final class ApkProcessor {
    static final int DEFAULT_TARGET = 37;
    private static final int EXPORTED_ID = 0x01010010;
    private static final int NAME_ID = 0x01010003;
    private static final int MAX_SDK_VERSION_ID = 0x01010271;
    private static final String ALL_FILES_PERMISSION = "android.permission.MANAGE_EXTERNAL_STORAGE";
    private static final String MANIFEST = "AndroidManifest.xml";
    private static final int MAX_MANIFEST_SIZE = 8 * 1024 * 1024;

    private ApkProcessor() {}

    static void process(File source, File unsigned, File signed, Integer target,
                        boolean allFilesAccess, ApkSigner.SignerConfig signer) throws Exception {
        boolean editManifest = target != null || allFilesAccess;
        try (ZipFile input = new ZipFile(source)) {
            byte[] manifest = readManifest(input);
            if (editManifest) {
                AndroidManifestBlock xml = AndroidManifestBlock.load(new ByteArrayInputStream(manifest));
                if (xml.getManifestElement() == null) {
                    throw new IOException("Некорректный манифест APK.");
                }
                if (xml.isSplit()) {
                    throw new IOException("Выбери самостоятельный APK. Сплит-пакеты не поддерживаются.");
                }
                if (target != null) {
                    setTargetSdk(xml, target);
                }
                if (allFilesAccess) {
                    xml.addUsesPermission(ALL_FILES_PERMISSION).removeAttributesWithId(MAX_SDK_VERSION_ID);
                }
                xml.refreshFull();
                manifest = xml.getBytes();
            }
            repack(input, unsigned, manifest, editManifest);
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

    private static void setTargetSdk(AndroidManifestBlock xml, int target) throws IOException {
        Integer minimum = xml.getMinSdkVersion();
        if (minimum != null && target < minimum) {
            throw new IOException("Укажи targetSdkVersion не ниже minSdkVersion (" + minimum + ").");
        }
        xml.setTargetSdkVersion(target);
        if (target >= 31) {
            declareExportedComponents(xml.getManifestElement());
        }
    }

    private static void declareExportedComponents(ResXmlElement manifest) {
        ResXmlElement application = manifest.getElement("application");
        if (application == null) {
            return;
        }

        for (Iterator<?> children = application.getElements(); children.hasNext(); ) {
            ResXmlElement component = (ResXmlElement) children.next();
            String tag = component.getName();
            boolean activity = "activity".equals(tag) || "activity-alias".equals(tag);
            if ((!activity && !"service".equals(tag) && !"receiver".equals(tag))
                    || component.hasAttribute(EXPORTED_ID)
                    || component.getElement("intent-filter") == null) {
                continue;
            }

            boolean exported = activity && hasLauncherFilter(component);
            ResXmlAttribute attribute = component.getOrCreateAndroidAttribute("exported", EXPORTED_ID);
            attribute.setValueAsBoolean(exported);
        }
    }

    private static boolean hasLauncherFilter(ResXmlElement component) {
        for (Iterator<?> filters = component.getElements("intent-filter"); filters.hasNext(); ) {
            ResXmlElement filter = (ResXmlElement) filters.next();
            if (hasNamedChild(filter, "action", "android.intent.action.MAIN")
                    && (hasNamedChild(filter, "category", "android.intent.category.LAUNCHER")
                    || hasNamedChild(filter, "category", "android.intent.category.LEANBACK_LAUNCHER"))) {
                return true;
            }
        }
        return false;
    }

    private static boolean hasNamedChild(ResXmlElement parent, String tag, String name) {
        for (Iterator<?> children = parent.getElements(tag); children.hasNext(); ) {
            ResXmlElement child = (ResXmlElement) children.next();
            ResXmlAttribute attribute = child.searchAttributeByResourceId(NAME_ID);
            if (attribute != null && name.equals(attribute.getValueAsString())) {
                return true;
            }
        }
        return false;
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
