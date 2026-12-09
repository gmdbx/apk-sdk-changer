package io.github.gmdbx.apksdkchanger;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import com.android.apksig.ApkSigner;

import java.io.IOException;
import java.io.InputStream;
import java.security.Key;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;

import javax.security.auth.x500.X500Principal;

final class SigningKeys {
    private static final String LOCAL_ALIAS = "apk-sdk-changer-signing";

    private SigningKeys() {}

    static ApkSigner.SignerConfig local() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        if (!store.containsAlias(LOCAL_ALIAS)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA", "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(LOCAL_ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setKeySize(2048)
                    .setCertificateSubject(new X500Principal("CN=APK SDK Changer"))
                    .setDigests(KeyProperties.DIGEST_SHA1, KeyProperties.DIGEST_SHA256,
                            KeyProperties.DIGEST_SHA512)
                    .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1,
                            KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                    .build());
            generator.generateKeyPair();
        }
        return config(store, LOCAL_ALIAS, null);
    }

    static ApkSigner.SignerConfig imported(InputStream input, char[] password, String alias)
            throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        try {
            store.load(input, password);
        } catch (IOException error) {
            throw new IOException("Не удалось открыть PKCS#12. Проверь файл и пароль.", error);
        }
        if (alias.isEmpty()) {
            Enumeration<String> aliases = store.aliases();
            while (aliases.hasMoreElements()) {
                String candidate = aliases.nextElement();
                if (store.isKeyEntry(candidate)) {
                    if (!alias.isEmpty()) {
                        throw new IOException("В хранилище несколько ключей. Укажи псевдоним.");
                    }
                    alias = candidate;
                }
            }
        }
        return config(store, alias, password);
    }

    private static ApkSigner.SignerConfig config(KeyStore store, String alias, char[] password)
            throws Exception {
        Key key = store.getKey(alias, password);
        Certificate[] chain = store.getCertificateChain(alias);
        if (!(key instanceof PrivateKey) || chain == null || chain.length == 0) {
            throw new IOException("Закрытый ключ с таким псевдонимом не найден.");
        }
        List<X509Certificate> certificates = new ArrayList<>();
        for (Certificate certificate : chain) {
            certificates.add((X509Certificate) certificate);
        }
        return new ApkSigner.SignerConfig.Builder("APKSDK", (PrivateKey) key, certificates).build();
    }
}
