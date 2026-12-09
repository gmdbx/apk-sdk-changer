package io.github.gmdbx.apksdkchanger;

import android.app.Activity;
import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.provider.OpenableColumns;
import android.provider.Settings;
import android.text.InputType;
import android.view.View;
import android.view.WindowInsets;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;

import com.android.apksig.ApkSigner;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class MainActivity extends Activity {
    private static final int PICK_APK = 1;
    private static final int PICK_KEY = 2;
    private static final int SAVE_APK = 3;
    private static final int MINT = 0xff91e0c0;
    private static final int PAPER = 0xffedf6f1;
    private static final int MUTED = 0xffacc2b9;
    private static final int PANEL = 0xff1b282b;
    private static final int ERROR = 0xffffb3ac;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private Uri source;
    private Uri keyFile;
    private File pendingFile;
    private boolean busy;
    private TextView sourceLabel;
    private TextView keyLabel;
    private TextView status;
    private Switch changeTarget;
    private CheckBox allFilesAccess;
    private CheckBox useOwnKey;
    private EditText target;
    private EditText password;
    private EditText alias;
    private LinearLayout keyFields;
    private Button pickApk;
    private Button pickKey;
    private Button process;
    private Button save;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        if (state != null) {
            source = state.getParcelable("source");
            keyFile = state.getParcelable("key");
            String pending = state.getString("pending");
            if (pending != null && new File(pending).isFile()) {
                pendingFile = new File(pending);
            }
        }
        buildScreen();
        if (state != null) {
            changeTarget.setChecked(state.getBoolean("change", true));
            target.setText(state.getString("target", String.valueOf(ApkProcessor.DEFAULT_TARGET)));
            useOwnKey.setChecked(state.getBoolean("own"));
            allFilesAccess.setChecked(state.getBoolean("allFilesAccess"));
            alias.setText(state.getString("alias", ""));
        }
        updateControls();
    }

    private void buildScreen() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);
        scroll.setClipToPadding(false);
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            int top = insets.getSystemWindowInsetTop();
            int bottom = insets.getSystemWindowInsetBottom();
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                android.graphics.Insets bars = insets.getInsets(
                        WindowInsets.Type.systemBars() | WindowInsets.Type.displayCutout()
                                | WindowInsets.Type.ime());
                top = bars.top;
                bottom = bars.bottom;
            }
            view.setPadding(0, top, 0, bottom);
            return insets;
        });
        if (android.os.Build.VERSION.SDK_INT < 35) {
            scroll.setOnApplyWindowInsetsListener(null);
        }
        LinearLayout content = column();
        content.setPadding(dp(22), dp(28), dp(22), dp(28));
        scroll.addView(content);
        setContentView(scroll);

        add(content, label("APK SDK Changer", 32, PAPER, true), 0);
        add(content, label("Обновление target SDK и подпись APK", 15, MUTED, false), 6);

        LinearLayout file = card(content, "Исходный APK");
        sourceLabel = label("Файл не выбран", 15, MUTED, false);
        add(file, sourceLabel, 8);
        pickApk = button("Выбрать APK", false, view -> openFile(PICK_APK, "*/*"));
        add(file, pickApk, 10);

        LinearLayout settings = card(content, "Настройки");
        changeTarget = new Switch(this);
        changeTarget.setText("Изменить targetSdkVersion");
        changeTarget.setTextColor(PAPER);
        changeTarget.setChecked(true);
        changeTarget.setOnCheckedChangeListener((control, checked) -> updateControls());
        add(settings, changeTarget, 12);
        target = field("Уровень API", InputType.TYPE_CLASS_NUMBER);
        target.setText(String.valueOf(ApkProcessor.DEFAULT_TARGET));
        add(settings, target, 4);

        LinearLayout permissions = card(content, "Доступ к файлам");
        allFilesAccess = new CheckBox(this);
        allFilesAccess.setText("Добавить запрос доступа ко всем файлам");
        allFilesAccess.setTextColor(PAPER);
        add(permissions, allFilesAccess, 8);
        add(permissions, label("На Android 11 и новее после установки APK выбери это приложение в системных настройках доступа ко всем файлам.", 14, MUTED, false), 4);
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            add(permissions, button("Открыть настройки доступа", false,
                    view -> openFileAccessSettings()), 8);
        }

        LinearLayout signing = card(content, "Подпись");
        useOwnKey = new CheckBox(this);
        useOwnKey.setText("Использовать свой ключ PKCS#12");
        useOwnKey.setTextColor(PAPER);
        useOwnKey.setOnCheckedChangeListener((control, checked) -> updateControls());
        add(signing, useOwnKey, 8);
        add(signing, label("По умолчанию ключ хранится на этом устройстве. Для обновления установленного приложения используй его исходный ключ.", 14, MUTED, false), 5);
        keyFields = column();
        keyLabel = label("Хранилище не выбрано", 14, MUTED, false);
        add(keyFields, keyLabel, 8);
        pickKey = button("Выбрать .p12 или .pfx", false, view -> openFile(PICK_KEY, "*/*"));
        add(keyFields, pickKey, 8);
        alias = field("Псевдоним, если ключей несколько", InputType.TYPE_CLASS_TEXT);
        add(keyFields, alias, 4);
        password = field("Пароль хранилища и ключа",
                InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        password.setSaveEnabled(false);
        add(keyFields, password, 4);
        add(signing, keyFields, 4);

        process = button("Обработать и подписать", true, view -> processApk());
        add(content, process, 18);
        save = button("Сохранить подписанный APK", false, view -> openSave());
        add(content, save, 8);
        status = label("", 15, MUTED, false);
        status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        add(content, status, 10);
    }

    private void openFileAccessSettings() {
        try {
            startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
        } catch (ActivityNotFoundException error) {
            showStatus("Открой системные настройки и найди «Доступ ко всем файлам».", false);
        }
    }

    private void openFile(int request, String mimeType) {
        Intent picker = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType(mimeType);
        startActivityForResult(picker, request);
    }

    private void openSave() {
        if (pendingFile == null) {
            return;
        }
        String name = fileName(source).replaceFirst("(?i)\\.apk$", "");
        Intent picker = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        picker.addCategory(Intent.CATEGORY_OPENABLE);
        picker.setType("application/vnd.android.package-archive");
        picker.putExtra(Intent.EXTRA_TITLE, name + "-signed.apk");
        startActivityForResult(picker, SAVE_APK);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null || data.getData() == null) {
            return;
        }
        Uri uri = data.getData();
        if (request == SAVE_APK) {
            saveApk(uri);
            return;
        }
        try {
            getContentResolver().takePersistableUriPermission(uri, Intent.FLAG_GRANT_READ_URI_PERMISSION);
        } catch (SecurityException ignored) {
            // Some document providers only grant access for the current activity.
        }
        if (request == PICK_APK) {
            source = uri;
            discardPending();
            showStatus("", false);
        } else if (request == PICK_KEY) {
            keyFile = uri;
            password.setText("");
        }
        updateControls();
    }

    private void processApk() {
        if (source == null || busy) {
            return;
        }
        Integer requested = null;
        if (changeTarget.isChecked()) {
            try {
                requested = Integer.parseInt(target.getText().toString().trim());
                if (requested < 1 || requested > 9999) {
                    throw new NumberFormatException();
                }
            } catch (NumberFormatException error) {
                target.setError("Укажи целый уровень API от 1 до 9999.");
                return;
            }
        }
        boolean imported = useOwnKey.isChecked();
        if (imported && keyFile == null) {
            showStatus("Сначала выбери хранилище ключей.", true);
            return;
        }

        discardPending();
        Uri apk = source;
        Uri keystore = keyFile;
        Integer sdk = requested;
        boolean requestAllFilesAccess = allFilesAccess.isChecked();
        String keyAlias = alias.getText().toString().trim();
        char[] secret = new char[password.length()];
        password.getText().getChars(0, secret.length, secret, 0);
        password.setText("");
        setBusy(true, "Обработка APK и проверка подписи…");

        worker.execute(() -> {
            File copied = null;
            File unsigned = null;
            File output = null;
            try {
                copied = File.createTempFile("source-", ".apk", getCacheDir());
                unsigned = File.createTempFile("unsigned-", ".apk", getCacheDir());
                output = File.createTempFile("signed-", ".apk", getCacheDir());
                try (InputStream input = openInput(apk);
                     OutputStream copy = new FileOutputStream(copied)) {
                    transfer(input, copy);
                }

                ApkSigner.SignerConfig signer;
                if (imported) {
                    try (InputStream input = openInput(keystore)) {
                        signer = SigningKeys.imported(input, secret, keyAlias);
                    }
                } else {
                    signer = SigningKeys.local();
                }
                ApkProcessor.process(copied, unsigned, output, sdk, requestAllFilesAccess, signer);
                File complete = output;
                runOnUiThread(() -> {
                    if (isDestroyed()) {
                        complete.delete();
                        return;
                    }
                    pendingFile = complete;
                    setBusy(false, "Подпись проверена. APK готов к сохранению.");
                });
                output = null;
            } catch (Exception error) {
                finishWithError("Не удалось обработать APK", error);
            } finally {
                Arrays.fill(secret, '\0');
                delete(copied);
                delete(unsigned);
                delete(output);
            }
        });
    }

    private void saveApk(Uri destination) {
        File complete = pendingFile;
        if (complete == null || busy) {
            return;
        }
        if (destination.equals(source) || destination.equals(keyFile)) {
            showStatus("Выбери новый файл для результата.", true);
            return;
        }
        setBusy(true, "Сохранение APK…");
        worker.execute(() -> {
            try (InputStream input = Files.newInputStream(complete.toPath());
                 OutputStream output = getContentResolver().openOutputStream(destination, "wt")) {
                if (output == null) {
                    throw new IOException("Хранилище недоступно.");
                }
                transfer(input, output);
            } catch (Exception error) {
                finishWithError("Не удалось сохранить APK", error);
                return;
            }
            runOnUiThread(() -> setBusy(false, "Подписанный APK сохранён."));
        });
    }

    private InputStream openInput(Uri uri) throws IOException {
        InputStream input = getContentResolver().openInputStream(uri);
        if (input == null) {
            throw new IOException("Файл недоступен.");
        }
        return input;
    }

    private static void transfer(InputStream input, OutputStream output) throws IOException {
        byte[] buffer = new byte[64 * 1024];
        int count;
        while ((count = input.read(buffer)) != -1) {
            output.write(buffer, 0, count);
        }
    }

    private String fileName(Uri uri) {
        if (uri != null) {
            try (Cursor cursor = getContentResolver().query(
                    uri, new String[]{OpenableColumns.DISPLAY_NAME}, null, null, null)) {
                if (cursor != null && cursor.moveToFirst() && !cursor.isNull(0)) {
                    return cursor.getString(0);
                }
            } catch (RuntimeException ignored) {
                // Some document providers do not supply a display name.
            }
        }
        return "APK";
    }

    private void finishWithError(String title, Exception error) {
        runOnUiThread(() -> {
            if (!isDestroyed()) {
                busy = false;
                String detail = error.getLocalizedMessage();
                showStatus(detail == null ? title : title + ". " + detail, true);
                updateControls();
            }
        });
    }

    private void setBusy(boolean value, String message) {
        if (!isDestroyed()) {
            busy = value;
            showStatus(message, false);
            updateControls();
        }
    }

    private void updateControls() {
        sourceLabel.setText(source == null ? "Файл не выбран" : fileName(source));
        keyLabel.setText(keyFile == null ? "Хранилище не выбрано" : fileName(keyFile));
        keyFields.setVisibility(useOwnKey.isChecked() ? View.VISIBLE : View.GONE);
        target.setVisibility(changeTarget.isChecked() ? View.VISIBLE : View.GONE);
        pickApk.setEnabled(!busy);
        pickKey.setEnabled(!busy);
        useOwnKey.setEnabled(!busy);
        changeTarget.setEnabled(!busy);
        allFilesAccess.setEnabled(!busy);
        target.setEnabled(!busy);
        alias.setEnabled(!busy);
        password.setEnabled(!busy);
        process.setEnabled(!busy && source != null);
        save.setVisibility(pendingFile == null ? View.GONE : View.VISIBLE);
        save.setEnabled(!busy);
    }

    private void showStatus(String message, boolean error) {
        status.setTextColor(error ? ERROR : MUTED);
        status.setText(message);
    }

    private void discardPending() {
        delete(pendingFile);
        pendingFile = null;
    }

    private static void delete(File file) {
        if (file != null) {
            file.delete();
        }
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        state.putParcelable("source", source);
        state.putParcelable("key", keyFile);
        state.putBoolean("change", changeTarget.isChecked());
        state.putBoolean("allFilesAccess", allFilesAccess.isChecked());
        state.putString("target", target.getText().toString());
        state.putBoolean("own", useOwnKey.isChecked());
        state.putString("alias", alias.getText().toString());
        if (pendingFile != null) {
            state.putString("pending", pendingFile.getAbsolutePath());
        }
    }

    @Override protected void onDestroy() {
        worker.shutdown();
        if (isFinishing() && !busy) {
            discardPending();
        }
        super.onDestroy();
    }

    private LinearLayout card(LinearLayout parent, String title) {
        LinearLayout panel = column();
        panel.setBackground(background(PANEL, 18));
        panel.setPadding(dp(16), dp(14), dp(16), dp(14));
        add(parent, panel, 14);
        add(panel, label(title, 19, PAPER, true), 0);
        return panel;
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        return layout;
    }

    private TextView label(String text, int size, int color, boolean bold) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextColor(color);
        view.setTextSize(size);
        if (bold) {
            view.setTypeface(Typeface.DEFAULT, Typeface.BOLD);
        }
        return view;
    }

    private EditText field(String hint, int inputType) {
        EditText view = new EditText(this);
        view.setHint(hint);
        view.setTextSize(16);
        view.setSingleLine(true);
        view.setInputType(inputType);
        return view;
    }

    private Button button(String text, boolean primary, View.OnClickListener action) {
        Button view = new Button(this);
        view.setText(text);
        view.setAllCaps(false);
        view.setMinHeight(dp(48));
        view.setTextColor(primary ? 0xff102822 : PAPER);
        int color = primary ? MINT : 0xff33484b;
        android.content.res.ColorStateList states = new android.content.res.ColorStateList(
                new int[][]{new int[]{-android.R.attr.state_enabled}, new int[]{}},
                new int[]{0xff657773, color});
        GradientDrawable shape = background(color, 12);
        shape.setColor(states);
        view.setBackground(new android.graphics.drawable.RippleDrawable(
                android.content.res.ColorStateList.valueOf(0x33ffffff), shape, null));
        view.setOnClickListener(action);
        return view;
    }

    private GradientDrawable background(int color, int radius) {
        GradientDrawable drawable = new GradientDrawable();
        drawable.setColor(color);
        drawable.setCornerRadius(dp(radius));
        return drawable;
    }

    private void add(LinearLayout parent, View child, int top) {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = dp(top);
        parent.addView(child, params);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }
}
