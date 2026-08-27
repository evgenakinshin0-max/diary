// Diary.java
import com.beust.jcommander.JCommander;
import com.beust.jcommander.Parameter;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.reflect.TypeToken;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.lang.reflect.Type;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

public class Diary {
    private static final String DATA_FILE = "diary.enc";
    private static final int SALT_SIZE = 16;
    private static final int NONCE_SIZE = 12;
    private static final int ITERATIONS = 100000;
    private static final int KEY_LEN = 32;
    private static final String ALGORITHM = "AES/GCM/NoPadding";

    @Parameter(names = "--password", required = true)
    private String password;

    @Parameter(names = "--add")
    private String addText;

    @Parameter(names = "--list")
    private boolean list;

    @Parameter(names = "--remove")
    private Integer removeIdx;

    @Parameter(names = "--export-json")
    private String exportJson;

    @Parameter(names = "--export-csv")
    private String exportCsv;

    @Parameter(names = "--export-txt")
    private String exportTxt;

    private List<Entry> entries = new ArrayList<>();
    private Gson gson = new GsonBuilder().setPrettyPrinting().create();
    private Type listType = new TypeToken<List<Entry>>(){}.getType();

    static class Entry {
        int id;
        String timestamp;
        String text;
    }

    private byte[] deriveKey(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), salt, ITERATIONS, KEY_LEN * 8);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        SecretKey tmp = factory.generateSecret(spec);
        return tmp.getEncoded();
    }

    private byte[] encrypt(byte[] data) throws Exception {
        byte[] salt = new byte[SALT_SIZE];
        byte[] nonce = new byte[NONCE_SIZE];
        SecureRandom.getInstanceStrong().nextBytes(salt);
        SecureRandom.getInstanceStrong().nextBytes(nonce);
        byte[] keyBytes = deriveKey(password, salt);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        byte[] ct = cipher.doFinal(data);
        byte[] result = new byte[salt.length + nonce.length + ct.length];
        System.arraycopy(salt, 0, result, 0, salt.length);
        System.arraycopy(nonce, 0, result, salt.length, nonce.length);
        System.arraycopy(ct, 0, result, salt.length + nonce.length, ct.length);
        return result;
    }

    private byte[] decrypt(byte[] encrypted) throws Exception {
        if (encrypted.length < SALT_SIZE + NONCE_SIZE) throw new Exception("Corrupted data");
        byte[] salt = new byte[SALT_SIZE];
        byte[] nonce = new byte[NONCE_SIZE];
        System.arraycopy(encrypted, 0, salt, 0, SALT_SIZE);
        System.arraycopy(encrypted, SALT_SIZE, nonce, 0, NONCE_SIZE);
        byte[] ct = new byte[encrypted.length - SALT_SIZE - NONCE_SIZE];
        System.arraycopy(encrypted, SALT_SIZE + NONCE_SIZE, ct, 0, ct.length);
        byte[] keyBytes = deriveKey(password, salt);
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        Cipher cipher = Cipher.getInstance(ALGORITHM);
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.DECRYPT_MODE, key, spec);
        return cipher.doFinal(ct);
    }

    private void load() {
        File f = new File(DATA_FILE);
        if (!f.exists()) {
            entries = new ArrayList<>();
            return;
        }
        try {
            byte[] enc = Files.readAllBytes(Paths.get(DATA_FILE));
            byte[] plain = decrypt(enc);
            entries = gson.fromJson(new String(plain), listType);
        } catch (Exception e) {
            System.err.println("Ошибка расшифровки: неверный пароль или повреждённые данные.");
            System.exit(1);
        }
    }

    private void save() {
        try {
            String json = gson.toJson(entries);
            byte[] enc = encrypt(json.getBytes());
            Files.write(Paths.get(DATA_FILE), enc);
        } catch (Exception e) {
            System.err.println("Ошибка сохранения: " + e.getMessage());
            System.exit(1);
        }
    }

    private void addEntry(String text) {
        Entry e = new Entry();
        e.id = entries.size() + 1;
        e.timestamp = Instant.now().toString();
        e.text = text;
        entries.add(e);
        save();
        System.out.println("Запись добавлена (ID: " + e.id + ")");
    }

    private void listEntries() {
        if (entries.isEmpty()) {
            System.out.println("Нет записей.");
            return;
        }
        for (Entry e : entries) {
            System.out.println(e.id + ". " + e.timestamp + " - " + e.text);
        }
    }

    private void removeEntry(int idx) {
        if (idx < 1 || idx > entries.size()) {
            System.out.println("Неверный номер записи.");
            return;
        }
        entries.remove(idx - 1);
        for (int i = 0; i < entries.size(); i++) {
            entries.get(i).id = i + 1;
        }
        save();
        System.out.println("Запись #" + idx + " удалена.");
    }

    private void exportJson(String filename) throws IOException {
        Files.write(Paths.get(filename), gson.toJson(entries).getBytes());
        System.out.println("Экспортировано в " + filename + " (JSON)");
    }

    private void exportCsv(String filename) throws IOException {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            pw.println("id,timestamp,text");
            for (Entry e : entries) {
                pw.printf("%d,\"%s\",\"%s\"%n", e.id, e.timestamp, e.text);
            }
        }
        System.out.println("Экспортировано в " + filename + " (CSV)");
    }

    private void exportTxt(String filename) throws IOException {
        try (PrintWriter pw = new PrintWriter(new FileWriter(filename))) {
            for (Entry e : entries) {
                pw.printf("%d. %s%n%s%n%n", e.id, e.timestamp, e.text);
            }
        }
        System.out.println("Экспортировано в " + filename + " (TXT)");
    }

    public void run() throws Exception {
        load();

        if (addText != null) {
            addEntry(addText);
        } else if (list) {
            listEntries();
        } else if (removeIdx != null) {
            removeEntry(removeIdx);
        } else if (exportJson != null) {
            exportJson(exportJson);
        } else if (exportCsv != null) {
            exportCsv(exportCsv);
        } else if (exportTxt != null) {
            exportTxt(exportTxt);
        } else {
            System.out.println("Используйте --help для справки.");
        }
    }

    public static void main(String[] args) throws Exception {
        Diary diary = new Diary();
        JCommander.newBuilder().addObject(diary).build().parse(args);
        diary.run();
    }
}
