// Diary.kt
import com.beust.jcommander.JCommander
import com.beust.jcommander.Parameter
import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.reflect.TypeToken
import java.io.File
import java.security.SecureRandom
import java.time.Instant
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

class Diary {
    @Parameter(names = ["--password"], required = true)
    private lateinit var password: String

    @Parameter(names = ["--add"])
    private var addText: String? = null

    @Parameter(names = ["--list"])
    private var list: Boolean = false

    @Parameter(names = ["--remove"])
    private var removeIdx: Int? = null

    @Parameter(names = ["--export-json"])
    private var exportJson: String? = null

    @Parameter(names = ["--export-csv"])
    private var exportCsv: String? = null

    @Parameter(names = ["--export-txt"])
    private var exportTxt: String? = null

    private val dataFile = "diary.enc"
    private val saltSize = 16
    private val nonceSize = 12
    private val iterations = 100000
    private val keyLen = 32
    private val algorithm = "AES/GCM/NoPadding"

    data class Entry(val id: Int, val timestamp: String, val text: String)

    private val gson: Gson = GsonBuilder().setPrettyPrinting().create()
    private val listType = object : TypeToken<List<Entry>>() {}.type
    private val entries = mutableListOf<Entry>()

    private fun deriveKey(salt: ByteArray): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, iterations, keyLen * 8)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return factory.generateSecret(spec).encoded
    }

    private fun encrypt(data: ByteArray): ByteArray {
        val salt = ByteArray(saltSize)
        val nonce = ByteArray(nonceSize)
        SecureRandom.getInstanceStrong().nextBytes(salt)
        SecureRandom.getInstanceStrong().nextBytes(nonce)
        val keyBytes = deriveKey(salt)
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val cipher = Cipher.getInstance(algorithm)
        val spec = GCMParameterSpec(128, nonce)
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec)
        val ct = cipher.doFinal(data)
        return salt + nonce + ct
    }

    private fun decrypt(encrypted: ByteArray): ByteArray {
        if (encrypted.size < saltSize + nonceSize) throw Exception("Corrupted data")
        val salt = encrypted.sliceArray(0 until saltSize)
        val nonce = encrypted.sliceArray(saltSize until saltSize + nonceSize)
        val ct = encrypted.sliceArray(saltSize + nonceSize until encrypted.size)
        val keyBytes = deriveKey(salt)
        val keySpec = SecretKeySpec(keyBytes, "AES")
        val cipher = Cipher.getInstance(algorithm)
        val spec = GCMParameterSpec(128, nonce)
        cipher.init(Cipher.DECRYPT_MODE, keySpec, spec)
        return cipher.doFinal(ct)
    }

    private fun load() {
        val f = File(dataFile)
        if (!f.exists()) {
            entries.clear()
            return
        }
        try {
            val enc = f.readBytes()
            val plain = decrypt(enc)
            val json = String(plain)
            val list = gson.fromJson<List<Entry>>(json, listType)
            entries.addAll(list)
        } catch (e: Exception) {
            System.err.println("Ошибка расшифровки: неверный пароль или повреждённые данные.")
            System.exit(1)
        }
    }

    private fun save() {
        val json = gson.toJson(entries)
        val data = json.toByteArray()
        val enc = encrypt(data)
        File(dataFile).writeBytes(enc)
    }

    private fun addEntry(text: String) {
        val id = entries.size + 1
        val entry = Entry(id, Instant.now().toString(), text)
        entries.add(entry)
        save()
        println("Запись добавлена (ID: $id)")
    }

    private fun listEntries() {
        if (entries.isEmpty()) {
            println("Нет записей.")
            return
        }
        for (e in entries) {
            println("${e.id}. ${e.timestamp} - ${e.text}")
        }
    }

    private fun removeEntry(idx: Int) {
        if (idx < 1 || idx > entries.size) {
            println("Неверный номер записи.")
            return
        }
        entries.removeAt(idx - 1)
        for (i in entries.indices) {
            entries[i] = entries[i].copy(id = i + 1)
        }
        save()
        println("Запись #$idx удалена.")
    }

    private fun exportJson(filename: String) {
        val json = gson.toJson(entries)
        File(filename).writeText(json)
        println("Экспортировано в $filename (JSON)")
    }

    private fun exportCsv(filename: String) {
        File(filename).printWriter().use { pw ->
            pw.println("id,timestamp,text")
            for (e in entries) {
                pw.println("${e.id},\"${e.timestamp}\",\"${e.text}\"")
            }
        }
        println("Экспортировано в $filename (CSV)")
    }

    private fun exportTxt(filename: String) {
        File(filename).printWriter().use { pw ->
            for (e in entries) {
                pw.println("${e.id}. ${e.timestamp}")
                pw.println(e.text)
                pw.println()
            }
        }
        println("Экспортировано в $filename (TXT)")
    }

    fun run() {
        load()
        when {
            addText != null -> addEntry(addText!!)
            list -> listEntries()
            removeIdx != null -> removeEntry(removeIdx!!)
            exportJson != null -> exportJson(exportJson!!)
            exportCsv != null -> exportCsv(exportCsv!!)
            exportTxt != null -> exportTxt(exportTxt!!)
            else -> println("Используйте --help для справки.")
        }
    }
}

fun main(args: Array<String>) {
    val diary = Diary()
    JCommander.newBuilder().addObject(diary).build().parse(*args)
    diary.run()
}
