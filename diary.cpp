// diary.cpp
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <random>
#include <cstring>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <json/json.h> // using jsoncpp

using namespace std;

const string DATA_FILE = "diary.enc";
const int SALT_LEN = 16;
const int NONCE_LEN = 12;
const int KEY_LEN = 32;
const int ITERATIONS = 100000;

struct Entry {
    int id;
    string timestamp;
    string text;
};

class Diary {
private:
    string password;
    vector<Entry> entries;

    vector<unsigned char> derive_key(const vector<unsigned char>& salt) {
        vector<unsigned char> key(KEY_LEN);
        int ok = PKCS5_PBKDF2_HMAC(password.c_str(), password.size(),
                                  salt.data(), salt.size(),
                                  ITERATIONS, EVP_sha256(),
                                  KEY_LEN, key.data());
        if (!ok) throw runtime_error("PBKDF2 failed");
        return key;
    }

    vector<unsigned char> encrypt(const vector<unsigned char>& data) {
        vector<unsigned char> salt(SALT_LEN), nonce(NONCE_LEN);
        if (RAND_bytes(salt.data(), salt.size()) != 1) throw runtime_error("RAND_bytes");
        if (RAND_bytes(nonce.data(), nonce.size()) != 1) throw runtime_error("RAND_bytes");
        auto key = derive_key(salt);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) throw runtime_error("EVP_CIPHER_CTX_new");
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_EncryptInit_ex");
        }
        vector<unsigned char> ciphertext(data.size());
        int len = 0, tmplen = 0;
        if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len, data.data(), data.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_EncryptUpdate");
        }
        if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &tmplen) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_EncryptFinal_ex");
        }
        len += tmplen;
        vector<unsigned char> tag(16);
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_CTRL_GCM_GET_TAG");
        }
        EVP_CIPHER_CTX_free(ctx);
        vector<unsigned char> result;
        result.insert(result.end(), salt.begin(), salt.end());
        result.insert(result.end(), nonce.begin(), nonce.end());
        result.insert(result.end(), ciphertext.begin(), ciphertext.begin() + len);
        result.insert(result.end(), tag.begin(), tag.end());
        return result;
    }

    vector<unsigned char> decrypt(const vector<unsigned char>& encrypted) {
        if (encrypted.size() < SALT_LEN + NONCE_LEN + 16) throw runtime_error("Invalid data");
        vector<unsigned char> salt(encrypted.begin(), encrypted.begin() + SALT_LEN);
        vector<unsigned char> nonce(encrypted.begin() + SALT_LEN, encrypted.begin() + SALT_LEN + NONCE_LEN);
        size_t ct_len = encrypted.size() - SALT_LEN - NONCE_LEN - 16;
        vector<unsigned char> ciphertext(encrypted.begin() + SALT_LEN + NONCE_LEN,
                                         encrypted.begin() + SALT_LEN + NONCE_LEN + ct_len);
        vector<unsigned char> tag(encrypted.end() - 16, encrypted.end());
        auto key = derive_key(salt);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) throw runtime_error("EVP_CIPHER_CTX_new");
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), nonce.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_DecryptInit_ex");
        }
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag.data()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_CTRL_GCM_SET_TAG");
        }
        vector<unsigned char> plaintext(ct_len);
        int len = 0, tmplen = 0;
        if (EVP_DecryptUpdate(ctx, plaintext.data(), &len, ciphertext.data(), ciphertext.size()) != 1) {
            EVP_CIPHER_CTX_free(ctx);
            throw runtime_error("EVP_DecryptUpdate");
        }
        int r = EVP_DecryptFinal_ex(ctx, plaintext.data() + len, &tmplen);
        EVP_CIPHER_CTX_free(ctx);
        if (r <= 0) throw runtime_error("Decryption failed (wrong password or corrupted data)");
        len += tmplen;
        plaintext.resize(len);
        return plaintext;
    }

    void load() {
        ifstream ifs(DATA_FILE, ios::binary);
        if (!ifs) {
            entries.clear();
            return;
        }
        vector<unsigned char> encrypted((istreambuf_iterator<char>(ifs)), istreambuf_iterator<char>());
        try {
            auto plain = decrypt(encrypted);
            string json(plain.begin(), plain.end());
            Json::Value root;
            Json::Reader reader;
            if (!reader.parse(json, root)) throw runtime_error("Invalid JSON");
            entries.clear();
            for (const auto& item : root) {
                Entry e;
                e.id = item["id"].asInt();
                e.timestamp = item["timestamp"].asString();
                e.text = item["text"].asString();
                entries.push_back(e);
            }
        } catch (const exception& e) {
            cerr << "Ошибка расшифровки: неверный пароль или повреждённые данные." << endl;
            exit(1);
        }
    }

    void save() {
        Json::Value root(Json::arrayValue);
        for (const auto& e : entries) {
            Json::Value item;
            item["id"] = e.id;
            item["timestamp"] = e.timestamp;
            item["text"] = e.text;
            root.append(item);
        }
        string json = root.toStyledString();
        vector<unsigned char> data(json.begin(), json.end());
        auto enc = encrypt(data);
        ofstream ofs(DATA_FILE, ios::binary);
        ofs.write(reinterpret_cast<const char*>(enc.data()), enc.size());
    }

public:
    Diary(const string& pass) : password(pass) {
        load();
    }

    void addEntry(const string& text) {
        Entry e;
        e.id = entries.size() + 1;
        time_t t = time(nullptr);
        char buf[32];
        strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", gmtime(&t));
        e.timestamp = buf;
        e.text = text;
        entries.push_back(e);
        save();
        cout << "Запись добавлена (ID: " << e.id << ")" << endl;
    }

    void listEntries() {
        if (entries.empty()) {
            cout << "Нет записей." << endl;
            return;
        }
        for (const auto& e : entries) {
            cout << e.id << ". " << e.timestamp << " - " << e.text << endl;
        }
    }

    void removeEntry(int idx) {
        if (idx < 1 || idx > (int)entries.size()) {
            cout << "Неверный номер записи." << endl;
            return;
        }
        entries.erase(entries.begin() + idx - 1);
        for (size_t i = 0; i < entries.size(); ++i) entries[i].id = i + 1;
        save();
        cout << "Запись #" << idx << " удалена." << endl;
    }

    void exportJSON(const string& filename) {
        Json::Value root(Json::arrayValue);
        for (const auto& e : entries) {
            Json::Value item;
            item["id"] = e.id;
            item["timestamp"] = e.timestamp;
            item["text"] = e.text;
            root.append(item);
        }
        ofstream ofs(filename);
        ofs << root.toStyledString();
        cout << "Экспортировано в " << filename << " (JSON)" << endl;
    }

    void exportCSV(const string& filename) {
        ofstream ofs(filename);
        ofs << "id,timestamp,text\n";
        for (const auto& e : entries) {
            ofs << e.id << ",\"" << e.timestamp << "\",\"" << e.text << "\"\n";
        }
        cout << "Экспортировано в " << filename << " (CSV)" << endl;
    }

    void exportTXT(const string& filename) {
        ofstream ofs(filename);
        for (const auto& e : entries) {
            ofs << e.id << ". " << e.timestamp << "\n" << e.text << "\n\n";
        }
        cout << "Экспортировано в " << filename << " (TXT)" << endl;
    }
};

int main(int argc, char* argv[]) {
    string password, add, json, csv, txt;
    bool list = false;
    int remove = -1;

    for (int i = 1; i < argc; ++i) {
        string arg = argv[i];
        if (arg == "--password" && i+1 < argc) password = argv[++i];
        else if (arg == "--add" && i+1 < argc) add = argv[++i];
        else if (arg == "--list") list = true;
        else if (arg == "--remove" && i+1 < argc) remove = stoi(argv[++i]);
        else if (arg == "--export-json" && i+1 < argc) json = argv[++i];
        else if (arg == "--export-csv" && i+1 < argc) csv = argv[++i];
        else if (arg == "--export-txt" && i+1 < argc) txt = argv[++i];
    }
    if (password.empty()) {
        cerr << "Пароль обязателен." << endl;
        return 1;
    }
    Diary diary(password);
    if (!add.empty()) diary.addEntry(add);
    else if (list) diary.listEntries();
    else if (remove > 0) diary.removeEntry(remove);
    else if (!json.empty()) diary.exportJSON(json);
    else if (!csv.empty()) diary.exportCSV(csv);
    else if (!txt.empty()) diary.exportTXT(txt);
    else cout << "Используйте --help для справки." << endl;
    return 0;
}
