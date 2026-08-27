

```python
#!/usr/bin/env python3
# diary.py
import argparse
import json
import os
import sys
import base64
from datetime import datetime
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend

DATA_FILE = "diary.enc"
SALT_SIZE = 16
NONCE_SIZE = 12
ITERATIONS = 100000

class Diary:
    def __init__(self, password):
        self.password = password
        self.entries = []
        self.load()

    def _derive_key(self, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS,
            backend=default_backend()
        )
        return kdf.derive(self.password.encode())

    def _encrypt(self, data):
        salt = os.urandom(SALT_SIZE)
        key = self._derive_key(salt)
        aesgcm = AESGCM(key)
        nonce = os.urandom(NONCE_SIZE)
        ct = aesgcm.encrypt(nonce, data, None)
        return salt + nonce + ct

    def _decrypt(self, encrypted):
        salt = encrypted[:SALT_SIZE]
        nonce = encrypted[SALT_SIZE:SALT_SIZE+NONCE_SIZE]
        ct = encrypted[SALT_SIZE+NONCE_SIZE:]
        key = self._derive_key(salt)
        aesgcm = AESGCM(key)
        return aesgcm.decrypt(nonce, ct, None)

    def load(self):
        if not os.path.exists(DATA_FILE):
            self.entries = []
            return
        with open(DATA_FILE, 'rb') as f:
            encrypted = f.read()
        try:
            plain = self._decrypt(encrypted)
            self.entries = json.loads(plain.decode())
        except Exception as e:
            print("Ошибка расшифровки: неверный пароль или повреждённые данные.", file=sys.stderr)
            sys.exit(1)

    def save(self):
        plain = json.dumps(self.entries, ensure_ascii=False).encode()
        encrypted = self._encrypt(plain)
        with open(DATA_FILE, 'wb') as f:
            f.write(encrypted)

    def add_entry(self, text):
        entry = {
            "id": len(self.entries) + 1,
            "timestamp": datetime.now().isoformat(),
            "text": text
        }
        self.entries.append(entry)
        self.save()
        print(f"Запись добавлена (ID: {entry['id']})")

    def list_entries(self):
        if not self.entries:
            print("Нет записей.")
            return
        for entry in self.entries:
            print(f"{entry['id']}. {entry['timestamp']} - {entry['text']}")

    def remove_entry(self, idx):
        if idx < 1 or idx > len(self.entries):
            print("Неверный номер записи.")
            return
        removed = self.entries.pop(idx-1)
        # Переиндексация id
        for i, e in enumerate(self.entries, start=1):
            e['id'] = i
        self.save()
        print(f"Запись #{idx} удалена.")

    def export_json(self, filename):
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.entries, f, ensure_ascii=False, indent=2)
        print(f"Экспортировано в {filename} (JSON)")

    def export_csv(self, filename):
        import csv
        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['id', 'timestamp', 'text'])
            for e in self.entries:
                writer.writerow([e['id'], e['timestamp'], e['text']])
        print(f"Экспортировано в {filename} (CSV)")

    def export_txt(self, filename):
        with open(filename, 'w', encoding='utf-8') as f:
            for e in self.entries:
                f.write(f"{e['id']}. {e['timestamp']}\n{e['text']}\n\n")
        print(f"Экспортировано в {filename} (TXT)")

def main():
    parser = argparse.ArgumentParser(description="Тайный дневник")
    parser.add_argument("--password", required=True, help="Пароль для шифрования")
    parser.add_argument("--add", help="Добавить запись")
    parser.add_argument("--list", action="store_true", help="Показать все записи")
    parser.add_argument("--remove", type=int, help="Удалить запись по номеру")
    parser.add_argument("--export-json", help="Экспорт в JSON")
    parser.add_argument("--export-csv", help="Экспорт в CSV")
    parser.add_argument("--export-txt", help="Экспорт в TXT")
    args = parser.parse_args()

    diary = Diary(args.password)

    if args.add:
        diary.add_entry(args.add)
    elif args.list:
        diary.list_entries()
    elif args.remove is not None:
        diary.remove_entry(args.remove)
    elif args.export_json:
        diary.export_json(args.export_json)
    elif args.export_csv:
        diary.export_csv(args.export_csv)
    elif args.export_txt:
        diary.export_txt(args.export_txt)
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
