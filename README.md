# Тайный дневник (экспорт)

Многоязычное консольное приложение для ведения зашифрованного личного дневника с возможностью экспорта записей в различные форматы.  
Все записи хранятся в зашифрованном виде, доступ к ним защищён паролем.

## Особенности
- Добавление новых записей с автоматической меткой времени.
- Просмотр всех записей (расшифрованных) с нумерацией.
- Удаление записи по номеру.
- Экспорт всех записей в форматы:
  - **JSON** (структурированный)
  - **CSV** (таблица)
  - **TXT** (простой текст, каждая запись с датой)
- Хранение данных в локальном зашифрованном файле (AES-GCM).
- Парольная защита с использованием PBKDF2 для генерации ключа.
- Кроссплатформенность.

## Установка и запуск
Для каждого языка требуются соответствующие инструменты и зависимости.

### Запуск на разных языках

1. **Python**  
   Установка: `pip install cryptography`  
   Запуск: `python diary.py --password secret --add "Моя первая запись"`

2. **JavaScript (Node.js)**  
   Установка: `npm install commander` (библиотека crypto встроена)  
   Запуск: `node diary.js --password secret --add "Моя первая запись"`

3. **Go**  
   Установка: модулей не требуется.  
   Запуск: `go run diary.go --password secret --add "Моя первая запись"`

4. **Rust**  
   Добавьте `clap`, `serde`, `serde_json`, `aes-gcm`, `pbkdf2`, `sha2`, `rand` в `Cargo.toml`.  
   Запуск: `cargo run -- --password secret --add "Моя первая запись"`

5. **Java**  
   Сборка: `javac -cp gson.jar Diary.java` (нужен Gson для JSON)  
   Запуск: `java -cp .;gson.jar Diary --password secret --add "Моя первая запись"`

6. **C# (.NET Core)**  
   Установка: `dotnet add package Newtonsoft.Json`  
   Запуск: `dotnet run -- --password secret --add "Моя первая запись"`

7. **C++ (Linux)**  
   Требуется libcurl, nlohmann/json, OpenSSL.  
   Сборка: `g++ -std=c++11 -o diary diary.cpp -lssl -lcrypto -ljsoncpp`  
   Запуск: `./diary --password secret --add "Моя первая запись"`

8. **Kotlin (JVM)**  
   Используйте Gson.  
   Сборка: `kotlinc -cp gson.jar Diary.kt`  
   Запуск: `kotlin -cp .;gson.jar DiaryKt --password secret --add "Моя первая запись"`

## Использование

Общие аргументы командной строки (везде, где поддерживается):

- `--password <пароль>` – пароль для шифрования/дешифрования (обязателен для всех операций, кроме `--help`).
- `--add <текст>` – добавить новую запись.
- `--list` – показать все записи.
- `--remove <номер>` – удалить запись по номеру (нумерация с 1).
- `--export-json <файл>` – экспортировать записи в JSON.
- `--export-csv <файл>` – экспортировать записи в CSV.
- `--export-txt <файл>` – экспортировать записи в текстовый файл.

Пример (Python):
```bash
python diary.py --password mypass --add "Сегодня был хороший день"
python diary.py --password mypass --list
python diary.py --password mypass --export-json backup.json
python diary.py --password mypass --remove 2
Пример вывода (--list):

text
1. 2026-08-27 10:15:22 - Сегодня был хороший день
2. 2026-08-26 22:00:00 - Завтра важная встреча
Структура репозитория
text
/
├── README.md
├── diary.py
├── diary.js
├── diary.go
├── diary.rs
├── Diary.java
├── Diary.cs
├── diary.cpp
└── Diary.kt
Лицензия
MIT
