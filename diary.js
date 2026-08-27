#!/usr/bin/env node
// diary.js
const { program } = require('commander');
const fs = require('fs');
const crypto = require('crypto');

const DATA_FILE = 'diary.enc';
const SALT_SIZE = 16;
const NONCE_SIZE = 12;
const ITERATIONS = 100000;
const KEY_LEN = 32;

function deriveKey(password, salt) {
    return crypto.pbkdf2Sync(password, salt, ITERATIONS, KEY_LEN, 'sha256');
}

function encrypt(data, password) {
    const salt = crypto.randomBytes(SALT_SIZE);
    const key = deriveKey(password, salt);
    const nonce = crypto.randomBytes(NONCE_SIZE);
    const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
    const encrypted = Buffer.concat([cipher.update(data), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return Buffer.concat([salt, nonce, authTag, encrypted]);
}

function decrypt(encrypted, password) {
    const salt = encrypted.slice(0, SALT_SIZE);
    const nonce = encrypted.slice(SALT_SIZE, SALT_SIZE + NONCE_SIZE);
    const authTag = encrypted.slice(SALT_SIZE + NONCE_SIZE, SALT_SIZE + NONCE_SIZE + 16);
    const ct = encrypted.slice(SALT_SIZE + NONCE_SIZE + 16);
    const key = deriveKey(password, salt);
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(ct), decipher.final()]);
}

class Diary {
    constructor(password) {
        this.password = password;
        this.entries = [];
        this.load();
    }

    load() {
        if (!fs.existsSync(DATA_FILE)) {
            this.entries = [];
            return;
        }
        const encrypted = fs.readFileSync(DATA_FILE);
        try {
            const plain = decrypt(encrypted, this.password);
            this.entries = JSON.parse(plain.toString());
        } catch (e) {
            console.error('Ошибка расшифровки: неверный пароль или повреждённые данные.');
            process.exit(1);
        }
    }

    save() {
        const plain = JSON.stringify(this.entries);
        const encrypted = encrypt(Buffer.from(plain), this.password);
        fs.writeFileSync(DATA_FILE, encrypted);
    }

    addEntry(text) {
        const entry = {
            id: this.entries.length + 1,
            timestamp: new Date().toISOString(),
            text: text
        };
        this.entries.push(entry);
        this.save();
        console.log(`Запись добавлена (ID: ${entry.id})`);
    }

    listEntries() {
        if (this.entries.length === 0) {
            console.log('Нет записей.');
            return;
        }
        for (const e of this.entries) {
            console.log(`${e.id}. ${e.timestamp} - ${e.text}`);
        }
    }

    removeEntry(idx) {
        if (idx < 1 || idx > this.entries.length) {
            console.log('Неверный номер записи.');
            return;
        }
        this.entries.splice(idx-1, 1);
        // Переиндексация
        this.entries.forEach((e, i) => e.id = i+1);
        this.save();
        console.log(`Запись #${idx} удалена.`);
    }

    exportJson(filename) {
        fs.writeFileSync(filename, JSON.stringify(this.entries, null, 2));
        console.log(`Экспортировано в ${filename} (JSON)`);
    }

    exportCsv(filename) {
        const header = 'id,timestamp,text\n';
        const rows = this.entries.map(e => `${e.id},"${e.timestamp}","${e.text.replace(/"/g, '""')}"`).join('\n');
        fs.writeFileSync(filename, header + rows);
        console.log(`Экспортировано в ${filename} (CSV)`);
    }

    exportTxt(filename) {
        let content = '';
        for (const e of this.entries) {
            content += `${e.id}. ${e.timestamp}\n${e.text}\n\n`;
        }
        fs.writeFileSync(filename, content);
        console.log(`Экспортировано в ${filename} (TXT)`);
    }
}

program
    .requiredOption('--password <pwd>', 'Пароль для шифрования')
    .option('--add <text>', 'Добавить запись')
    .option('--list', 'Показать все записи')
    .option('--remove <number>', 'Удалить запись по номеру', parseInt)
    .option('--export-json <file>', 'Экспорт в JSON')
    .option('--export-csv <file>', 'Экспорт в CSV')
    .option('--export-txt <file>', 'Экспорт в TXT')
    .parse(process.argv);

const opts = program.opts();
const diary = new Diary(opts.password);

if (opts.add) diary.addEntry(opts.add);
else if (opts.list) diary.listEntries();
else if (opts.remove) diary.removeEntry(opts.remove);
else if (opts.exportJson) diary.exportJson(opts.exportJson);
else if (opts.exportCsv) diary.exportCsv(opts.exportCsv);
else if (opts.exportTxt) diary.exportTxt(opts.exportTxt);
else program.help();
