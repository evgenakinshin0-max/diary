// diary.rs
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aes_gcm::aead::{Aead, NewAead};
use clap::{App, Arg};
use pbkdf2::pbkdf2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json;
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

const DATA_FILE: &str = "diary.enc";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;
const ITERATIONS: u32 = 100_000;

#[derive(Serialize, Deserialize)]
struct Entry {
    id: usize,
    timestamp: String,
    text: String,
}

struct Diary {
    password: String,
    entries: Vec<Entry>,
}

impl Diary {
    fn new(password: &str) -> Self {
        let mut d = Diary { password: password.to_string(), entries: Vec::new() };
        d.load();
        d
    }

    fn derive_key(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        let mut key = [0u8; KEY_LEN];
        pbkdf2::pbkdf2::<Sha256>(self.password.as_bytes(), salt, ITERATIONS, &mut key);
        key
    }

    fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        rand::thread_rng().fill_bytes(&mut nonce);
        let key = self.derive_key(&salt);
        let cipher = Aes256Gcm::new(Key::from_slice(&key));
        let ciphertext = cipher.encrypt(Nonce::from_slice(&nonce), data)?;
        let mut result = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
        result.extend_from_slice(&salt);
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    fn decrypt(&self, encrypted: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        if encrypted.len() < SALT_LEN + NONCE_LEN {
            return Err("Corrupted data".into());
        }
        let salt = &encrypted[..SALT_LEN];
        let nonce = &encrypted[SALT_LEN..SALT_LEN + NONCE_LEN];
        let ciphertext = &encrypted[SALT_LEN + NONCE_LEN..];
        let key = self.derive_key(salt);
        let cipher = Aes256Gcm::new(Key::from_slice(&key));
        let plaintext = cipher.decrypt(Nonce::from_slice(nonce), ciphertext)?;
        Ok(plaintext)
    }

    fn load(&mut self) {
        if !std::path::Path::new(DATA_FILE).exists() {
            self.entries = Vec::new();
            return;
        }
        let enc = match fs::read(DATA_FILE) {
            Ok(data) => data,
            Err(e) => {
                eprintln!("Ошибка чтения файла: {}", e);
                std::process::exit(1);
            }
        };
        let plain = match self.decrypt(&enc) {
            Ok(p) => p,
            Err(_) => {
                eprintln!("Ошибка расшифровки: неверный пароль или повреждённые данные.");
                std::process::exit(1);
            }
        };
        self.entries = match serde_json::from_slice(&plain) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("Ошибка парсинга JSON: {}", e);
                std::process::exit(1);
            }
        };
    }

    fn save(&self) {
        let plain = serde_json::to_vec(&self.entries).unwrap();
        let enc = self.encrypt(&plain).unwrap();
        fs::write(DATA_FILE, enc).unwrap();
    }

    fn add_entry(&mut self, text: &str) {
        let id = self.entries.len() + 1;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            .to_string(); // упрощённо
        let entry = Entry { id, timestamp, text: text.to_string() };
        self.entries.push(entry);
        self.save();
        println!("Запись добавлена (ID: {})", id);
    }

    fn list_entries(&self) {
        if self.entries.is_empty() {
            println!("Нет записей.");
            return;
        }
        for e in &self.entries {
            println!("{}. {} - {}", e.id, e.timestamp, e.text);
        }
    }

    fn remove_entry(&mut self, idx: usize) {
        if idx < 1 || idx > self.entries.len() {
            println!("Неверный номер записи.");
            return;
        }
        self.entries.remove(idx - 1);
        for (i, e) in self.entries.iter_mut().enumerate() {
            e.id = i + 1;
        }
        self.save();
        println!("Запись #{} удалена.", idx);
    }

    fn export_json(&self, filename: &str) {
        let json = serde_json::to_string_pretty(&self.entries).unwrap();
        fs::write(filename, json).unwrap();
        println!("Экспортировано в {} (JSON)", filename);
    }

    fn export_csv(&self, filename: &str) {
        let mut wtr = csv::Writer::from_path(filename).unwrap();
        wtr.write_record(&["id", "timestamp", "text"]).unwrap();
        for e in &self.entries {
            wtr.write_record(&[e.id.to_string(), e.timestamp.clone(), e.text.clone()]).unwrap();
        }
        wtr.flush().unwrap();
        println!("Экспортировано в {} (CSV)", filename);
    }

    fn export_txt(&self, filename: &str) {
        let mut content = String::new();
        for e in &self.entries {
            content.push_str(&format!("{}. {}\n{}\n\n", e.id, e.timestamp, e.text));
        }
        fs::write(filename, content).unwrap();
        println!("Экспортировано в {} (TXT)", filename);
    }
}

fn main() {
    let matches = App::new("Тайный дневник")
        .arg(Arg::with_name("password").long("password").required(true).takes_value(true))
        .arg(Arg::with_name("add").long("add").takes_value(true))
        .arg(Arg::with_name("list").long("list"))
        .arg(Arg::with_name("remove").long("remove").takes_value(true))
        .arg(Arg::with_name("export-json").long("export-json").takes_value(true))
        .arg(Arg::with_name("export-csv").long("export-csv").takes_value(true))
        .arg(Arg::with_name("export-txt").long("export-txt").takes_value(true))
        .get_matches();

    let password = matches.value_of("password").unwrap();
    let mut diary = Diary::new(password);

    if let Some(text) = matches.value_of("add") {
        diary.add_entry(text);
    } else if matches.is_present("list") {
        diary.list_entries();
    } else if let Some(idx_str) = matches.value_of("remove") {
        let idx = idx_str.parse().expect("Неверное число");
        diary.remove_entry(idx);
    } else if let Some(file) = matches.value_of("export-json") {
        diary.export_json(file);
    } else if let Some(file) = matches.value_of("export-csv") {
        diary.export_csv(file);
    } else if let Some(file) = matches.value_of("export-txt") {
        diary.export_txt(file);
    } else {
        println!("Используйте --help для справки.");
    }
}
