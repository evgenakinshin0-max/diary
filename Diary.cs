// Diary.cs
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Diary
{
    class Program
    {
        static void Main(string[] args)
        {
            var opts = ParseArgs(args);
            if (opts.Password == null)
            {
                Console.Error.WriteLine("Пароль обязателен.");
                return;
            }
            var diary = new Diary(opts.Password);
            if (opts.Add != null) diary.AddEntry(opts.Add);
            else if (opts.List) diary.ListEntries();
            else if (opts.Remove.HasValue) diary.RemoveEntry(opts.Remove.Value);
            else if (opts.ExportJson != null) diary.ExportJson(opts.ExportJson);
            else if (opts.ExportCsv != null) diary.ExportCsv(opts.ExportCsv);
            else if (opts.ExportTxt != null) diary.ExportTxt(opts.ExportTxt);
            else Console.WriteLine("Используйте --help для справки.");
        }

        static Options ParseArgs(string[] args)
        {
            var opts = new Options();
            for (int i = 0; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--password": opts.Password = args[++i]; break;
                    case "--add": opts.Add = args[++i]; break;
                    case "--list": opts.List = true; break;
                    case "--remove": opts.Remove = int.Parse(args[++i]); break;
                    case "--export-json": opts.ExportJson = args[++i]; break;
                    case "--export-csv": opts.ExportCsv = args[++i]; break;
                    case "--export-txt": opts.ExportTxt = args[++i]; break;
                }
            }
            return opts;
        }

        class Options
        {
            public string Password { get; set; }
            public string Add { get; set; }
            public bool List { get; set; }
            public int? Remove { get; set; }
            public string ExportJson { get; set; }
            public string ExportCsv { get; set; }
            public string ExportTxt { get; set; }
        }

        class Entry
        {
            public int Id { get; set; }
            public string Timestamp { get; set; }
            public string Text { get; set; }
        }

        class Diary
        {
            private const string DataFile = "diary.enc";
            private const int SaltSize = 16;
            private const int NonceSize = 12;
            private const int Iterations = 100000;
            private const int KeyLen = 32;
            private readonly string password;
            private List<Entry> entries;

            public Diary(string password)
            {
                this.password = password;
                Load();
            }

            private byte[] DeriveKey(byte[] salt)
            {
                using var derive = new Rfc2898DeriveBytes(password, salt, Iterations, HashAlgorithmName.SHA256);
                return derive.GetBytes(KeyLen);
            }

            private byte[] Encrypt(byte[] data)
            {
                using var aes = new AesGcm();
                var salt = new byte[SaltSize];
                var nonce = new byte[NonceSize];
                using (var rng = RandomNumberGenerator.Create())
                {
                    rng.GetBytes(salt);
                    rng.GetBytes(nonce);
                }
                var key = DeriveKey(salt);
                aes.Key = key;
                aes.Nonce = nonce;
                var ciphertext = new byte[data.Length];
                var tag = new byte[16];
                aes.Encrypt(data, ciphertext, tag);
                var result = new byte[salt.Length + nonce.Length + ciphertext.Length + tag.Length];
                Buffer.BlockCopy(salt, 0, result, 0, salt.Length);
                Buffer.BlockCopy(nonce, 0, result, salt.Length, nonce.Length);
                Buffer.BlockCopy(ciphertext, 0, result, salt.Length + nonce.Length, ciphertext.Length);
                Buffer.BlockCopy(tag, 0, result, salt.Length + nonce.Length + ciphertext.Length, tag.Length);
                return result;
            }

            private byte[] Decrypt(byte[] encrypted)
            {
                if (encrypted.Length < SaltSize + NonceSize + 16) throw new Exception("Corrupted data");
                var salt = new byte[SaltSize];
                var nonce = new byte[NonceSize];
                var tag = new byte[16];
                Buffer.BlockCopy(encrypted, 0, salt, 0, SaltSize);
                Buffer.BlockCopy(encrypted, SaltSize, nonce, 0, NonceSize);
                int ctLen = encrypted.Length - SaltSize - NonceSize - 16;
                var ciphertext = new byte[ctLen];
                Buffer.BlockCopy(encrypted, SaltSize + NonceSize, ciphertext, 0, ctLen);
                Buffer.BlockCopy(encrypted, SaltSize + NonceSize + ctLen, tag, 0, 16);
                var key = DeriveKey(salt);
                using var aes = new AesGcm();
                aes.Key = key;
                aes.Nonce = nonce;
                var plaintext = new byte[ctLen];
                aes.Decrypt(ciphertext, plaintext, tag);
                return plaintext;
            }

            private void Load()
            {
                if (!File.Exists(DataFile))
                {
                    entries = new List<Entry>();
                    return;
                }
                try
                {
                    var enc = File.ReadAllBytes(DataFile);
                    var plain = Decrypt(enc);
                    var json = Encoding.UTF8.GetString(plain);
                    entries = JsonSerializer.Deserialize<List<Entry>>(json) ?? new List<Entry>();
                }
                catch
                {
                    Console.Error.WriteLine("Ошибка расшифровки: неверный пароль или повреждённые данные.");
                    Environment.Exit(1);
                }
            }

            private void Save()
            {
                var json = JsonSerializer.Serialize(entries, new JsonSerializerOptions { WriteIndented = true });
                var data = Encoding.UTF8.GetBytes(json);
                var enc = Encrypt(data);
                File.WriteAllBytes(DataFile, enc);
            }

            public void AddEntry(string text)
            {
                var entry = new Entry
                {
                    Id = entries.Count + 1,
                    Timestamp = DateTime.UtcNow.ToString("o"),
                    Text = text
                };
                entries.Add(entry);
                Save();
                Console.WriteLine($"Запись добавлена (ID: {entry.Id})");
            }

            public void ListEntries()
            {
                if (entries.Count == 0)
                {
                    Console.WriteLine("Нет записей.");
                    return;
                }
                foreach (var e in entries)
                {
                    Console.WriteLine($"{e.Id}. {e.Timestamp} - {e.Text}");
                }
            }

            public void RemoveEntry(int idx)
            {
                if (idx < 1 || idx > entries.Count)
                {
                    Console.WriteLine("Неверный номер записи.");
                    return;
                }
                entries.RemoveAt(idx - 1);
                for (int i = 0; i < entries.Count; i++) entries[i].Id = i + 1;
                Save();
                Console.WriteLine($"Запись #{idx} удалена.");
            }

            public void ExportJson(string filename)
            {
                var json = JsonSerializer.Serialize(entries, new JsonSerializerOptions { WriteIndented = true });
                File.WriteAllText(filename, json);
                Console.WriteLine($"Экспортировано в {filename} (JSON)");
            }

            public void ExportCsv(string filename)
            {
                using var sw = new StreamWriter(filename);
                sw.WriteLine("id,timestamp,text");
                foreach (var e in entries)
                {
                    sw.WriteLine($"{e.Id},\"{e.Timestamp}\",\"{e.Text.Replace("\"", "\"\"")}\"");
                }
                Console.WriteLine($"Экспортировано в {filename} (CSV)");
            }

            public void ExportTxt(string filename)
            {
                using var sw = new StreamWriter(filename);
                foreach (var e in entries)
                {
                    sw.WriteLine($"{e.Id}. {e.Timestamp}");
                    sw.WriteLine(e.Text);
                    sw.WriteLine();
                }
                Console.WriteLine($"Экспортировано в {filename} (TXT)");
            }
        }
    }
}
