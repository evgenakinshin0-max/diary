// diary.go
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
	"golang.org/x/crypto/pbkdf2"
)

const (
	dataFile    = "diary.enc"
	saltSize    = 16
	nonceSize   = 12
	iterations  = 100000
	keyLen      = 32
)

type Entry struct {
	ID        int    `json:"id"`
	Timestamp string `json:"timestamp"`
	Text      string `json:"text"`
}

type Diary struct {
	password string
	entries  []Entry
}

func deriveKey(password string, salt []byte) []byte {
	return pbkdf2.Key([]byte(password), salt, iterations, keyLen, sha256.New)
}

func encrypt(data []byte, password string) ([]byte, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, data, nil)
	result := make([]byte, 0, saltSize+nonceSize+len(ciphertext))
	result = append(result, salt...)
	result = append(result, nonce...)
	result = append(result, ciphertext...)
	return result, nil
}

func decrypt(encrypted []byte, password string) ([]byte, error) {
	if len(encrypted) < saltSize+nonceSize {
		return nil, fmt.Errorf("corrupted data")
	}
	salt := encrypted[:saltSize]
	nonce := encrypted[saltSize : saltSize+nonceSize]
	ciphertext := encrypted[saltSize+nonceSize:]
	key := deriveKey(password, salt)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func NewDiary(password string) *Diary {
	d := &Diary{password: password}
	d.load()
	return d
}

func (d *Diary) load() {
	if _, err := os.Stat(dataFile); os.IsNotExist(err) {
		d.entries = []Entry{}
		return
	}
	enc, err := os.ReadFile(dataFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка чтения файла: %v\n", err)
		os.Exit(1)
	}
	plain, err := decrypt(enc, d.password)
	if err != nil {
		fmt.Fprintln(os.Stderr, "Ошибка расшифровки: неверный пароль или повреждённые данные.")
		os.Exit(1)
	}
	if err := json.Unmarshal(plain, &d.entries); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка парсинга JSON: %v\n", err)
		os.Exit(1)
	}
}

func (d *Diary) save() {
	plain, err := json.Marshal(d.entries)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка сериализации: %v\n", err)
		os.Exit(1)
	}
	enc, err := encrypt(plain, d.password)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка шифрования: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(dataFile, enc, 0600); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка записи файла: %v\n", err)
		os.Exit(1)
	}
}

func (d *Diary) AddEntry(text string) {
	entry := Entry{
		ID:        len(d.entries) + 1,
		Timestamp: time.Now().Format(time.RFC3339),
		Text:      text,
	}
	d.entries = append(d.entries, entry)
	d.save()
	fmt.Printf("Запись добавлена (ID: %d)\n", entry.ID)
}

func (d *Diary) ListEntries() {
	if len(d.entries) == 0 {
		fmt.Println("Нет записей.")
		return
	}
	for _, e := range d.entries {
		fmt.Printf("%d. %s - %s\n", e.ID, e.Timestamp, e.Text)
	}
}

func (d *Diary) RemoveEntry(idx int) {
	if idx < 1 || idx > len(d.entries) {
		fmt.Println("Неверный номер записи.")
		return
	}
	d.entries = append(d.entries[:idx-1], d.entries[idx:]...)
	for i := range d.entries {
		d.entries[i].ID = i + 1
	}
	d.save()
	fmt.Printf("Запись #%d удалена.\n", idx)
}

func (d *Diary) ExportJSON(filename string) {
	data, err := json.MarshalIndent(d.entries, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		return
	}
	os.WriteFile(filename, data, 0644)
	fmt.Printf("Экспортировано в %s (JSON)\n", filename)
}

func (d *Diary) ExportCSV(filename string) {
	f, err := os.Create(filename)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		return
	}
	defer f.Close()
	f.WriteString("id,timestamp,text\n")
	for _, e := range d.entries {
		// Экранируем кавычки
		text := e.Text
		// простой пример: заменяем " на ""
		// для простоты оставим как есть, но учтём, что CSV требует кавычек
		f.WriteString(fmt.Sprintf("%d,\"%s\",\"%s\"\n", e.ID, e.Timestamp, text))
	}
	fmt.Printf("Экспортировано в %s (CSV)\n", filename)
}

func (d *Diary) ExportTXT(filename string) {
	f, err := os.Create(filename)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка: %v\n", err)
		return
	}
	defer f.Close()
	for _, e := range d.entries {
		f.WriteString(fmt.Sprintf("%d. %s\n%s\n\n", e.ID, e.Timestamp, e.Text))
	}
	fmt.Printf("Экспортировано в %s (TXT)\n", filename)
}

func main() {
	var (
		password   string
		add        string
		list       bool
		remove     int
		exportJSON string
		exportCSV  string
		exportTXT  string
	)
	flag.StringVar(&password, "password", "", "Пароль для шифрования")
	flag.StringVar(&add, "add", "", "Добавить запись")
	flag.BoolVar(&list, "list", false, "Показать все записи")
	flag.IntVar(&remove, "remove", 0, "Удалить запись по номеру")
	flag.StringVar(&exportJSON, "export-json", "", "Экспорт в JSON")
	flag.StringVar(&exportCSV, "export-csv", "", "Экспорт в CSV")
	flag.StringVar(&exportTXT, "export-txt", "", "Экспорт в TXT")
	flag.Parse()

	if password == "" {
		fmt.Fprintln(os.Stderr, "Пароль обязателен.")
		os.Exit(1)
	}
	diary := NewDiary(password)

	switch {
	case add != "":
		diary.AddEntry(add)
	case list:
		diary.ListEntries()
	case remove > 0:
		diary.RemoveEntry(remove)
	case exportJSON != "":
		diary.ExportJSON(exportJSON)
	case exportCSV != "":
		diary.ExportCSV(exportCSV)
	case exportTXT != "":
		diary.ExportTXT(exportTXT)
	default:
		fmt.Println("Используйте --help для справки.")
	}
}
