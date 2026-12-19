package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"

	"github.com/elastic/go-grok"
	"github.com/elastic/go-grok/patterns"
)

func main() {
	// 1. Проверяем, что передан путь к файлу
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Использование: go run main.go <путь_к_лог_файлу>")
		os.Exit(1)
	}
	filePath := os.Args[1]

	// 2. Открываем файл
	file, err := os.Open(filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Не удалось открыть файл %q: %v\n", filePath, err)
		os.Exit(1)
	}
	defer file.Close()

	// 3. Инициализируем go-grok
	g := grok.New()

	// Базовый префикс syslog-строки:
	// Dec 18 06:41:01 host program[pid]: ...
	basePatterns := map[string]string{
		"LOG_PREFIX": `%{SYSLOGBASE2} %{DATA:logSrc} %{DATA:program}(?:\[%{BASE10NUM:pid}\])?:`,
	}

	// Шаблоны под конкретные события
	logEntries := map[string]string{
		// pam_unix(cron:session): session opened/closed for user ...
		"CRON": `%{LOG_PREFIX} pam_unix\(cron:session\): %{WORD:action} %{WORD:status} for %{DATA:user}`,

		// Failed/Accepted password for [invalid user] user from IP port N proto
		"SSH_AUTH": `%{LOG_PREFIX} %{WORD:result} password for (?:invalid user )?%{USERNAME:user} (?:account )?from %{IP:src_ip} port %{BASE10NUM:port} %{WORD:protocol}`,

		// Accepted publickey for user from IP port N ssh2
		"SSH_PUBKEY": `%{LOG_PREFIX} Accepted %{WORD:auth_type} for %{USERNAME:user} from %{IP:src_ip} port %{BASE10NUM:port} %{WORD:protocol}`,

		// session opened/closed for user X
		"SESSION": `%{LOG_PREFIX} %{WORD:action} session %{BASE10NUM:session_id} for user %{USERNAME:user}`,

		// systemd-logind: New session N of user X
		"SYSTEMD_SESSION": `%{LOG_PREFIX} %{WORD:status} session %{BASE10NUM:sessionId}(?: of user %{USERNAME:user})?`,

		// useradd: new user: name=..., UID=..., GID=...
		"USERADD": `%{LOG_PREFIX} new user: name=%{USERNAME:username}, UID=%{BASE10NUM:uid}, GID=%{BASE10NUM:gid}`,
	}

	// 4. Добавляем встроенные и пользовательские шаблоны
	g.AddPatterns(patterns.Syslog)
	g.AddPatterns(basePatterns)
	g.AddPatterns(logEntries)

	// 5. Компилируем альтернативы через "|"
	var pattern string
	for k := range logEntries {
		pattern += "%{" + k + "}|"
	}
	// Убираем последний "|"
	pattern = pattern[:len(pattern)-1]

	if err := g.Compile(pattern, true); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка компиляции шаблонов: %v\n", err)
		os.Exit(1)
	}

	// 6. Построчно читаем файл и парсим
	scanner := bufio.NewScanner(file)
	// Увеличиваем буфер, если строки очень длинные (по умолчанию 64K)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := scanner.Text()
		res, err := g.ParseString(line)
		if err != nil {
			// строка не совпала ни с одним шаблоном — пропускаем
			continue
		}

		jsonData, err := json.Marshal(res)
		if err != nil {
			continue
		}
		fmt.Println(string(jsonData))
	}

	if err := scanner.Err(); err != nil {
		fmt.Fprintf(os.Stderr, "Ошибка чтения файла: %v\n", err)
		os.Exit(1)
	}
}
