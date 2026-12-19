# go-brutus — Go-Grok Log Parser for Cyber Investigations

Шаблон парсера логов на Go с использованием [`elastic/go-grok`](https://github.com/elastic/go-grok).  
Преобразует неструктурированные строки `auth.log` / `syslog` в JSON для быстрого поиска подозрительных IP, пользователей, времени и событий (SSH, CRON, systemd, useradd).

## Возможности

- Построчное чтение больших логов через `bufio.Scanner` (без загрузки всего файла в память).
- Настраиваемые шаблоны Grok: базовый префикс syslog + отдельные правила под события.
- Извлечение полей: `timestamp`, `logSrc`, `program`, `pid`, `user`, `username`, `src_ip`, `port`, `protocol`, `result`, `status`, `action`, `session_id`, `uid`, `gid`.
- Вывод в JSON (удобно фильтровать через `jq` / `findstr` / `Select-String`).
- Путь к логу передаётся аргументом — не привязан к конкретному файлу.
- Автотесты (`go test -v`) на примере `test.log`.

## Структура проекта
```bash
go-brutus/
├── main.go        # парсер: шаблоны, компиляция, чтение файла, JSON-вывод
├── main_test.go   # тест TestParseLine
├── test.log       # тестовый пример лога
├── go.mod
├── go.sum
└── .gitignore
```
## Ограничения
* go-grok работает с текстовыми логами; бинарные/сжатые файлы не поддерживаются.

* Шаблоны завязаны на формат syslog (SYSLOGBASE2). Для journald, JSON-логов, Windows Event Log потребуются отдельные правила.

* Если строка не совпала ни с одним шаблоном, она пропускается (для отладки можно добавить вывод SKIP: в stderr).

## Требования

- Go 1.21+
- Зависимости из `go.mod`:
  - `github.com/elastic/go-grok`
  - `github.com/elastic/go-grok/patterns`

## Установка и запуск

```bash
git clone https://github.com/adsyandex/go-brutus.git
cd go-brutus
go mod download
```

## Запуск на тестовом логе:
```bash
go run main.go test.log
```

## Запуск на реальном логе
# Windows CMD / PowerShell
```bash
go run main.go C:\logs\auth.log
```
# Git Bash / Linux / WSL
```go
go run main.go /c/logs/auth.log
```

## Фильтрация результатов
### jq (Linux / macOS / Git Bash / Windows с jq)
####  Найти все события с конкретного IP:
```bash
go run main.go auth.log | jq 'select(.src_ip == "65.2.161.68")'
```
#### Найти успешные/неуспешные входы:
```bash
go run main.go auth.log | jq 'select(.result != null)'
```
#### Оставить только ключевые поля:
```bash
go run main.go auth.log | jq '{timestamp, user, src_ip, result, port}'
```
## Windows PowerShell
```bash
go run main.go C:\logs\auth.log | findstr "65.2.161.68"
```
## Windows CMD
```bash
go run main.go C:\logs\auth.log | findstr "65.2.161.68"
```
## Тесты
```bash
go test -v
```
### Ожидаемый результат:
```bash
=== RUN   TestParseLine
--- PASS: TestParseLine (0.00s)
PASS
ok      go-brutus   1.150s
```
