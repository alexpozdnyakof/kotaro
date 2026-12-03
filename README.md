# kotaro

Локальный ИИ-агент на Rust для исследований безопасности: bug bounty, поиск уязвимостей в DeFi, разбор крипто-дрейнеров. Назван в честь Фума Котаро. Рассчитан на локальную модель через OpenAI-совместимый API (Ollama, llama-server) и компактное окно контекста.

Архитектура и решения: [ARCHITECTURE.md](ARCHITECTURE.md). План MCP-серверов: [harness.md](harness.md).

## Быстрый старт

```sh
cargo build --release
# TUI
kotaro --model qwen3:27b --context-window 32768
# без интерфейса
kotaro --model qwen3:27b run "проверь адрес 0xdead через threat-intel" --yes
```

Флаги и переменные окружения: `--base-url` (`KOTARO_BASE_URL`, по умолчанию `http://127.0.0.1:11434/v1`), `--model` (`KOTARO_MODEL`), `--aux-model` (`KOTARO_AUX_MODEL`, малая модель для сводок и проверки инъекций), `--context-window`, `--max-steps`, `--resume latest|<id>`.

Подкоманды: `run`, `sessions`, `journal`, `sandbox build|up|down|status`.

## Как это устроено для пользователя

- **Подтверждения.** Команды делятся на `read`, `recon`, `active`, `destructive`. Чтение идёт сразу, остальное спрашивает (режим `guided` спрашивает всё, кроме чтения). Неизвестная команда считается `active`. В headless-режиме то, что требует подтверждения, отклоняется, если не задан `--yes`.
- **Scope.** Цели вне `scope.yaml` отклоняются, без `scope.yaml` агент спрашивает про каждую сетевую цель.
- **План.** Агент строит тасклист (`plan_set`), первый план утверждаете вы. Панель плана показывается над полем ввода (`Ctrl+T` скрывает).
- **Вопросы.** Агент задаёт вопросы списком (`ask_user`), «Other» есть всегда.
- **Контекст.** Большой вывод тулов сохраняется в `.kotaro/artifacts/` и заменяется сводкой, история сжимается на 65% окна.
- **Журнал.** Все небезопасные действия пишутся в `.kotaro/journal.jsonl` с хеш-цепочкой, `kotaro journal` проверяет целостность.
- **Сессии.** `.kotaro/sessions/`, продолжение через `--resume`.

Клавиши TUI: Enter отправить, Alt+Enter или Ctrl+J новая строка, Esc или Ctrl+C прервать ход, Ctrl+O развернуть вывод тулов и размышления, Ctrl+T панель плана, PgUp/PgDn листать, Ctrl+D выйти.

## Конфигурация

YAML, два слоя: глобальный `~/.config/kotaro/` и проектный `./.kotaro/`. Проектный слой перекрывает глобальный. Агент не может менять эти файлы.

`permissions.yaml`
```yaml
mode: auto               # auto | guided
workspace_writes: true   # писать в проекте без вопросов в режиме auto
pause_on_findings: false # спрашивать при записи находки
deny: ["curl * --insecure"]
read: [make]
active: [forge test]
```

`scope.yaml`
```yaml
domains: [example.com, "*.api.example.com"]   # `*.` = только поддомены
ips: [203.0.113.0/24]
addresses: ["0xAbC..."]
exclude: [admin.example.com]
```

`mcp.yaml`
```yaml
servers:
  threat-intel:
    command: [python3, /path/to/server.py]   # stdio; либо url: https://... (HTTP)
    # для HTTP-серверов: headers: { X-Api-Token: "${MY_TOKEN}" }  (${VAR} берётся из окружения, секрет не лежит в файле)
    class: read                              # класс всех тулов сервера (по умолчанию active)
    tools: { submit_report: active }         # исключения по тулам
```

`sandbox.yaml`
```yaml
enabled: true
profile: workspace   # workspace | read-only | strict
```

`providers.yaml` (модели и приватность)
```yaml
cloud: allow          # только в проектном файле; разрешает облачные профили в этом проекте
main: qwen
subagent: qwen         # модель субагентов (по умолчанию главная); выбирает конфиг, а не модель
aux: small            # Aux видит сырой вывод тулов, поэтому по умолчанию должен быть local
profiles:
  qwen:  { base_url: "http://127.0.0.1:11434/v1", model: "qwen3.5:9b", trust: local, window: 32768 }
  small: { base_url: "http://127.0.0.1:11434/v1", model: "gemma4:12b", trust: local }
  xai:   { base_url: "https://api.x.ai/v1", model: grok-4, trust: cloud, api_key_env: XAI_API_KEY }
  nvidia: { base_url: "https://integrate.api.nvidia.com/v1", model: "<модель>", trust: cloud, api_key_env: NVIDIA_API_KEY }
```
Выбор: `--profile xai`, `--aux-profile small` (`--model` перекрывает модель профиля). Правила облака:
по умолчанию запрещено; `cloud: allow` читается только из проектного файла; cloud-Aux требует `--allow-cloud-aux`;
`trust: local` на публичном адресе отклоняется; голые `--base-url` на внешний хост считаются облаком;
всё, что уходит в облако, проходит редакцию секретов; `--resume` сессии с local на cloud просит подтверждение
(`--yes` в headless). Ключ берётся только из переменной окружения `api_key_env`.

Скиллы: каталоги с `SKILL.md` (frontmatter `name`, `description`) в `./.kotaro/skills/`, `./.claude/skills/`, `~/.config/kotaro/skills/`, `~/.claude/skills/`.

## Субагенты

Модель может делегировать ограниченную задачу тулом `spawn_agent`: ребёнок стартует с пустой историей, работает под тем же гейтом (политика, scope, подтверждения, журнал) и возвращает короткий отчёт, который считается недоверенным выводом. Ребёнок не умеет запускать своих агентов, задавать вопросы пользователю и менять план. Несколько `spawn_agent` в одном ответе модели идут параллельно (до 3 одновременно), подтверждения при этом приходят пользователю по одному.

## Песочница

```sh
kotaro sandbox build   # собрать образ (docker/sandbox.Dockerfile)
kotaro sandbox up      # сеть --internal и прокси egress со scope.yaml проекта
# .kotaro/sandbox.yaml: enabled: true
```

Нужен Docker-совместимый рантайм (Colima, OrbStack, Docker Desktop), проект должен лежать там, куда рантайм монтирует файлы (для Colima это `$HOME`). Без запущенного рантайма `run` возвращает ошибку и не переключается на хост молча. Выйти из песочницы можно только явным `on_host: true` с подтверждением.

## Тесты

```sh
cargo test                       # 247 тестов, без GPU и Docker
cargo clippy --all-targets
KOTARO_SANDBOX_PROJECT=$HOME/project \
  cargo test -p kotaro-tools --test sandbox_live -- --ignored   # нужен Docker
```

## Лицензия

Не выбрана (см. открытые вопросы в ARCHITECTURE.md). Сторонние идеи и референсы: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
