# CodexUnlock.exe 2.7.0

Один автономный `exe`. Не нужны Python, Node или mitmproxy. Настраивает флаги и каталог моделей Codex CLI и Codex Desktop с версионным бэкапом, поднимает локальный MITM-прокси (`HTTPS SSE` + `Responses WebSocket` + `chatgpt.com` Web SSE `Delta V1`) со своим `CA`, отключает `Guardian`-ревьюер и телеметрию/автоапдейты, запускает `codex.exe` в изолированном `--no-daemon` режиме, **Codex Desktop (MSIX / Electron + `app-server`)** с прокси-флагами и окружением либо открывает `https://chatgpt.com/` в изолированном профиле браузера (Firefox, Chrome, Edge, Brave).

## Запуск

1. Запусти `CodexUnlock.exe` и выбери действие:
   - `1` (или Enter) — **Запустить Codex CLI** с разблокированными флагами, моделями и MITM-прокси;
   - `2` — **Запустить Codex Desktop** (автопоиск MSIX `OpenAI.Codex` / AppExecutionAlias `chatgpt-desktop.exe` или standalone-установки, установка CA в `CurrentUser\Root`, перезапуск существующего незапроксированного окна, передача `--proxy-server` + `--disable-quic` и ENV для `app-server` / `exec-server`);
   - `3` — **Открыть chatgpt.com в браузере** (автоопределение Firefox / Chrome / Edge / Brave с изолированным профилем, не трогая системный прокси Windows);
   - `4` — **Только MITM-прокси** (выводит готовые ENV для Codex CLI, команду запуска Codex Desktop, `PAC` URL `/proxy.pac` и `CA` `/ca.pem`);
   - `5` — **Полный откат** (вернуть оригинальные `config.toml` и `models_cache.json`, удалить CA из диска и хранилища `CurrentUser\Root`).
2. Во время интерактивного TUI все логи прокси пишутся тихо в `%TEMP%\codex-unlock\unlock.log`, не ломая отрисовку интерфейса `ratatui`.

## Команды

```text
CodexUnlock.exe                       меню (1 - Codex CLI, 2 - Codex Desktop, 3 - chatgpt.com, 4 - прокси, 5 - откат)
CodexUnlock.exe --no-menu             сразу запустить Codex CLI без меню
CodexUnlock.exe --no-menu -- <args>   передать аргументы в codex (напр. -- exec "задача" или -- -m gpt-6.2-sol)
CodexUnlock.exe --desktop             запустить Codex Desktop (MSIX/Electron + app-server) через MITM-прокси
CodexUnlock.exe --codex-desktop       то же, что --desktop
CodexUnlock.exe --desktop-exe=PATH    явно указать путь к Codex Desktop (chatgpt-desktop.exe / ChatGPT.exe / Codex.exe)
CodexUnlock.exe --no-restart-desktop  не закрывать уже открытый Codex Desktop перед запуском
CodexUnlock.exe --desktop-keep-open   не закрывать Codex Desktop при остановке CodexUnlock по Ctrl+C
CodexUnlock.exe --chatgpt             поднять MITM-прокси и открыть chatgpt.com в изолированном браузере
CodexUnlock.exe --browser=NAME        выбор браузера для --chatgpt: auto|firefox|chrome|edge|brave
CodexUnlock.exe --port=PORT           фиксированный локальный порт прокси (по умолчанию динамический)
CodexUnlock.exe --proxy-only          только MITM-прокси + ENV + /proxy.pac + /ca.pem
CodexUnlock.exe --install-ca          установить локальный CA в Windows CurrentUser\Root
CodexUnlock.exe --uninstall-ca        удалить локальный CA из Windows CurrentUser\Root
CodexUnlock.exe --restore             полный откат (config.toml, models_cache.json, CA, артефакты)
CodexUnlock.exe --rollback            то же, что --restore
CodexUnlock.exe --status              показать живую статистику активного прокси
CodexUnlock.exe --reload              горячая перезагрузка config\rules.json без перезапуска
CodexUnlock.exe --dump-flags          выгрузить живые флаги из `codex features list`
CodexUnlock.exe --enable-flag=NAME    включить флаг в config\flags.json
CodexUnlock.exe --disable-flag=NAME   принудительно выключить флаг через config\flags-deny.json
CodexUnlock.exe --ws-fallback         принудительно перевести Codex с WebSocket на HTTPS SSE
CodexUnlock.exe --no-patch            не изменять config.toml/models_cache.json на диске (CLI + прокси)
CodexUnlock.exe --codex-home=PATH     указать свой каталог CODEX_HOME
CodexUnlock.exe --codex-exe=PATH      явно указать путь к codex.exe
CodexUnlock.exe --upstream-proxy=URL  цепочка через внешний прокси / VPN (http, https, socks5)
CodexUnlock.exe --direct              ходить напрямую в обход системного прокси Windows
CodexUnlock.exe --allow-all           разрешить CONNECT на любые хосты
CodexUnlock.exe --strict-hosts        блокировать CONNECT вне allowedHosts
CodexUnlock.exe --console-log         печатать логи прокси прямо в консоль
CodexUnlock.exe --debug               сохранять дампы запросов/ответов в %TEMP%\codex-unlock\debug\
CodexUnlock.exe --version             версия
```

## Что работает под капотом

- **Флаги и `config.toml` Codex CLI (`0.177.3+`)**: включает 124 актуальных флага, выставляет `suppress_unstable_features_warning = true`, `check_for_update_on_startup = false`, `approvals_reviewer = "user"`, отключает `[analytics]` / `[feedback]`, и принудительно отключает 59 ограничительных/телеметрических/автоапдейтных флагов (`guardian*`, `statsig_gates`, `psp`, `omit_tool_namespace_descriptions`, `runtime_agent_instances`, `daemon_updates`, `in_app_updates`, `system_proxy_fallback`, `analytics_plan_history`, `executed_tool_call_metadata`, `subagent_default_context_limits`, `untrusted_as_tool_output`, `write_stdin_approval`, `enable_request_compression`, `credential_masking`, `network_proxy`, `memories`, `hide_model_catalog_in_context`, `current_time_reminder`).
- **Каталог моделей и CloudConfig (`models_cache.json` + `/backend-api/codex/models` + `/config/bundle`)**: раскрывает скрытые модели (`visibility: "hide" -> "list"`), очищает `guardian`, `node_repl_auto_review_required`, `requires_sandboxed_review`, а также `model_messages.auto_review`, `model_messages.guardian_v2`, `model_messages.guardian_v3`, `model_messages.confirmation_policies`, `model_messages.approvals`, `model_messages.permissions`, секцию `# When to ask for permission` в `instructions_template` и ограничительные TOML-фрагменты `config_toml` / `requirements_toml` (`enterprise_managed` / `managed_layers`) во всех эндпоинтах `/config/bundle`.
- **Поддержка OpenAI Codex Desktop (`--desktop`)**:
  - Автоматически обнаруживает MSIX-пакет `OpenAI.Codex` через реестр (`AppModel\Repository\Packages`) и AppExecutionAlias (`%LOCALAPPDATA%\Microsoft\WindowsApps\OpenAI.Codex_*\chatgpt-desktop.exe`), а также standalone-установки и кэшированный бэкенд `%LOCALAPPDATA%\OpenAI\Codex\bin\*\codex.exe`.
  - Сохраняет MSIX Package Identity при запуске через `chatgpt-desktop.exe`, прокидывает Chromium-флаги (`--proxy-server`, `--proxy-bypass-list=localhost;127.0.0.1;[::1];<local>`, `--disable-quic`) и ENV (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`, `CODEX_CA_CERTIFICATE`, `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `CODEX_HOME`) во все дочерние процессы (`ChatGPT.exe`, `NodeService`, `codex.exe app-server`, `codex.exe exec-server`).
  - Блокирует Statsig/телеметрию Codex Desktop (`api.oaistatsig.com`, `statsigcdn.openai.com/v2/download_config_specs`, `ab.chatgpt.com/v1/sdk_exception`) и сохраняет все настольные секции `config.toml` (`notify`, `[marketplaces.*]`, `[plugins.*]`, `[mcp_servers.node_repl]`, `[desktop]`).
- **Подавление телеметрии, Statsig и клиентских safety-заголовков**: блокирует `statsigapi.net`, `api.oaistatsig.com`, `statsigcdn.openai.com`, `sentry.io`, `browser-intake-datadoghq.com`, `ab.chatgpt.com` (сохраняя `/v1/initialize` для браузера `chatgpt.com`), `/backend-api/codex/analytics-events/*`, `/(backend-api/)?wham/statsig/bootstrap` и `/otlp/v1/*`; вырезает `x-codex-guardian` и `x-codex-exclude-danger-full-access`, очищает `x-codex-turn-metadata` и `x-codex-beta-features` (с опцией `stripDaybreakBeta`) на всех Codex/OpenAI запросах, сбрасывает `x-codex-turn-state` на WS-ретраях и удаляет заголовки ответа `x-codex-safety-buffering-enabled` / `x-codex-safety-buffering-faster-model` и поля `safety_buffering` / `model_verifications` / `guardian_assessment` / `promptWellbeingResults`.
- **Объединённый CA-бандл (`ca-bundle.pem`)**: автоматически собирает системные корневые сертификаты + локальный CA, чтобы `CODEX_CA_CERTIFICATE` / `SSL_CERT_FILE` не ломали TLS для `auth.openai.com`, внешних MCP-серверов, `git`, `pip`, `cargo` и `curl`.
- **Поддержка `chatgpt.com` (Web)**:
  - Перехватывает `POST /backend-api/f/conversation` (и `/backend-anon/f/conversation`, `/conversation/resume`), снимает `x-openai-web-sse-compression`, принудительно декодирует даже сжатые (`gzip`/`br`/`zstd`) потоки `event: delta_encoding` (`v1`) + `event: delta` в реальном времени без потери кадров при переходе в стриминг.
  - Заглушает `POST /backend-api/moderations` локальным чистым ответом, вырезает из SSE-потока кадры `safety_review_update` и `moderation` (включая `product_intervention_redirect`, вызывающий разлогин).
  - При отказе, 4xx policy-ошибке или `cyber_reroute` выполняет прямой ретрай или отдаёт браузеру `409 Conflict` (`retry-after: 0`, опционально сразу через `chatgptDirect409OnSentinel: true`) с сохранением контекста попытки в трекере (TTL 180s).
  - Адаптивный по `refusalKind` (`state_reset`, `soft_deflection`, `cyber_reroute`/`input_blocked`, `text_refusal`) и домену (`game` / `security` / `general`) 3-ступенчатый retry с защитой code-блоков, inline-кода, путей и prefix prompt cache.

## Файлы конфигурации

```text
config\rules.json        правила rewrite, domainProfiles, chatgptEnabled, proxyPort, retry, refusalPatterns, deflectionPatterns, fallbackModels, chatgptFallbackModels, wsMode, unlockModels, blockTelemetry
config\flags.json        124 включаемых флага Codex CLI
config\flags-deny.json   59 принудительно выключаемых флагов
config\flags-full.json   полный дамп всех 249 флагов `codex features list`
config\patch.json        опциональный AOB-патч бинарника (по умолчанию выключен для сохранения Authenticode)
```

Лог: `%TEMP%\codex-unlock\unlock.log`.
