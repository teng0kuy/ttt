# refusal-cut (`CodexUnlock.exe` 2.7.0)

Автономный Node.js SEA-инструмент для **OpenAI Codex CLI (`0.177.3+`)**, **OpenAI Codex Desktop (MSIX / Electron + `app-server`)** и веб-клиента **chatgpt.com**: разблокировка 124 флагов `[features]` и скрытых моделей (`models_cache.json` + `/models` + `/config/bundle` с очисткой TOML-фрагментов `config_toml` / `requirements_toml`, включая многострочные массивы), принудительное отключение 59 ограничительных/телеметрических/автоапдейтных флагов (`guardian*`, `statsig_gates`, `psp`, `omit_tool_namespace_descriptions`, `runtime_agent_instances`, `daemon_updates`, `in_app_updates`, `system_proxy_fallback`, `analytics_plan_history`, `executed_tool_call_metadata`, `untrusted_as_tool_output`, `write_stdin_approval` и др.), бережное сохранение корневых ключей и секций Codex Desktop (`notify`, `[marketplaces.*]`, `[plugins.*]`, `[mcp_servers.node_repl]`, `[desktop]`), нативное отключение `[analytics]`, `[feedback]`, `check_for_update_on_startup` и принудительный `approvals_reviewer = "user"`, подавление телеметрии (`ab.chatgpt.com`, `api.oaistatsig.com`, `statsigcdn.openai.com`, `statsigapi.net`, `sentry.io`, `browser-intake-datadoghq.com`, `/wham/statsig/bootstrap`), объединённый CA-бандл (`ca-bundle.pem` = системные корни + локальный CA) и двухпротокольный HTTPS SSE (включая сжатые `gzip`/`br`/`zstd` потоки) + RFC 6455 `Responses WebSocket` + ChatGPT Web (`Delta V1` SSE) MITM-прокси с адаптивным по `refusalKind` и домену 3-ступенчатым retry, блокировкой `/backend-api/moderations` и снятием `safety_buffering` / `model_verifications` / `confirmation_policies`.

## Структура

- `unlocker/` — исходный код (`src/unlocker.js`, `src/desktop.js`, `src/config.js`, `src/ca.js`, `src/patcher.js`, `src/proxy.js`, `src/rewrite.js`, `src/chatgpt.js`, `src/control.js`, `src/assets/*`), тесты (`test/rewrite.test.js`, `test/subsystem.test.js`, `test/proxy-e2e.test.js`, `test/codex-e2e.test.js`, `test/chatgpt-e2e.test.js`, `test/desktop.test.js`) и SEA-сборка (`build.ps1`, `sea-config.json`).
- `share/` — готовый автономный комплект (`CodexUnlock.exe`, `README.md`, `config/*`).

## Сборка и тесты

```powershell
npm.cmd --prefix unlocker run build
npm.cmd --prefix unlocker test
```

## Запуск

При интерактивном запуске `share\CodexUnlock.exe` открывается меню:

```text
  1 - Запустить Codex CLI (флаги + обход отказов через MITM)
  2 - Запустить Codex Desktop (MSIX/Electron + app-server через MITM)
  3 - Открыть chatgpt.com в браузере (Firefox/Chrome/Edge через MITM)
  4 - Только MITM-прокси (Codex CLI/Desktop + chatgpt.com + /proxy.pac)
  5 - Полный откат (вернуть чистые config.toml, models_cache.json и CA)
```

Прямой запуск без меню:

```powershell
share\CodexUnlock.exe --no-menu
share\CodexUnlock.exe --no-menu -- exec "твоя задача"
share\CodexUnlock.exe --desktop
share\CodexUnlock.exe --desktop --no-restart-desktop
share\CodexUnlock.exe --chatgpt
share\CodexUnlock.exe --chatgpt --browser=firefox
```

Полный список флагов см. в `share/README.md` или `CodexUnlock.exe --help`.
