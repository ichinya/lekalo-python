# lekalo-python

Языковой runtime Python для процесса `lekalo.target/v1`. `src/` содержит чтение профиля, статическое сканирование и языковые символы; правила регистрации FastAPI принадлежат отдельному `lekalo-python-fastapi`.

```sh
cargo +1.97.0 test --locked
cargo +1.97.0 build --locked --config 'profile.dev.debug=0'
node --test tests/scan-protocol.test.mjs tests/fastapi.test.mjs
```

Сборка самостоятельна: соседний checkout ядра не нужен. SDK берётся из `lekalo-adapter-sdk` по Git SHA, FastAPI также берётся из собственного репозитория по Git SHA. Копий их исходников в runtime нет. Целевая версия Python и версия хостового Rust — разные настройки.

Пока FastAPI подключается как библиотека на этапе сборки, а разрешённые providers профиля ограничены прежним протоколом. Обновление закреплённого FastAPI: измените `rev` в Cargo.toml, обновите Cargo.lock, выполните `node scripts/check-sources.mjs` и тесты.

## Семантические модули в observed scan

Если пакет Python и модуль Lekalo названы по-разному, укажите `semanticModule`
у соответствующего корня чтения в профиле `--lekalo-project-profile-json`.
Например, элемент `readRoots` может выглядеть так:

```json
{ "kind": "tree", "path": "apps/store", "semanticModule": "inventory" }
```

Для `store.models.Item` сканер предложит `inventory.store.models.Item`.
Тот же параметр поддерживается у корня `file`. Без параметра остаётся обычное
имя предложения. Модуль `inventory` должен быть объявлен в модели проекта.
Python-имена, native IDs, ссылки и области чтения сохраняются. Предложения
остаются неподтверждёнными, а сопоставление входит в digest профиля.

Произвольный repo/ref и загрузка правил по компонентам требуют последующего resolver/provider API: [lekalo#239](https://github.com/ichinya/lekalo/issues/239), [lekalo#197](https://github.com/ichinya/lekalo/issues/197). Межпроцессные тесты Python запускаются в CI этого пакета с закреплённой ревизией CLI.

GitHub Actions запускает [проверки пакета](.github/workflows/ci.yml) для pull request и изменений в `main`.

## Распознавание проектов для `init --adopt`

`crates/discovery` владеет языковыми правилами обнаружения, перенесёнными из
`lekalo-core/src/init/detect.rs`. Эта небольшая Rust-библиотека принимает
байты/значения; обход каталогов, no-follow чтение, проверка путей и ограничения
остаются в хосте. Команды build/test являются предложениями и не исполняются.

```sh
cargo test --locked --manifest-path crates/discovery/Cargo.toml
```

Ядро вызывает самостоятельный процесс `lekalo-python-discovery` по `lekalo/runtime/v1`; копий и Cargo-зависимости на этот пакет в ядре нет. Формат существующего adoption receipt сохраняется.

The adapter SDK is supplied by an immutable Git dependency on [lekalo-adapter-sdk](https://github.com/ichinya/lekalo-adapter-sdk), recorded in Cargo.toml/Cargo.lock. There is no vendored SDK implementation in this repository.

## Установка discovery-сервиса

```sh
cargo install --locked --path crates/discovery --root /your/tools
```

Добавьте `/your/tools/bin` в PATH, укажите `services.discovery/python: {command: [lekalo-python-discovery]}` в `lekalo.yaml` и выполните `lekalo runtime lock`. Операции: `describe`, `discovery.describe`, `discovery.inspect`; входные файлы передаются как данные, процесс не читает проект. [Контракт сервиса](https://github.com/ichinya/lekalo/blob/feat/external-services-241/docs/external-services.md). Сборка сервиса использует `debug=0`, `incremental=false`.

## Portable component runtime

Use `gh/ichinya/lekalo-python` with Python 3 on PATH. The v1 runtime parses Python ASTs from the files supplied by Lekalo. Framework packages configure direct decorators through `python.decorated-object/v1`. Unsupported app registration reports partial. The observed target scanner remains available for its wider set of framework features. Optional `target_version` selects the required interpreter major.minor or patch version.

On Windows the package manifest resolves `python3` through PATH. A native check
on Windows 11 build 26300 with CPython 3.13.5 and runtime commit
`45ba8b896dd3f86b66762bb58f5ae35c30010226` reached a second failure with an
explicit path to `python.exe`. The provider answered `describe` outside the
sandbox. Inside the AppContainer the process exited with `0xC0000135`
(`STATUS_DLL_NOT_FOUND`) before sending a response. To identify the library,
capture the confined process's DLL lookups in Process Monitor and compare them
with the successful launch. Windows provider startup is tracked in [lekalo#287](https://github.com/ichinya/lekalo/issues/287).

For observed evidence on Target Protocol 1.4.0, pin the provider's
`evidence/` package in `lekalo.evidence.json` under `fastapi-http` or
`fastmcp-tools`. The host passes the pins to this scanner. FastAPI retains
its existing framework-policy opt-in and 1.2.0 scan behavior.

The [order-to-shipment example](examples/order-shipment) exercises a lost acknowledgment and verifies the durable effect with SQLite.

To test a change to the portable runtime on Linux, pass a checkout of the released
FastAPI rules to the compatibility test. It takes the passing and failing inputs
from the rules package and selects the runtime from this working tree.

```sh
python3 -B tests/portable_fastapi.py /path/to/lekalo-python-fastapi
```
