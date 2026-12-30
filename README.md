# lekalo-python

Языковой runtime Python для процесса `lekalo.target/v1`. Каталог `scanner/` содержит чтение профиля, анализ символов и анализаторы FastAPI, FastMCP, Pydantic и HTTP-вызовов. Переносимые правила и схемы наблюдаемых фактов принадлежат data-only пакетам [lekalo-python-fastapi](https://github.com/ichinya/lekalo-python-fastapi) и [lekalo-python-fastmcp](https://github.com/ichinya/lekalo-python-fastmcp).

```sh
python3 -I scripts/check_sources.py
python3 -I scripts/build.py
python3 -B -m unittest discover -s tests -p 'test_*.py'
```

Сканер собирается самостоятельно и статически разбирает декораторы, роутеры и обработчики без запуска приложения. Для сборки и запуска нужен CPython 3.13. Сборка создаёт воспроизводимые исполняемые ZIP-архивы в `target/debug`. На Windows x64 для создания загрузчика нужен pip. Идентификатор адаптера включает хеш всего файла. Парсер `ast` поддерживает синтаксис установленного интерпретатора. При ошибке разбора сканер отмечает неопределённость для файла. Для выбора переносимых правил укажите пакет в `components.<name>.rules`; для observed scan выберите FastAPI через профиль и закрепите схему evidence для протокола 1.4.0. Форматы ответа 1.2.0 и 1.4.0 проверяет `tests/test_scanner_fastapi.py`.

## Изолированный запуск на Windows и macOS

В корне пакета запустите `python -I scripts/portable.py --out /путь/к/новому/каталогу`
из CPython 3.13. На macOS нужны сборка Python.framework и инструменты
`otool`, `install_name_tool` и `codesign`. Перед расчётом хешей сборщик
подписывает локальной подписью ad hoc копии интерпретатора, библиотеки
Python и нативных модулей, затем проверяет каждую подпись. Храните каталог за
пределами проверяемого проекта. Сборщик проверяет запуск сканера и обнаружение
проекта через запросы `describe`.

Для сканирования передайте после `--` два абсолютных пути к файлам
`lekalo-cpython` (на Windows `lekalo-cpython.exe`) и `scanner.pyz`.
Для `discovery/python` вторым аргументом укажите `discovery.py`.
Заголовок каждого файла содержит SHA-256 библиотек. Хост сверяет их перед
запуском. После обновления Python пересоберите каталог и обновите закреплённые
хеши интерпретатора и точки входа.

Для тестов задайте `LEKALO_PYTHON_INTERPRETER` и `LEKALO_PYTHON_ADAPTER_BIN`
путями к интерпретатору и архиву сканера соответственно.

## Интеграционные тесты Python

Для проверки CLI используйте отдельную копию хоста, подготовленную по
[сценарию CI](.github/workflows/host.yml). В ней пакет Python находится в
`.ci/candidate`. Пакеты FastAPI и FastMCP берут те же вспомогательные модули из
`.ci/python-scanner/testing` в закреплённой версии сканера.

После сборки CLI и адаптера выполните в корне подготовленной копии с активным
виртуальным окружением CPython 3.13 следующие команды.

```sh
export PYTHONPATH="$PWD/.ci/candidate/testing"
python -m pip install --require-hashes --only-binary=:all: -r "$PYTHONPATH/contracts-requirements.txt"
python -B "$PYTHONPATH/test_contracts.py"
python -B tests/python_host.py
LEKALO_HTTP_CALLS_EVIDENCE_PACKAGE=.ci/candidate/evidence-http-calls python -B scripts/test-public-http-calls-scan.py --validate-contracts
```

Флаг `--validate-contracts` включает независимую проверку JSON Schema Draft 2020-12
библиотекой `jsonschema`. Модуль `testing/lekalo_contracts.py` ограничивает ключевые
слова используемым подмножеством и разрешает ссылки только на локальные определения.
Зависимости валидатора нужны только для этих проверок.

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

Развитие API внешних пакетов: [lekalo#239](https://github.com/ichinya/lekalo/issues/239), [lekalo#197](https://github.com/ichinya/lekalo/issues/197). Межпроцессные тесты Python запускаются в CI этого пакета с закреплённой ревизией CLI.

GitHub Actions запускает [проверки пакета](.github/workflows/ci.yml) для pull request и изменений в `main`.

## Распознавание проектов для `init --adopt`

Сервис для Python 3.13 обрабатывает данные `lekalo/runtime/v1`.
Хост обходит каталоги и передаёт сведения о манифестах. Сервис не читает
проект и не запускает обнаруженные команды сборки и тестирования.

Для проверки выполните `python3 -B -m unittest discover -s tests -p test_discovery.py`. Скопируйте
`services/lekalo-python-discovery.py` в каталог `tools/` проекта
и укажите в `lekalo.yaml` следующую команду.

```yaml
schema: lekalo/runtime-config/v1
services:
  discovery/python:
    command:
      - python3
      - tools/lekalo-python-discovery.py
```

Выполните `lekalo runtime lock` и `lekalo runtime check`.
[Контракт сервиса](https://github.com/ichinya/lekalo/blob/main/docs/external-services.md).

## Portable component runtime

On Linux, use `gh/ichinya/lekalo-python` with `python3` on PATH. Windows x64 uses the package described below. The v1 runtime parses Python ASTs from the files supplied by Lekalo. Framework packages configure direct decorators and literal `add_tool(...)` registrations through `python.decorated-object/v1` (`http.routes/v1`, `mcp.tools/v1`), or uncertainty-aware MCP tool registration inventory through `python.tool-registration/v1` (`mcp.tool-registrations/v1`). Unsupported app registration in strict capabilities reports partial. The observed target scanner remains available for its wider set of framework features. Optional `target_version` selects the required interpreter major.minor or patch version.

The opt-in `python.decorated-routes/v2` binding is a generic, strict
route reader. A selected rules pack declares `constructors`, `routers`,
`methods` (decorator → HTTP method), `include_method` (or null with no
routers), `unsupported_decorators`, and `unsupported_registrations`, as
well as the usual capability, fact and files. v2 accepts the bounded literal
route/prefix/router argument syntax of v1, not arbitrary framework semantics.
Known dynamic or imperative registration yields partial rather than complete.
A neutral runtime with no selected route pack emits no route facts. The old
v1 binding remains supported for pinned compatibility. The FastAPI
rules package version 0.3.0 is a concrete independent v2 selection.
The reader preserves path literals, including repeated and trailing slashes.
Nonempty prefixes must start with a slash and end without one. A registration
after a same-module router include yields partial because framework versions
can disagree about whether that route is visible. Registrations guarded by
`__main__` are conditional. The MCP inventory reports their uncertainty,
while calling `server.run()` alone does not add a registration.

Adding this advertised binding API to an existing lock widens its declared
surface; review the lock diff before explicit adoption.
The separate observed Python scanner's historical FastAPI policy/target-protocol
path is unchanged and does not become an external executable provider here.

For observed evidence on Target Protocol 1.4.0, pin the provider's
`evidence/` package in `lekalo.evidence.json` under `fastapi-http`,
`fastmcp-tools`, `http-calls`, or `pydantic-schemas`. The host passes the pins to this scanner. FastAPI retains
its existing framework-policy opt-in and 1.2.0 scan behavior. Static outbound HTTP call-site evidence (`http-calls`) uses `evidence-http-calls/` and binds direct `httpx`/`requests`/`aiohttp` calls, 1-hop simple helpers, and explicitly declared wrappers (`LEKALO_HTTP_WRAPPERS`) strictly against declared server surfaces (`LEKALO_HTTP_SURFACES` or `--lekalo-http-calls-config-json`) without executing code or network calls.

The [order-to-shipment example](examples/order-shipment) exercises a lost acknowledgment and verifies the durable effect with SQLite.

To test a change to the portable runtime on Linux, pass a checkout of the released
FastAPI rules to the compatibility test. It takes the passing and failing inputs
from the rules package and selects the runtime from this working tree.

```sh
python3 -B tests/portable_fastapi.py /path/to/lekalo-python-fastapi
```

### Windows x64

Build the Windows package from this checkout with Python 3.13. Choose a new
destination directory. The script downloads the official CPython 3.13.17
embeddable distribution, verifies its SHA-256, and places the interpreter,
runtime DLLs, standard library and provider in the same Lekalo package.
For an offline build, pass the matching ZIP with `--archive <file>`. Use
`--version 3.13.5` to reproduce a project pinned to that patch version.

```text
python -I scripts/build_windows_runtime.py --destination C:\tools\lekalo-python-win-x64
```

Select the generated package in your project's `lekalo.yaml`:

```yaml
schema: lekalo/runtime-config/v1
components:
  api:
    path: app
    target_version: "3.13"
    runtime: path:C:/tools/lekalo-python-win-x64
    rules:
      - gh/ichinya/lekalo-python-fastapi#1d31bb9b7e44de78a00eca410ec821981099dcb9
```

Run `lekalo runtime lock` and `lekalo runtime check --component api` from the
project. This configuration uses the package's own executable in AppContainer.
The repository's default manifest selects a system `python3`; pointing that
manifest at a standalone copy of `python.exe` can return `0xC0000135` before
the interpreter starts.
