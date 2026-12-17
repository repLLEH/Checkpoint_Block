# Check Point Management Web API — Справочник для разработки

Документ предназначен как техническая спецификация при разработке Windows-приложения для взаимодействия с Check Point Security Management Server (R80.10 – R82+) через Management Web API.

---

## 1. Общие положения протокола

- **Базовый URL приложения:** `https://172.17.0.12/web_api/<command>` (адрес Management Server зашит, в интерфейсе не меняется).
- **Общий вид URL:** `https://<management-server>[:<port>]/web_api/<command>`
  - Порт по умолчанию: `443` (в некоторых инсталляциях используется `4434`).
- **HTTP-метод:** Все команды выполняются через `POST`.
- **Формат тела запроса и ответа:** `application/json; charset=utf-8`.
- **TLS / SSL:**
  - Требуется TLS 1.2+ (`SecurityProtocolType.Tls12`).
  - Серверы Check Point Management часто используют самоподписанные сертификаты. Клиент должен поддерживать опцию отключения проверки сертификата (аналог `verify=False` в Python `requests`), с явным предупреждением в интерфейсе.
- **Аутентификация сессии:**
  - После успешного `login` сервер возвращает идентификатор сессии `sid`.
  - Все последующие запросы обязаны передавать HTTP-заголовок:
    ```
    X-chkp-sid: <sid>
    ```
  - Сессию необходимо **всегда** закрывать командой `logout` в блоке `finally`, чтобы не оставлять висящих сессий и блокировок базы данных SmartConsole.

---

## 2. Используемые конечные точки (Endpoints)

### 2.1. `POST /web_api/login` — Авторизация

Поддерживает два режима аутентификации:

**По API-ключу (рекомендуемый, как в эталонном скрипте):**
```json
{
  "api-key": "<API_TOKEN>",
  "domain": "<optional-domain-name>",
  "session-name": "CheckpointWinApp",
  "session-description": "Automated host blocking via Windows client"
}
```

**По логину и паролю (опционально):**
```json
{
  "user": "<username>",
  "password": "<password>",
  "domain": "<optional-domain-name>"
}
```

**Ответ (`200 OK`):**
```json
{
  "uid": "a1b2c3d4-...",
  "sid": "xYz123...",
  "url": "https://1.1.1.1:443/web_api",
  "session-timeout": 600,
  "api-server-version": "1.8"
}
```
- Поле `domain` передаётся только если оно непустое (для Multi-Domain Management / MDS).

---

### 2.2. `POST /web_api/add-host` — Создание объекта Host и добавление в группу

**Запрос:**
```json
{
  "name": "47.97.10.196",
  "ip-address": "47.97.10.196",
  "groups": ["Block Group"],
  "comments": "Blocked via Checkpoint Manager",
  "ignore-warnings": true
}
```
- `name` — имя объекта хоста (по умолчанию равно IP-адресу, как в Python-примере, либо `<prefix><ip>`).
- `ip-address` — IPv4 или IPv6 адрес.
- `groups` — строка или массив строк с именами/UID групп (например, `"Block Group"`).
- `ignore-warnings` (`bool`, опционально) — позволяет игнорировать некритичные предупреждения (например, совпадение IP с другим объектом, если настроено).

**Ответ (`200 OK`):**
```json
{
  "uid": "e5f6a7b8-...",
  "name": "47.97.10.196",
  "type": "host",
  "ipv4-address": "47.97.10.196",
  "groups": [
    {
      "uid": "...",
      "name": "Block Group",
      "type": "group"
    }
  ]
}
```

**Типичные ошибки:**
- `400 Bad Request`, `code: "err_validation_failed"`:
  - Объект с таким `name` уже существует (`More than one object named '...' exists`).
  - Группа с указанным именем не найдена (`Requested object [...] not found`).
  - Некорректный формат IP-адреса.

---

### 2.3. Обработка уже существующего хоста (`show-host` / `set-host` / `set-group`)

Если объект хоста с указанным именем уже существует в базе Check Point, `add-host` вернёт ошибку валидации. Чтобы операция добавления IP в группу была идемпотентной:

1. **Попытка `POST /web_api/set-host`** (добавить существующий хост в группу без перезаписи его остальных групп):
```json
{
  "name": "47.97.10.196",
  "groups": {
    "add": ["Block Group"]
  }
}
```
2. **Альтернатива — `POST /web_api/show-host`** для проверки существования объекта:
```json
{
  "name": "47.97.10.196"
}
```
3. **Проверка членства** выполняется до изменения группы. Сначала `show-hosts`, затем состав группы через `show-group` (`details-level: full`): у `show-hosts` список `groups` часто пустой. Если адрес уже в группе, добавление не выполняется, изменения не публикуются и сессия закрывается. Удаление вызывает `set-group` только если `show-group` подтвердил членство, и передаёт имя объекта из группы.

4. **Удаление адреса из группы (`POST /web_api/set-group`)** — убирает хост из группы, не удаляя сам объект:
```json
{
  "name": "Block Group",
  "members": {
    "remove": ["47.97.10.196"]
  }
}
```
Если объект назван не по IP, клиент ищет его через `show-hosts` и передаёт `uid` в `members.remove`. Адрес сервера управления `172.17.0.12` вводить нельзя.

5. **Поиск по IP (`POST /web_api/show-hosts` с `filter`)** — если хост существует под другим именем, можно найти его по IP и добавить по `uid` через `set-group`:
```json
{
  "name": "Block Group",
  "members": {
    "add": ["<host-uid-or-name>"]
  }
}
```

---

### 2.4. `POST /web_api/publish` — Публикация изменений

Сохраняет все изменения текущей сессии в базу данных Management Server.

**Запрос:**
```json
{}
```

**Ответ (`200 OK`):**
```json
{
  "task-id": "01234567-89ab-cdef-0123-456789abcdef"
}
```
- Операция **асинхронная**. Вместо ненадёжного `time.sleep(10)` (как в исходном Python-примере) необходимо опрашивать `show-task` до завершения задачи `publish`, прежде чем вызывать `install-policy`.
- Если в сессии не было реальных изменений (например, хост уже состоял в группе), Check Point всё равно возвращает `task-id` либо `uid` (в зависимости от версии API). Если `task-id` отсутствует или пуст, шаг опроса пропускается без ошибки.

---

### 2.5. `POST /web_api/show-task` — Опрос статуса асинхронной задачи

Используется для отслеживания как `publish`, так и `install-policy`.

**Запрос:**
```json
{
  "task-id": "01234567-89ab-cdef-0123-456789abcdef",
  "details-level": "full"
}
```

**Ответ (`200 OK`):**
```json
{
  "tasks": [
    {
      "uid": "...",
      "task-id": "01234567-89ab-cdef-0123-456789abcdef",
      "task-name": "Publish operation",
      "status": "succeeded",
      "progress-percentage": 100,
      "suppressed": false,
      "task-details": [
        {
          "statusCode": "succeeded",
          "statusDescription": "Succeeded",
          "revision": "..."
        }
      ],
      "comments": ""
    }
  ]
}
```

**Возможные значения `status`:**
| Статус | Интерпретация |
|---|---|
| `in progress` | Задача выполняется; продолжать опрос (интервал 1.5–2 сек) |
| `succeeded` | Успешно завершена |
| `failed` | Завершена с ошибкой (извлечь подробности из `task-details` / `comments`) |
| `partially succeeded` | Частичный успех (например, политика установлена не на все шлюзы) |

**Таймауты опроса:**
- Для `publish`: до 120 секунд (обычно 2–15 сек).
- Для `install-policy`: до 600 секунд (обычно 15–120 сек).

---

### 2.6. `POST /web_api/install-policy` — Установка политики на шлюз(ы)

**Запрос:**
```json
{
  "policy-package": "GO_TEST",
  "access": true,
  "threat-prevention": false,
  "qos": false,
  "targets": ["CP_GW"]
}
```
- `policy-package` — имя пакета политик (в Python-примере: `"GO_TEST"`).
- `access` — установка Access Control Policy (`true`/`false`).
- `threat-prevention` — установка Threat Prevention Policy (`true`/`false`).
- `qos` — установка QoS Policy (`true`/`false`).
- `targets` — массив имён или UID шлюзов/кластеров (в Python-примере: `"CP_GW"`).

**Ответ (`200 OK`):**
```json
{
  "task-id": "fedcba98-7654-3210-fedc-ba9876543210"
}
```
- Возвращает `task-id`, который необходимо опрашивать через `show-task` до завершения установки.

---

### 2.7. `POST /web_api/discard` — Откат неопубликованных изменений

Вызывается при возникновении ошибки на этапе добавления хостов (до `publish`), чтобы отменить частичные изменения в сессии.

**Запрос:**
```json
{}
```

**Ответ (`200 OK`):**
```json
{
  "message": "OK",
  "number-of-discarded-changes": 1
}
```

---

### 2.8. `POST /web_api/logout` — Завершение сессии

**Запрос:**
```json
{}
```

**Ответ (`200 OK`):**
```json
{
  "message": "OK"
}
```

---

### 2.9. Вспомогательные справочные команды (для автозаполнения в UI)

Эти команды используются кнопкой «Загрузить объекты с сервера», чтобы пользователь мог выбрать существующие группы, пакеты политик и шлюзы из выпадающих списков:

- **`POST /web_api/show-groups`** — `{"limit": 500, "details-level": "standard"}` → `objects[].name`
- **`POST /web_api/show-packages`** — `{"limit": 500, "details-level": "standard"}` → `packages[].name`
- **`POST /web_api/show-gateways-and-servers`** — `{"limit": 500, "details-level": "standard"}` → `objects[].name`

---

## 3. Формат ошибок Check Point API

При HTTP-коде != `2xx` сервер возвращает JSON следующей структуры:
```json
{
  "code": "err_validation_failed",
  "message": "Validation failed with 1 error",
  "blocking-errors": [
    {
      "message": "More than one object named '47.97.10.196' exists."
    }
  ],
  "errors": [
    {
      "message": "More than one object named '47.97.10.196' exists."
    }
  ],
  "warnings": [
    {
      "message": "..."
    }
  ]
}
```

### Основные коды ошибок:
| Код | Причина | Действие клиента |
|---|---|---|
| `generic_err_invalid_parameter` | Неверный параметр запроса | Показать ошибку пользователю |
| `err_login_failed` / `generic_err_wrong_credentials` | Неверный API-ключ или логин/пароль | Показать ошибку авторизации |
| `err_validation_failed` | Объект уже существует или невалиден | Если дубликат хоста и включена опция — выполнить `set-host` |
| `generic_err_object_not_found` | Группа, пакет или шлюз не найдены | Показать точное сообщение сервера |
| `generic_err_object_locked` | Объект заблокирован другой сессией | Откатить изменения (`discard`) и уведомить пользователя |
| `err_session_expired` | Истёк `session-timeout` | Сообщить пользователю о необходимости повтора |

---

## 4. Соответствие эталонному Python-скрипту

| Шаг в Python-скрипте | Реализация в Windows-приложении | Улучшения |
|---|---|---|
| `POST /web_api/login` с `api-key` | `CheckpointApiClient.LoginAsync` | Поддержка `api-key` и `user/password`, опциональный `domain`, корректный TLS 1.2 |
| `POST /web_api/add-host` (`name`, `ip-address`, `groups`) | `CheckpointApiClient.AddHostAsync` | Валидация IPv4/IPv6, пакетное добавление нескольких IP, идемпотентная обработка дубликатов (`set-host`), опциональный префикс имени и комментарий |
| `POST /web_api/publish` | `CheckpointApiClient.PublishAsync` + `WaitForTaskAsync` | Реальный опрос `show-task` вместо `time.sleep(10)` с отображением процентов прогресса |
| `POST /web_api/install-policy` (`policy-package`, `access`, `threat-prevention`, `qos`, `targets`) | `CheckpointApiClient.InstallPolicyAsync` + `WaitForTaskAsync` | Опциональное включение/отключение, поддержка нескольких targets, отслеживание статуса установки через `show-task` |
| `POST /web_api/logout` | Блок `finally` в `BlockWorkflowService` | Гарантированный вызов `logout` даже при ошибке или отмене, `discard` при сбое до `publish` |
