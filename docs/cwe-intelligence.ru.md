# CWE Intelligence: структурированные признаки

## Назначение и границы

APTT формирует CWE-гипотезы из импортированных результатов сканеров. CWE описывает класс слабости, а не конкретную CVE и не доказательство уязвимости. Автоматически созданная гипотеза имеет низкую уверенность и статус `proposed`; она не переводит Finding в `confirmed`, не подтверждает эксплуатацию и не запускает проверку.

Существующие CVE- и CWE-процессы остаются раздельными. CVE продолжает описывать конкретную опубликованную уязвимость, а CWE — предполагаемый класс слабости. Одна находка может иметь оба идентификатора, но один не создаётся из другого.

## Поток обработки

1. Парсер преобразует Nuclei JSON/JSONL или SARIF 2.1.0 в нормализованный Finding.
2. Из Nuclei `info.metadata`, полей результата и SARIF `result.properties` / `rule.properties` извлекаются только заранее разрешённые структурированные признаки.
3. CWE Intelligence сопоставляет точные значения этих полей с курируемыми правилами и сохраняет provenance: источник, идентификатор Finding, затронутый актив и путь поля.
4. При сохранении отчёта в Engagement гипотеза записывается в PostgreSQL вместе с предпосылками, недостающими доказательствами, инструкциями проверки и альтернативными объяснениями.
5. Follow-up Planner связывает гипотезу с корреляцией по каноническому Engagement Finding ID и предлагает подходящие Core operations. Планирование не создаёт Task и не запускает инструмент автоматически.

## Поддерживаемые структурированные индикаторы

Имена полей нормализуются без учёта регистра и разделителей. Признак принимается только при точном совпадении разрешённого имени и ожидаемого значения.

| CWE | Примеры разрешённых полей и условий |
|---|---|
| CWE-295 | `certificateValidationEnabled=false`, `tlsVerificationEnabled=false`, `hostnameVerificationEnabled=false` |
| CWE-319 | `databaseTlsEnabled=false`, `databaseSslEnabled=false`, `dbTlsEnabled=false` |
| CWE-327 | `wirelessSecurity`, `wifiSecurity`, `wifiCipher`, `wpaCipher` со значениями WEP, TKIP, RC4 или DES |
| CWE-250 | `containerPrivileged=true`, `privilegedContainer=true`, `securityContext.privileged=true`, `allowPrivilegeEscalation=true` |
| CWE-732 | `publicAccess=true`, `publiclyAccessible=true`, `anonymousAccess=true`, `allowPublicAccess=true`; также разрешены значения ACL `public-read` и `public-read-write` |
| CWE-798 | `defaultCredentials=true`, `usesDefaultCredentials=true`, `factoryCredentialsEnabled=true` |
| CWE-926 | `androidExported=true`, `exportedComponent=true` |
| CWE-306 | `managementAuthenticationRequired=false`, `apiAuthenticationRequired=false` |
| CWE-269 | `iamWildcardPermissions=true`, `wildcardRbacPermissions=true`, `clusterAdminBinding=true` |
| CWE-428 | `unquotedServicePath=true` |
| CWE-521 | `weakPasswordPolicy=true`, `passwordComplexityEnforced=false` |
| CWE-502 | `untrustedDeserialization=true` |
| CWE-89 | `untrustedInputInSqlQuery=true` |
| CWE-639 | `objectLevelAuthorizationEnforced=false` |
| CWE-862 | `protectedResourceAuthorizationRequired=false` |
| CWE-326 | `weakKeyLength=true` |

Это признаки-кандидаты. Например, экспортированный Android-компонент может быть защищён разрешением, публичный ресурс может быть намеренно общедоступным, а привилегированный контейнер может не иметь достижимого пути к критичному ресурсу. Такие альтернативы остаются частью гипотезы.

## Ограничения импорта и приватность

- Обход структурированных объектов ограничен глубиной 5, числом полей на объект, размером списков и общим бюджетом обрабатываемых полей.
- Сохраняются только разрешённые поля и безопасные булевы/enum-значения. Произвольные строки, пароли, токены и значения учётных данных не копируются в нормализованный блок CWE-метаданных.
- Исходный отчёт может сохраняться отдельно как неизменённый артефакт для аудита и проверки SHA-256. Фильтр структурированных метаданных не является очисткой исходного файла: перед импортом оператор должен удалить секреты из самого отчёта, если их хранение недопустимо.
- Неизвестные поля, неподдерживаемые значения и отсутствие признака не трактуются как отсутствие слабости или как доказательство безопасности.
- Совпадение правила не подтверждает уязвимость, CVE, возможность эксплуатации, влияние или успешный доступ.

## Проверка и продолжение анализа через API

Отчёт можно импортировать через `POST /v1/analyze`, указав `engagement_id`, `store=true` и формат `nuclei_json` или `sarif`. После сохранения:

- `GET /v1/engagements/{engagement_id}/cwe-hypotheses` возвращает гипотезы Engagement;
- `GET /v1/engagements/{engagement_id}/follow-up-plan` показывает корреляцию, недостающие доказательства и Core operation candidates.

Каждый operation candidate сохраняет причинную связь с CWE action: CWE ID, ключ затронутого ресурса, канонические Finding IDs, семейства источников, состояние корреляции, связанные гипотезы, недостающие доказательства, противоречия и результат разрешения ресурса. Это контекст для выбора и аудита, а не готовая привязка цели: `target_binding=false`, а `target_binding_required=true`. Оператор должен явно выбрать ресурс и входные параметры; обычный operation-plan и Task lifecycle повторно проверяют тип актива, Scope, impact, режим, approvals и prerequisites.

Предлагаемые операции требуют явного выбора оператора и повторной проверки обычным Task lifecycle. Автоматическое создание Task, запуск инструментов и подтверждение гипотезы этим механизмом не выполняются.

## Текущая полнота

Это расширение существующих CWE Intelligence, Finding, PostgreSQL и Planner-компонентов, а не отдельный движок. Широкое покрытие всех доменов, дополнительные источники структурированных признаков, проверка сложных альтернативных объяснений и диагностическое подтверждение остаются отдельными задачами дорожной карты.
