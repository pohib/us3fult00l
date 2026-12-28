"""Textual-based interactive Operator Workspace.

The legacy prompt workspace remains available during the staged migration, but
bare `aptt` launches this native terminal application.
"""

import asyncio
import hashlib
import importlib
import json
import math
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from textual.app import App, ComposeResult, ScreenStackError
from textual.containers import Horizontal, Vertical
from textual.css.query import NoMatches
from textual.widgets import (
    Button,
    Checkbox,
    Collapsible,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    TextArea,
)

from vre.application.standalone import prepare_standalone_assessment_context
from vre.cli.branding import PROJECT_NAME, TUI_WORDMARK, get_version
from vre.core.attack_graph import build_attack_graph_projection
from vre.core.exceptions import ScanParseError

_RU = {
    "Start new campaign": "Начать кампанию",
    "Tool option profile": "Профиль параметров инструмента",
    "Required": "Обязательный",
    "Optional": "Необязательный",
    "Select a native option": "Выберите параметр инструмента",
    "Enter a value or '-' to clear": "Введите значение или '-' для очистки",
    "Apply option to profile draft": "Применить к черновику профиля",
    "Save tool profile": "Сохранить профиль инструмента",
    "Reset saved profile": "Сбросить сохранённый профиль",
    "Profile draft": "Черновик профиля",
    "No saved options; adapter defaults apply.": (
        "Нет сохранённых параметров; используются настройки адаптера."
    ),
    "Updated profile draft": "Черновик профиля обновлён",
    "Saved tool profile": "Профиль инструмента сохранён",
    "Reset saved tool profile": "Профиль инструмента сброшен",
    "Invalid tool profile option": "Недопустимый параметр профиля",
    "Tool profile could not be saved": "Не удалось сохранить профиль инструмента",
    "Tool profile could not be reset": "Не удалось сбросить профиль инструмента",
    "Tool profile could not be loaded": "Не удалось загрузить профиль инструмента",
    "Enabled": "Включено",
    "Disabled": "Отключено",
    "Privilege": "Привилегии",
    "Approval": "Подтверждение",
    "Choices": "Варианты",
    "Range": "Диапазон",
    "Create a campaign in the active Project. Safe defaults are preselected.": (
        "Создайте кампанию в активном проекте. Безопасные настройки уже выбраны."
    ),
    "Select a Project to continue campaign setup, or create a new Project.": (
        "Выберите проект для продолжения настройки кампании или создайте новый."
    ),
    "Create a Project; the campaign form will open automatically afterward.": (
        "Создайте проект — после этого автоматически откроется форма кампании."
    ),
    "Evidence subject could not be loaded": "Не удалось загрузить объект доказательства",
    "Add evidence record": "Добавить запись доказательства",
    "Select evidence subject": "Выберите объект доказательства",
    "Observation": "Наблюдение",
    "Validation": "Проверка",
    "Contradiction": "Противоречие",
    "Review": "Рецензирование",
    "Validated": "Подтверждено проверкой",
    "Contradicted": "Опровергнуто",
    "Inconclusive": "Неоднозначно",
    "Source version (optional)": "Версия источника (необязательно)",
    "Task ID (optional)": "ID задачи (необязательно)",
    "Immutable Task Artifact ID": "ID неизменяемого артефакта задачи",
    "Artifact SHA-256": "SHA-256 артефакта",
    "Source reference (optional)": "Ссылка на источник (необязательно)",
    "Public GitHub source URL": "URL публичного исходника GitHub",
    "Inspect public source": "Проверить публичный исходник",
    "Search GitHub repositories": "Искать репозитории GitHub",
    "Matched queries": "Совпавшие запросы",
    "Candidates are unverified research leads; inspect an exact file URL before import.": (
        "Кандидаты не проверены; перед импортом укажите точный URL файла и проверьте его."
    ),
    "Public repository search results": "Результаты поиска публичных репозиториев",
    "No public repositories matched the query.": "Публичные репозитории по запросу не найдены.",
    "Repository search returned research leads only; no source was downloaded or executed.": (
        "Поиск вернул только исследовательские материалы; исходники не загружались "
        "и не исполнялись."
    ),
    "PoC repository search failed": "Не удалось выполнить поиск репозиториев PoC",
    "I reviewed source content": "Я проверил содержимое исходника",
    "I reviewed the repository license": "Я проверил лицензию репозитория",
    "Diagnostic": "Диагностический",
    "Exploit": "Эксплойт",
    "Written": "Текстовый",
    "PoC source review failed": "Не удалось проверить источник PoC",
    "Source claims JSON": "Заявления исходника (JSON)",
    "Target evidence JSON": "Доказательства по цели (JSON)",
    "Assess source applicability": "Оценить применимость исходника",
    "Source claims match supplied evidence": "Заявления исходника совпадают с доказательствами",
    "Source applicability remains unresolved": "Применимость исходника не установлена",
    "PoC source applicability assessment failed": "Не удалось оценить применимость источника PoC",
    "Public source is ready for manual review; no code was executed.": (
        "Публичный исходник готов к ручной проверке; код не исполнялся."
    ),
    "Additional context JSON": "Дополнительный контекст JSON",
    "Supersedes evidence record ID (optional)": (
        "ID заменяемой записи доказательства (необязательно)"
    ),
    (
        "Validated evidence requires a succeeded in-scope Task and an immutable Task Artifact "
        "whose SHA-256 is verified."
    ): (
        "Для подтверждённого доказательства нужна успешно выполненная задача в Scope "
        "и неизменяемый артефакт с проверенным SHA-256."
    ),
    "Append evidence record": "Добавить запись доказательства",
    "Validated outcome requires validation evidence kind.": (
        "Для результата «подтверждено» нужен тип «проверка»."
    ),
    "Contradicted outcome requires contradiction evidence kind.": (
        "Для результата «опровергнуто» нужен тип «противоречие»."
    ),
    "Evidence source and actor are required.": "Укажите источник доказательства и оператора.",
    "Validated evidence requires an immutable Task Artifact and SHA-256.": (
        "Для подтверждённого доказательства нужны неизменяемый артефакт задачи и SHA-256."
    ),
    "Select an evidence subject.": "Выберите объект доказательства.",
    "Selected evidence subject is invalid.": "Выбранный объект доказательства некорректен.",
    "Selected path claim is no longer available.": (
        "Выбранное утверждение о пути больше недоступно."
    ),
    "Evidence record could not be appended": "Не удалось добавить запись доказательства",
    "Evidence record appended": "Запись доказательства добавлена",
    "Evidence Records": "Записи доказательств",
    "Evidence subject type": "Тип объекта доказательства",
    "Add evidence record to selected subject": "Добавить доказательство к выбранному объекту",
    "Evidence actor": "Оператор",
    "Evidence context JSON": "Контекст доказательства JSON",
    "Attack Paths": "Пути атаки",
    "Attack Graph": "Граф атак",
    "Campaign discovery": "Разведка кампании",
    "Worker feedback": "Обратная связь Worker",
    "Source Task": "Исходная задача",
    "Asset / Task": "Актив / задача",
    "Preview CVE/CWE context": "Просмотреть контекст CVE/CWE",
    "CVE/CWE context is read-only and independently sourced.": (
        "Контекст CVE/CWE доступен только для чтения и имеет независимые источники."
    ),
    "PoC context resolved.": "Контекст PoC разрешён.",
    "PoC context could not be resolved": "Не удалось разрешить контекст PoC",
    "Classified": "Классифицировано",
    "Coverage gaps": "Пробелы покрытия",
    "Next actions": "Следующие действия",
    "Campaign operations": "Операции кампании",
    "Asset": "Актив",
    "Evidence references": "Ссылки на доказательства",
    "Planner review required": "Требуется проверка Planner",
    "Planner": "Планировщик",
    "Inputs": "Входные данные",
    "Required Evidence": "Требуемые доказательства",
    "Expected Evidence": "Ожидаемые доказательства",
    "operator input required": "требуется ввод оператора",
    "not_evaluated": "не оценено",
    "Select a candidate first.": "Сначала выберите кандидата.",
    "Refresh campaign discovery": "Обновить разведку кампании",
    "Open selected operation": "Открыть выбранную операцию",
    "Select a candidate to inspect evidence and open it in Core Planner.": (
        "Выберите операцию, чтобы проверить доказательства и открыть её в Core Planner."
    ),
    "Campaign discovery could not be refreshed": "Не удалось обновить разведку кампании",
    "Campaign discovery refreshed.": "Разведка кампании обновлена.",
    "The selected operation has no mapped lifecycle stage.": (
        "Для выбранной операции не найден соответствующий этап жизненного цикла."
    ),
    "The selected operation is no longer registered for this stage.": (
        "Выбранная операция больше не зарегистрирована для этого этапа."
    ),
    "Build engagement report": "Собрать отчёт кампании",
    "Export engagement report": "Экспортировать отчёт кампании",
    "Engagement report": "Отчёт кампании",
    "Report completeness": "Полнота отчёта",
    "Scan reports": "Отчёты сканирования",
    "Included": "Включено",
    "Total": "Всего",
    "Limit": "Лимит",
    "Truncated": "Усечено",
    "Not assessed": "Не оценено",
    "yes": "Да",
    "no": "Нет",
    "complete": "полный",
    "truncated": "ограничен лимитом",
    "not_assessed": "не оценено",
    "Search graph nodes, edges and paths": "Поиск по узлам, связям и путям графа",
    "All edge states": "Все состояния связей",
    "All path states": "Все состояния путей",
    "Apply filters": "Применить фильтры",
    "Filter": "Фильтр",
    "Refresh Attack Graph": "Обновить граф атак",
    "Engagement-scoped evidence-derived graph; inventory relationships are not proof.": (
        "Граф кампании на основе доказательств; связи инвентаризации не являются доказательством."
    ),
    "Nodes": "Узлы",
    "Edges": "Связи",
    "Path claims": "Утверждения о путях",
    "Select an asset, edge or path to inspect its evidence state.": (
        "Выберите актив, связь или путь для просмотра состояния доказательств."
    ),
    "Standalone Assessments": "Самостоятельные проверки",
    "Standalone assessment": "Самостоятельная проверка",
    "Standalone assessment context prepared": "Контекст самостоятельной проверки подготовлен",
    "Unscoped mode has no target allowlist and is not authorization.": (
        "Режим без Scope не содержит списка разрешённых целей и не является разрешением."
    ),
    "Could not prepare standalone assessment context": (
        "Не удалось подготовить контекст самостоятельной проверки"
    ),
    "No active Engagement is selected.": "Активная кампания не выбрана.",
    "Attack Graph could not be refreshed": "Не удалось обновить граф атак",
    "Attack Graph refreshed.": "Граф атак обновлён.",
    (
        "Build an ordered path from existing engagement relationships. Only validated evidence "
        "with immutable task artifacts can confirm transitions."
    ): (
        "Соберите упорядоченный путь из существующих связей кампании. Переходы подтверждаются "
        "только проверенными доказательствами с неизменяемыми артефактами задач."
    ),
    "Select relationship": "Выберите связь",
    "Add transition": "Добавить переход",
    "Clear draft": "Очистить черновик",
    "Declared terminal impact objective": "Заявленная цель конечного воздействия",
    "Create path claim": "Создать утверждение о пути",
    "Evaluate selected path": "Оценить выбранный путь",
    "Draft path transitions": "Переходы черновика пути",
    "Path evidence history": "История доказательств пути",
    "Select a path claim to inspect its evidence evaluation.": (
        "Выберите путь, чтобы изучить оценку доказательств."
    ),
    "Attack Paths could not be refreshed": "Не удалось обновить пути атаки",
    "Select a relationship to add.": "Выберите связь для добавления.",
    "Selected relationship is no longer available.": "Выбранная связь больше недоступна.",
    "A relationship cannot appear twice in a path.": "Одна связь не может повторяться в пути.",
    "A path can contain at most 64 relationships.": "Путь может содержать не более 64 связей.",
    "The next relationship must start at the previous relationship target.": (
        "Следующая связь должна начинаться в целевом активе предыдущей связи."
    ),
    "Path transition added to draft.": "Переход добавлен в черновик пути.",
    "Path draft cleared.": "Черновик пути очищен.",
    "Add at least one transition before creating a path.": (
        "Добавьте хотя бы один переход перед созданием пути."
    ),
    "Declared terminal impact objective is required.": (
        "Укажите заявленную цель конечного воздействия."
    ),
    "Attack Path claim could not be created": "Не удалось создать утверждение о пути атаки",
    "Attack Path claim created.": "Утверждение о пути атаки создано.",
    "Select a path claim first.": "Сначала выберите путь атаки.",
    "Evaluation": "Оценка",
    "Terminal impact": "Конечное воздействие",
    "Transition": "Переход",
    "No evidence records": "Нет записей доказательств",
    "Blocker": "Блокирующее условие",
    "Attack Path evaluation refreshed.": "Оценка пути атаки обновлена.",
    "Attack Path evaluation failed": "Не удалось оценить путь атаки",

    "Assessment workflow": "Процесс тестирования",
    "Refresh campaign": "Обновить кампанию",
    "Campaign operation refresh": "Пересчёт операций кампании",
    "Ready for analysis": "Готово к анализу",
    "Campaign operation candidates refreshed.": "Кандидаты операций кампании обновлены.",
    "Select an active Engagement before refreshing the campaign.": (
        "Выберите активную кампанию перед пересчётом."
    ),
    "Refresh is advisory: it does not save plans, create Tasks, or execute tools.": (
        "Пересчёт носит рекомендательный характер: планы не сохраняются, "
        "задачи не создаются, инструменты не запускаются."
    ),
    "Campaign refresh failed": "Не удалось пересчитать кампанию",
    "1 · Projects": "1 · Проекты", "2 · Campaigns": "2 · Кампании",
    "3 · Core Planner": "3 · Планировщик", "4 · Tasks": "4 · Задачи",
    (
        "1. Select or create a Project.  2. Create an Engagement (campaign). "
        "3. Choose its starting lifecycle phase and operating profile. "
        "4. Configure Scope and evidence. 5. Open Core Planner, choose an operation "
        "and phase, inspect prerequisites, then preview and save the plan. "
        "6. Hand off a saved plan to Tasks. 7. Start/approve the Task in Task Manager "
        "or run the Worker separately."
    ): (
        "1. Выберите или создайте проект. 2. Создайте кампанию (Engagement). "
        "3. Выберите начальный этап и профиль работы. 4. Настройте Scope и доказательства. "
        "5. В Планировщике выберите операцию и этап, проверьте предпосылки, "
        "просмотрите и сохраните план. 6. Передайте готовый план в Задачи. "
        "7. Запустите/подтвердите задачу в Менеджере задач либо отдельно запустите Worker."
    ),
    "Starting lifecycle phase": "Начальный этап тестирования",
    (
        "This sets the campaign starting context; it does not force a fixed phase order. "
        "You can enter any supported phase."
    ): (
        "Задаёт начальный контекст кампании, но не навязывает фиксированный порядок. "
        "Можно начать с любого поддерживаемого этапа."
    ),
    "Campaign Planning": "Планирование кампании",
    "External Reconnaissance": "Внешняя разведка",
    "Enumeration": "Перечисление",
    "Vulnerability Assessment": "Оценка уязвимостей",
    "Vulnerability Research": "Исследование уязвимостей",
    "Exploit Research": "Исследование эксплойтов",
    "Exploit Poc": "Эксплуатационный PoC",
    "Initial Access": "Первичный доступ",
    "Internal Reconnaissance": "Внутренняя разведка",
    "Privilege Escalation": "Повышение привилегий",
    "Persistence Assessment": "Оценка закрепления",
    "Lateral Movement": "Горизонтальное перемещение",
    "Post Exploitation": "Постэксплуатация",
    "Cleanup Recovery": "Очистка и восстановление",
    "Reporting": "Отчётность",
    "Scope": "Область тестирования", "Assets & Evidence": "Активы и доказательства",
    "Findings": "Уязвимости", "Core Planner": "Планировщик", "Tasks": "Задачи",
    "Task Manager": "Менеджер задач", "Refresh queue": "Обновить очередь",
    "All statuses": "Все статусы", "Queue overview": "Состояние очереди",
    "Task result": "Результат задачи", "Payload": "Данные события",
    "Started": "Начата", "Finished": "Завершена", "Updated": "Обновлена",
    "Select a Task": "Выберите задачу", "Select an action": "Выберите действие",
    "Apply action": "Применить действие", "Start manually": "Запустить вручную",
    "Approve": "Одобрить", "Cancel": "Отменить", "Retry": "Повторить",
    "Actor": "Оператор", "Task events": "События задачи",
    "Task artifacts": "Артефакты задачи",
    "Task dependency graph": "Граф зависимостей задач",
    "Task prerequisites": "Предшествующие задачи",
    "Attach prerequisites": "Добавить зависимости",
    "Enter prerequisite Task IDs separated by commas or spaces": (
        "Введите ID предшествующих задач через запятую или пробел"
    ),
    "Ready to dispatch": "Готова к запуску",
    "Waiting for prerequisites": "Ожидает выполнения зависимостей",
    "Blocked by failed prerequisites": "Заблокирована неуспешной зависимостью",
    "No prerequisites": "Нет зависимостей",
    "No dependency edges in this Engagement.": "В этой кампании нет связей между задачами.",
    "Dependency graph unavailable": "Граф зависимостей недоступен",
    "awaiting_operator": "Ожидает оператора",
    "awaiting_approval": "Ожидает подтверждения",
    "queued": "В очереди",
    "running": "Выполняется",
    "cancellation_requested": "Запрошена отмена",
    "succeeded": "Успешно завершена",
    "failed": "Ошибка",
    "cancelled": "Отменена",
    "blocked": "Заблокирована",
    "Worker": "Исполнитель",
    "Run Worker once": "Запустить Worker один раз",
    "Worker is processing one eligible Task…": "Worker выполняет одну подходящую задачу…",
    "Worker processed one Task.": "Worker обработал одну задачу.",
    "Select a Task artifact first.": "Сначала выберите артефакт задачи.",
    "Destination path is required.": "Укажите путь сохранения.",
    "Artifact exported and SHA-256 verified.": "Артефакт экспортирован, SHA-256 проверен.",
    "Artifact export failed": "Не удалось экспортировать артефакт",
    "Artifact is unavailable in the active Engagement.": (
        "Артефакт недоступен в текущей кампании."
    ),
    "Artifact content failed integrity validation.": (
        "Проверка целостности артефакта не пройдена."
    ),
    "Select artifact to export": "Выберите артефакт для экспорта",
    "Destination path": "Путь сохранения",
    "Export artifact": "Экспортировать артефакт",
    "Worker found no eligible queued Tasks.": "Worker не нашёл подходящих задач в очереди.",
    "Worker execution failed": "Ошибка выполнения Worker",
    "Lease expires": "Аренда до",
    "Lease health": "Состояние аренды",
    "Worker lease is missing; recovery may be required.": (
        "Аренда Worker отсутствует; возможно, требуется восстановление."
    ),
    "Worker lease expired; inspect events before recovery.": (
        "Аренда Worker истекла; перед восстановлением проверьте события."
    ),
    "Worker lease is active.": "Аренда Worker активна.",
    "Heartbeat": "Последний сигнал",
    "Error": "Ошибка",
    "Input": "Входные данные",
    "Size": "Размер",
    "Engagement-scoped task queue. Dispatch remains Worker-controlled.": (
        "Очередь задач текущей кампании. Диспетчеризация остаётся под контролем Worker."
    ),
    "Select an active Engagement to view its Tasks.": (
        "Выберите активную кампанию для просмотра задач."
    ),
    "No Tasks exist in this Engagement.": "В этой кампании пока нет задач.",
    "No task events.": "Событий задачи нет.",
    "No task artifacts.": "Артефактов задачи нет.",
    "No Tasks match the selected status filter.": "Нет задач с выбранным статусом.",
    "Task is unavailable in the active Engagement.": (
        "Задача недоступна в текущей кампании."
    ),
    "Select a Task and an action.": "Выберите задачу и действие.",
    "Task actor is required.": "Необходимо указать оператора.",
    "Task action recorded.": "Действие для задачи записано.",
    "Task action rejected": "Действие отклонено",
    "Could not load Tasks": "Не удалось загрузить задачи",
    "Tools": "Инструменты", "Reports & History": "Отчёты и история",
    "Export report": "Экспортировать отчёт",
    "Export selected report to JSON path": "Путь экспорта выбранного отчёта в JSON",
    "Select a report before exporting.": "Сначала выберите отчёт для экспорта.",
    "Enter a destination path for the report export.": "Укажите путь для экспорта отчёта.",
    "Export destination already exists; choose another path.": (
        "Файл уже существует; выберите другой путь."
    ),
    "Could not export report": "Не удалось экспортировать отчёт",
    "Report exported": "Отчёт экспортирован",
    "Asset details JSON object": "JSON-объект дополнительных данных актива",
    "Relationship evidence JSON object": "JSON-объект доказательств связи",
    "Observed at (ISO-8601, optional)": "Время наблюдения (ISO-8601, необязательно)",
    "Optional scope policy JSON file": "Путь к JSON-файлу политики Scope (необязательно)",
    "Paste Docker/Kubernetes inventory JSON when the corresponding file path is empty.": (
        "Вставьте JSON инвентаризации Docker/Kubernetes, если путь к файлу не указан."
    ),
    "Source name (optional)": "Имя источника (необязательно)",
    "Filter history by cluster ID": "Фильтр истории по ID кластера",
    "History limit": "Лимит записей истории",
    "Preview full assessment": "Предпросмотр полной оценки",
    "Analyze": "Анализ",
    "Analyze scanner output": "Анализ вывода сканера",
    "Choose a local file or paste scanner output. Parsing uses the shared assessment service.": (
        "Выберите локальный файл или вставьте вывод сканера. "
        "Разбор выполняется общей службой анализа."
    ),
    "Input file path (optional when pasting)": "Путь к файлу (не нужен при вставке)",
    "Enrichment off": "Обогащение выключено",
    "Enrichment on": "Обогащение включено",
    "Save to history": "Сохранить в историю",
    "Do not save": "Не сохранять",
    "Text result": "Текстовый результат",
    "JSON result": "Результат JSON",
    "Optional JSON output path (new file only)": "Путь для JSON (только новый файл)",
    "Run analysis": "Запустить анализ",
    "Provide exactly one input source: a file path or pasted content.": (
        "Укажите ровно один источник: путь к файлу или вставленный текст."
    ),
    "Output file already exists; choose another path.": (
        "Файл уже существует; выберите другой путь."
    ),
    "Analysis failed": "Ошибка анализа",
    "Settings": "Настройки", "Workspace preferences": "Настройки рабочего пространства",
    "Container & Kubernetes": "Контейнеры и Kubernetes",
    "Operator Dashboard": "Панель оператора",
    "Dashboard": "Обзор", "Projects": "Проекты", "Project": "Проект",
    "Engagements": "Кампании", "Status": "Статус", "active": "Активен",
    "archived": "В архиве", "closed": "Закрыта", "black_box": "Чёрный ящик",
    "gray_box": "Серый ящик", "white_box": "Белый ящик", "hybrid": "Комбинированный",
    "manual": "Ручной", "assisted": "С поддержкой", "automated": "Автоматический",
    "scoped": "В рамках Scope", "unscoped": "Без Scope", "passive": "Пассивный",
    "low_impact": "Низкое воздействие", "intrusive": "Инвазивное",
    "Project could not be selected: ": "Не удалось выбрать проект: ",
    "Engagement could not be selected: ": "Не удалось выбрать кампанию: ",
    "Project could not be created or selected: ": "Не удалось создать или выбрать проект: ",
    "Engagement could not be created or selected: ": "Не удалось создать или выбрать кампанию: ",
    "Project could not be archived: ": "Не удалось архивировать проект: ",
    "Engagement could not be closed: ": "Не удалось закрыть кампанию: ",
    "Could not restore workspace context: ": "Не удалось восстановить контекст: ",
    "Language preference could not be saved: ": "Не удалось сохранить язык интерфейса: ",
    "Select a Project before selecting an Engagement.": "Сначала выберите проект.",
    "Archived project: ": "Проект архивирован: ",
    "Project archived, but the saved workspace context could not be cleared: ":
        "Проект архивирован, но не удалось очистить сохранённый контекст: ",
    "APTT Operator Workspace": "Рабочее пространство APTT",
    "Assessment operations": "Операции тестирования безопасности",
    "Stage activity · shared Engagement context": "Активность этапа · общий контекст оценки",
    (
        "No active assessment context. Open this stage to prepare one; "
        "existing records will then appear here."
    ): (
        "Нет активного контекста оценки. Откройте этап, чтобы подготовить его; "
        "здесь появятся существующие записи."
    ),
    "Could not load stage activity": "Не удалось загрузить активность этапа",
    "Stage plans": "Планы этапа",
    "Evidence records": "Записи доказательств",
    "Latest plan": "Последний план",
    "Unresolved prerequisites": "Невыполненные предпосылки",
    "Task queue": "Очередь задач",
    "Active project": "Активный проект", "Active engagement": "Активная кампания",
    "Selected project": "Выбран проект", "Selected engagement": "Выбрана кампания",
    "Created and selected project": "Проект создан и выбран",
    "Created and selected engagement": "Кампания создана и выбрана",
    "Closed engagement": "Кампания закрыта",
    "Description": "Описание", "Engagement": "Кампания", "Objective": "Цель",
    "＋ New project": "＋ Новый проект", "Archive active project": "Архивировать проект",
    "Create project": "Создать проект",
    "＋ New engagement": "＋ Новая кампания",
    "Close active engagement": "Закрыть кампанию", "Create engagement": "Создать кампанию",
    "Project name": "Название проекта", "Description (optional)": "Описание (необязательно)",
    "Engagement name": "Название кампании", "Objective (optional)": "Цель (необязательно)",
    "Assessment profile": "Профиль тестирования", "Operating mode": "Режим работы",
    "Scope mode": "Режим Scope", "Execution impact": "Уровень воздействия",
    "Black box": "Чёрный ящик", "Gray box": "Серый ящик",
    "White box": "Белый ящик", "Hybrid": "Комбинированный",
    "Manual": "Ручной", "Assisted": "С поддержкой", "Automated": "Автоматический",
    "Scoped": "В рамках Scope", "Unscoped": "Без Scope",
    "Passive": "Пассивный", "Low impact": "Низкое воздействие",
    "Active": "Активный", "Intrusive": "Инвазивное",
    "Loading workspace…": "Загрузка рабочего пространства…",
    "Welcome to APTT. Select a workspace section from the sidebar.": (
        "Добро пожаловать в APTT. Выберите раздел в боковом меню."
    ),
    "Select a project row to make it the active workspace.": (
        "Выберите проект в таблице, чтобы открыть его рабочее пространство."
    ),
    "Select an engagement to activate it. A Project must be active.": (
        "Выберите кампанию. Для этого сначала должен быть активен проект."
    ),
    "Select a Project before managing its Engagements.": (
        "Сначала выберите проект для управления кампаниями."
    ),
    "Select an engagement row to view its configuration.": (
        "Выберите кампанию в таблице, чтобы увидеть её параметры."
    ),
    "Choose a section to continue your assessment.": (
        "Выберите раздел, чтобы продолжить тестирование."
    ),
    "Workspace language": "Язык интерфейса",
    "Choose the language used by the interactive workspace.": (
        "Выберите язык интерактивного рабочего пространства."
    ),
    "English": "Английский", "Russian": "Русский",
    "No description": "Описание отсутствует", "No project selected": "Проект не выбран",
    "No engagement selected": "Кампания не выбрана", "None": "Нет",
    "Project name is required.": "Укажите название проекта.",
    "Select an active Project before editing it.": "Выберите активный проект для редактирования.",
    "Select an active Engagement before editing it.": (
        "Выберите активную кампанию для редактирования."
    ),
    "Only active engagements can be edited.": "Редактировать можно только активные кампании.",
    "Project could not be updated: ": "Не удалось обновить проект: ",
    "Engagement could not be updated: ": "Не удалось обновить кампанию: ",
    "Edit active project": "Редактировать проект",
    "Save project": "Сохранить проект",
    "Project updated": "Проект обновлён",
    "Edit active engagement": "Редактировать кампанию",
    "Save engagement": "Сохранить кампанию",
    "Engagement updated": "Кампания обновлена",
    "Engagement name is required.": "Укажите название кампании.",
    "Select a Project before creating an Engagement.": "Сначала выберите проект.",
    "An Engagement can only be created in an active Project.": (
        "Кампанию можно создать только в активном проекте."
    ),
    "Select a Project before archiving it.": "Сначала выберите проект для архивации.",
    "Select an active Engagement before closing it.": "Сначала выберите активную кампанию.",
    "Active workspace": "Рабочее пространство",
    "Recommendations": "Рекомендации", "Save scope policy": "Сохранить политику Scope",
    "Evaluate target": "Проверить цель", "Inclusion kind": "Тип включения",
    "Inclusion value": "Значение включения",
        "Exclusion value (optional)": "Исключение (необязательно)",
    "Permitted actions (comma-separated)": "Разрешённые действия (через запятую)",
    "Change reason": "Причина изменения", "Valid from (ISO-8601)": "Действует с (ISO-8601)",
    "Valid until (ISO-8601)": "Действует до (ISO-8601)", "Target": "Цель",
    "Action": "Действие", "Current Scope policy": "Текущая политика Scope",
    "Scope policy history": "История политик Scope", "Scope decisions": "Решения Scope",
    "No active Engagement": "Нет активной кампании",
    "Select an active Engagement to manage campaign data.": (
        "Выберите активную кампанию для управления данными."
    ),

    "Scope policy saved": "Политика Scope сохранена",
        "Scope decision recorded": "Решение Scope записано",
    "Asset type": "Тип актива", "Asset value": "Значение актива",
        "Display name (optional)": "Отображаемое имя (необязательно)",
    "Evidence source": "Источник доказательства", "Confidence": "Достоверность",
    "Add asset observation": "Добавить наблюдение актива", "Assets": "Активы",
    "Evidence observations": "Наблюдения и доказательства",
        "Select an asset to inspect its evidence provenance.": (
            "Выберите актив, чтобы просмотреть происхождение доказательств."
        ),

    "No asset selected": "Актив не выбран",
    "Asset observation saved": "Наблюдение актива сохранено",
    "Asset relationships": "Связи активов",
    "Add asset relationship": "Добавить связь активов",
    "From": "От", "Relationship": "Связь", "To": "К",
    "High": "Высокая", "Medium": "Средняя",
    "Low": "Низкая", "Unverified": "Не проверено", "unverified": "Не проверено",
    "Ip Address": "IP-адрес", "Hostname": "Имя узла", "Domain": "Домен",
    "Network": "Сеть", "Url": "URL", "Application": "Приложение",
    "Cloud Resource": "Облачный ресурс", "Device": "Устройство",
    "Software Component": "Программный компонент",
    "Container Instance": "Экземпляр контейнера", "Container Image": "Образ контейнера",
    "Oci Image": "Образ OCI", "Sbom Document": "Документ SBOM",
    "K8S Cluster": "Кластер Kubernetes", "K8S Node": "Узел Kubernetes",
    "K8S Namespace": "Пространство имён Kubernetes", "K8S Workload": "Нагрузка Kubernetes",
    "K8S Pod": "Pod Kubernetes", "K8S Service": "Сервис Kubernetes",
    "Passive Collection": "Пассивный сбор",
    "Low Impact Discovery": "Обнаружение с низким воздействием",
    "Active Scanning": "Активное сканирование",
    "Authenticated Checks": "Проверки с аутентификацией",
    "Diagnostic Validation": "Диагностическая проверка",
    "Exploit Execution": "Выполнение эксплойта",
    "Post Access Research": "Исследование после получения доступа",
    "Persistence Validation": "Проверка закрепления",
    "Lateral Movement Validation": "Проверка горизонтального перемещения",
    "Cleanup": "Очистка",
    "Contains Component": "Содержит компонент", "Runs Component": "Запускает компонент",
    "Serves Application": "Обслуживает приложение", "Hosts Service": "Размещает службу",
    "Depends On": "Зависит от", "Runs Image": "Запускает образ",
    "Runs On Host": "Работает на узле", "Has Manifest": "Содержит манифест",
    "Describes Image": "Описывает образ", "Contains Node": "Содержит узел",
    "Contains Namespace": "Содержит пространство имён", "Contains Resource": "Содержит ресурс",
    "Owns Workload": "Владеет нагрузкой", "Manages Pod": "Управляет Pod",
    "Schedules Pod": "Назначает Pod", "Selects Pod": "Выбирает Pod",
    "Routes To Pod": "Маршрутизирует к Pod",
    
    "Target asset": "Целевой актив",
    "Relationship type": "Тип связи",
    "Relationship source": "Источник связи",
    "Relationship evidence reference": "Ссылка на доказательство связи",
    "Save relationship": "Сохранить связь",
    "Asset relationship saved": "Связь активов сохранена",
    "Select an asset before adding a relationship.": "Выберите актив перед добавлением связи.",
    "Select a different target asset.": "Выберите другой целевой актив.",
    "Relationship evidence reference is required.": "Укажите ссылку на доказательство связи.",
    "Asset relationship could not be saved: ": "Не удалось сохранить связь активов: ",

    "Finding status": "Статус уязвимости", "Update finding": "Обновить уязвимость",
    "Finding events": "История уязвимости",
        "Select a finding to inspect its lifecycle.": (
            "Выберите уязвимость, чтобы просмотреть её историю."
        ),

    "Recommendation status": "Статус рекомендации",
    "Update recommendation": "Обновить рекомендацию",

    "Select a recommendation to update its lifecycle.": (
        "Выберите рекомендацию для изменения её статуса."
    ),

    "No campaign selected": "Кампания не выбрана",
    "Severity": "Критичность", "Host": "Узел", "Occurrences": "Повторы",
    "Source": "Источник", "Observed": "Наблюдалось",
    "Finding updated": "Статус уязвимости обновлён",
        "Recommendation updated": "Статус рекомендации обновлён",
    "Policy version": "Версия политики", "Inclusions": "Включения", "Exclusions": "Исключения",
    "Permitted actions": "Разрешённые действия", "Validity": "Период действия",
    "Allowed": "Разрешено", "Denied": "Запрещено",
    "Inclusion rules separated by ;": "Правила включения через ;",
    "Exclusion rules separated by ; (optional)": "Правила исключения через ; (необязательно)",
    "Ports applied to every rule (optional, comma-separated)": (
        "Порты для всех правил (через запятую, необязательно)"
    ),

    "Protocols applied to every rule (optional, comma-separated)": (
        "Протоколы для всех правил (через запятую, необязательно)"
    ),

    "Evidence source reference (optional)": "Ссылка на источник доказательства (необязательно)",
    "Path to scanner output file": "Путь к файлу результатов сканирования",
    "new": "Новая", "confirmed": "Подтверждена", "false_positive": "Ложное срабатывание",
    "accepted": "Принята", "fixed": "Исправлена", "suggested": "Предложена",
    "executed": "Выполнена", "inconclusive": "Неоднозначный результат",
    "completed": "Завершена", "critical": "Критическая", "high": "Высокая",
    "Mode": "Режим", "explicit": "Явные правила",
    "unrestricted_targets": "Без ограничения по целям",
    (
        "Unscoped mode does not establish legal authorization "
        "or override action controls."
    ): (
        "Режим без Scope не подтверждает наличие разрешения "
        "и не отменяет ограничения действий."
    ),

    "Stealth Strategy": "Стратегия скрытности", "Lifecycle entry point": "Начальный этап кампании",
    "Report": "Отчёт", "Hosts": "Узлы", "Services": "Службы", "Components": "Компоненты",
    "Original source": "Исходный файл",
    "retained · SHA-256 verified": "сохранён · SHA-256 проверен",
    "Original source artifact is unavailable for this report.": (
        "Исходный артефакт для этого отчёта недоступен."
    ),
    "Original source integrity verification failed: ": (
        "Не удалось проверить целостность исходного файла: "
    ),
    "Vulnerabilities": "Уязвимости", "Warnings": "Предупреждения",
    "Priority": "Приоритет",
    "Reason": "Причина", "Tool": "Инструмент",
    "Tool selection": "Выбор инструмента", "Constraints": "Ограничения",
    "Missing data": "Недостающие данные", "Expected evidence": "Ожидаемые доказательства",
    "Next action": "Следующее действие",
        "integration maturity unknown": "уровень интеграции неизвестен",
    "medium": "Средняя", "low": "Низкая",
    "Scanner evidence artifacts": "Артефакты сканирования",
    (
        "Scanner imports are parsed locally; online enrichment is not run. "
        "Original scanner bytes are retained as immutable report evidence "
        "with SHA-256 integrity verification."
    ): (
        "Файлы сканирования разбираются локально без онлайн-обогащения. "
        "Исходные байты сохраняются как неизменяемые доказательства с проверкой SHA-256."
    ),
    "Edit Stealth Strategy": "Изменить стратегию скрытности",
    "Save Stealth Strategy": "Сохранить стратегию скрытности",
    "Stealth Strategy history": "История стратегии скрытности",
    "Stealth Strategy profile": "Профиль стратегии скрытности",
    "Execution approach": "Подход к выполнению",
    "Request rate per second": "Частота запросов в секунду",
    "Maximum concurrency": "Максимальная параллельность",
    "Collection depth": "Глубина сбора данных",
    "Retry budget": "Лимит повторных попыток",
    "Scheduling windows (comma-separated)": "Окна выполнения (через запятую)",
    "Are defenders informed?": "Защитники уведомлены?",
    "Expected telemetry (comma-separated)": "Ожидаемая телеметрия (через запятую)",
    "Detection objectives (comma-separated)": "Цели проверки обнаружения (через запятую)",
    "Stop conditions (comma-separated)": "Условия остановки (через запятую)",
    "Recovery plan": "План восстановления",
    "Pause between phases": "Пауза между этапами",
    "Reason for strategy change": "Причина изменения стратегии",
    "Strategy changes require a reason.": "Укажите причину изменения стратегии.",
    "Select an active Engagement before editing its strategy.": (
        "Выберите активную кампанию для изменения стратегии."
    ),

    "Stealth Strategy could not be updated: ": "Не удалось обновить стратегию скрытности: ",
    "Stealth Strategy updated to version ": "Стратегия скрытности обновлена до версии ",
    "Operation": "Операция", "Phase": "Этап", "Entry point": "Начальная точка",
    "Required operator inputs": "Обязательные входные данные",
    "Preview plan": "Предпросмотр плана", "Save plan": "Сохранить план",
    "Preview manual command": "Предпросмотр команды для ручного запуска",
    "Import operator output": "Импортировать результат оператора",
    "READ-ONLY MANUAL COMMAND": "РУЧНОЙ РЕЖИМ — ТОЛЬКО ЧТЕНИЕ",
    "Exact argv": "Точные аргументы",
    (
        "APTT will not launch this process. Run the command independently, "
        "then import its stdout and optional stderr."
    ): (
        "APTT не запускает этот процесс. Выполните команду самостоятельно, "
        "затем импортируйте stdout и stderr."
    ),
    "Manual command preview is ready; no process was started.": (
        "Команда подготовлена; процесс не запускался."
    ),
    "Manual operator import": "Импорт результата ручного запуска",
    "Provide stdout or stderr; stdout may be pasted or selected from a file.": (
        "Передайте stdout или stderr; stdout можно вставить или загрузить из файла."
    ),
    (
        "Provide stdout or stderr for manual import; otherwise choose exactly one "
        "stdout source: a file path or pasted content."
    ): (
        "Для ручного импорта передайте stdout или stderr; при наличии stdout "
        "выберите один источник: файл или вставленный текст."
    ),
    "Ready to import operator-supplied output; no tool will be launched.": (
        "Готов к импорту результата оператора; инструменты запускаться не будут."
    ),
    "Operator stderr (optional)": "stderr оператора (необязательно)",
    "Preview an operation plan before preparing a manual command.": (
        "Сначала сформируйте план операции, затем подготовьте команду."
    ),
    "This Core-only operation has no external command to execute.": (
        "Эта операция выполняется средствами Core и не требует внешней команды."
    ),
    "Manual command preview failed": "Не удалось подготовить ручную команду",
    "Enter the operation target before preparing a manual command.": (
        "Укажите цель операции перед подготовкой команды."
    ),
    "Preview a manual command first.": "Сначала подготовьте команду для ручного запуска.",
    "Saved plan history": "История сохранённых планов",
    "Refresh history": "Обновить историю", "Task handoff": "Передача в менеджер задач",
    "Create Task from saved plan": "Создать задачу из готового плана",
    "Task target": "Цель задачи", "Created by": "Кем создано",
    "Task priority": "Приоритет задачи",
    "Low priority": "Низкий", "Normal priority": "Обычный",
    "High priority": "Высокий", "Critical priority": "Критический",
    "Approval required": "Требуется подтверждение",
    "No additional approval": "Без дополнительного подтверждения",
    "Third-party unknown": "Сторонняя цель: неизвестно",
    "Third-party: yes": "Сторонняя цель: да", "Third-party: no": "Сторонняя цель: нет",
    "Select a saved plan": "Выберите сохранённый план",
    "Select an active Engagement and saved plan.": (
        "Выберите активную кампанию и сохранённый план."
    ),
    "Task target, tool and actor are required.": (
        "Укажите цель задачи, инструмент и оператора."
    ),
    "Task created; execution was not started": (
        "Задача создана; выполнение не запускалось"
    ),
    "The Worker has not been started by this action.": (
        "Эта операция не запускала Worker."
    ),
    "Plan saved": "План сохранён",
    "Assessment profile compatible": "Профиль тестирования совместим",
    "Impact profile allows action": "Профиль воздействия разрешает действие",
    "Stealth Strategy version": "Версия Stealth Strategy",
    "Verified evidence": "Проверенные доказательства",
    "Missing prerequisites": "Недостающие предпосылки",
    "Unverified claim (not accepted)": "Непроверенное утверждение (не принято)",
    "Prerequisite operation": "Операция для выполнения предпосылки",
    "Next possible operation": "Следующая возможная операция",
    "Complete the required inputs, then preview the plan.": (
        "Заполните обязательные данные и просмотрите план."
    ),
    "Select an active Engagement before planning.": (
        "Выберите активную кампанию перед планированием."
    ),
    "Choose an operation and a compatible entry point.": (
        "Выберите операцию и совместимую начальную точку."
    ),
    "Operations require an active Engagement.": (
        "Для работы с операциями нужна активная кампания."
    ),
    "Operation plan could not be built": "Не удалось построить план операции",
    "Plan details could not be loaded": "Не удалось загрузить сведения о плане",
    "Selected plan could not be loaded.": "Не удалось загрузить выбранный план.",
    "No Task results are linked to this plan.": "К этому плану не привязаны результаты задач.",
    "No artifact reviews have been recorded.": "Проверки артефактов ещё не выполнялись.",
    "Artifact review": "Проверка артефакта",
    "Select a verified Task artifact": "Выберите проверенный артефакт задачи",
    "Accept as evidence": "Принять как доказательство",
    "Reject": "Отклонить",
    "Evidence category": "Категория доказательства",
    "Reviewer": "Проверяющий", "Review rationale": "Обоснование проверки",
    "Record artifact review": "Записать результат проверки",
    "Select a saved plan and verified artifact first.": (
        "Сначала выберите сохранённый план и проверенный артефакт."
    ),
    "Reviewer and rationale are required.": "Укажите проверяющего и обоснование.",
    "Choose an allowed evidence category.": "Выберите допустимую категорию доказательства.",
    "Artifact review recorded": "Проверка артефакта записана",
    "Artifact review failed": "Не удалось проверить артефакт",
    (
        "The catalog describes declared capabilities. Presence in the catalog "
        "does not imply execution support."
    ): (
        "Каталог описывает заявленные возможности. Наличие инструмента "
        "не означает поддержку запуска."
    ),
    "Select a tool to inspect its integration and execution limits.": (
        "Выберите инструмент, чтобы просмотреть интеграцию и ограничения запуска."
    ),
    "Search": "Найти", "Search tool, ID, domain, action or platform": (
        "Поиск инструмента, ID, домена, действия или платформы"
    ),
    "Integration": "Интеграция", "Execution": "Запуск",
    "Domains": "Домены", "Platforms": "Платформы",
    "Prepare supported Nmap task": "Подготовка задачи Nmap",
    "Prepare Subfinder task": "Подготовка задачи Subfinder",
    "Subfinder domain": "Домен для Subfinder",
    "Create Subfinder Task": "Создать задачу Subfinder",
    "Nmap discovery profile": "Профиль разведки Nmap",
    "Quick TCP · 100 common ports": "Быстрый TCP · 100 распространённых портов",
    "Top TCP · 1,000 common ports": "Основные TCP · 1000 распространённых портов",
    "SYN TCP · 1,000 common ports": "SYN TCP · 1000 распространённых портов",
    "Full TCP · all 65,535 ports": "Полный TCP · все 65 535 портов",
    "OS detection · TCP fingerprint": "Определение ОС · TCP fingerprint",
    "NSE · default and safe scripts": "NSE · скрипты default и safe",
    "NSE script selector (comma-separated)": "Список NSE-скриптов (через запятую)",
    "Port selection (optional, e.g. 22,80,443 or 1-1024)": (
        "Порты (необязательно, например 22,80,443 или 1-1024)"
    ),
    "Max retries (optional, 0–10)": "Максимум повторов (необязательно, 0–10)",
    "Paranoid": "Параноидальный",
    "Sneaky": "Скрытный",
    "Polite": "Вежливый",
    "Normal": "Обычный",
    "Aggressive": "Агрессивный",
    "Insane": "Максимальная скорость",
    "Top UDP · 100 common ports": "Основные UDP · 100 распространённых портов",
    "Common UDP · selected service ports": "Распространённые UDP-службы · выбранные порты",
    "Combined TCP + UDP · top 100 each": "TCP + UDP вместе · 100 основных портов каждого протокола",
    "Target IP, CIDR or DNS hostname": "IP-адрес, CIDR или DNS-имя цели", "Operator": "Оператор",
    "Create Nmap Task": "Создать задачу Nmap",
    "Check installed adapters": "Проверить установленные адаптеры",
    "Adapter status has not been checked in this session.": (
        "Состояние адаптеров в этой сессии ещё не проверялось."
    ),
    "Checking implemented adapters…": "Проверка реализованных адаптеров…",
    "No executable adapters are registered.": "Исполняемые адаптеры не зарегистрированы.",
    "Adapter status check failed": "Не удалось проверить адаптеры",
    "Details": "Подробности",
    "Executable": "Исполняемый файл",
    "version supported": "версия поддерживается",
    "version unsupported": "версия не поддерживается",
    "version compatibility unknown": "совместимость версии не проверена",
    "available": "доступен", "unavailable": "недоступен",
    "Select the Nmap capability first.": "Сначала выберите возможность Nmap.",
    "Target IP and operator are required.": "Укажите IP-адрес, CIDR или DNS-имя цели и оператора.",
    "Nmap Task created": "Задача Nmap создана",
    "Nmap Task could not be created": "Не удалось создать задачу Nmap",
    "Select the Subfinder capability first.": "Сначала выберите возможность Subfinder.",
    "Domain and operator are required.": "Укажите домен и оператора.",
    "Subfinder Task created": "Задача Subfinder создана",
    "Subfinder Task could not be created": "Не удалось создать задачу Subfinder",
    "Prepare HTTPX task": "Подготовка задачи HTTPX",
    "HTTPX origin URL": "URL-адрес HTTPX",
    "Create HTTPX Task": "Создать задачу HTTPX",
    "HTTPX Task created": "Задача HTTPX создана",
    "HTTPX Task could not be created": "Не удалось создать задачу HTTPX",
    "Select the HTTPX capability first.": "Сначала выберите возможность HTTPX.",
    "Prepare dnsx task": "Подготовка задачи dnsx",
    "dnsx domain": "Домен для dnsx",
    "Create dnsx Task": "Создать задачу dnsx",
    "dnsx Task created": "Задача dnsx создана",
    "dnsx Task could not be created": "Не удалось создать задачу dnsx",
    "Prepare external reconnaissance workflow": "Подготовка внешней разведки",
    "Root domain for reconnaissance": "Корневой домен для разведки",
    "Include HTTPS probe": "Добавить HTTPS-проверку",
    "No HTTPS probe": "Без HTTPS-проверки",
    "Queue external reconnaissance": "Поставить внешнюю разведку в очередь",
    "External reconnaissance Tasks queued": "Задачи внешней разведки поставлены в очередь",
    "External reconnaissance workflow could not be queued": (
        "Не удалось поставить внешнюю разведку в очередь"
    ),

    "Select the dnsx capability first.": "Сначала выберите возможность dnsx.",
    "ready_for_analysis": "Готова к анализу",
    "needs_prerequisites": "Не хватает предпосылок",
    "incompatible_entry_point": "Несовместимая начальная точка",
    "profile_incompatible": (
        "Профиль оценки отличается от рекомендуемого для операции (не блокирует)"
    ),
    "impact_profile_blocked": "Профиль воздействия — информационная пометка, не ограничение",
    "external_reconnaissance": "Внешняя разведка",
    "vulnerability_research": "Исследование уязвимостей",
    "internal_reconnaissance": "Внутренняя разведка",
    "network_target": "Сетевая цель", "web_url": "Веб-адрес",
    "openapi_schema": "Схема OpenAPI", "graphql_schema": "Схема GraphQL",
    "source_repository": "Репозиторий исходного кода",
    "source_archive": "Архив исходного кода", "source_file": "Файл исходного кода",
    "sbom": "SBOM", "kubernetes_cluster": "Кластер Kubernetes",
    "kubernetes_inventory": "Инвентаризация Kubernetes", "audit_events": "События аудита",
    "network": "Сеть", "web_api": "Веб/API", "source": "Исходный код",
    "kubernetes": "Kubernetes", "Execution adapter": "Адаптер запуска",
    "not available": "недоступен",
    "Import formats": "Форматы импорта", "Output formats": "Форматы вывода",
    "Limitations": "Ограничения", "Actions": "Действия",
    "Catalog presence does not imply execution support.": (
        "Наличие в каталоге не означает поддержку запуска."
    ),
    "No additional notes.": "Дополнительных примечаний нет.",
    "Not declared": "Не указано",
    "Plan SHA-256": "SHA-256 плана", "Missing": "Не хватает",
    "Verified": "Проверено", "Linked Task results and artifacts:": (
        "Связанные результаты задач и артефакты:"
    ),
    "Attempt": "Попытка",
    "Attempt unknown": "Попытка неизвестна",
    "current attempt": "текущая попытка",
    "current successful attempt": "текущая успешная попытка",
    "Task must succeed before review": "для проверки задача должна завершиться успешно",
    "prior attempt": "предыдущая попытка",
    "prior attempt; not reviewable": "предыдущая попытка; проверка запрещена",
    "Source evidence": "Исходное доказательство",
    "No linked source records": "Нет связанных исходных записей",
    "Network service inventory": "Инвентаризация сетевых служб",
    "Web/API endpoint inventory": "Инвентаризация веб/API-точек",
    "Source and dependency review": "Проверка исходного кода и зависимостей",
    "Import source/SBOM inventory": "Импорт инвентаризации исходного кода/SBOM",
    "Source code security review": "Анализ безопасности исходного кода",
    "Kubernetes RBAC and audit-path review": "Проверка RBAC и аудита Kubernetes",
    "Import Kubernetes inventory": "Импорт инвентаризации Kubernetes",
    "Import Kubernetes audit events": "Импорт событий аудита Kubernetes",
    "Kubernetes workload-change review": "Проверка изменений нагрузок Kubernetes",
    "Import Kubernetes workload snapshots": "Импорт снимков нагрузок Kubernetes",
    "One explicit IP, CIDR, or hostname.": "Укажите IP, CIDR или имя узла.",
    "An explicit application URL or API base URL.": (
        "Укажите URL приложения или базовый URL API."
    ),
    "A normalized source component or SBOM inventory.": (
        "Нужна нормализованная инвентаризация компонентов или SBOM."
    ),
    "A repository, archive, or SBOM reference.": (
        "Укажите репозиторий, архив или ссылку на SBOM."
    ),
    "The exact report reference for the imported source artifact.": (
        "Укажите точную ссылку на импортированный артефакт исходного кода."
    ),
    "Normalized, provenance-bound candidate findings from static source analysis.": (
        "Кандидатные результаты статического анализа с подтверждённым происхождением."
    ),
    "An operator-supplied stable cluster identifier.": (
        "Укажите стабильный идентификатор кластера."
    ),
    "A normalized inventory for the selected cluster.": (
        "Нужна нормализованная инвентаризация выбранного кластера."
    ),
    "Role/ClusterRole and binding inventory.": (
        "Нужна инвентаризация Role/ClusterRole и привязок."
    ),
    "Audit events for the assessment window.": (
        "Нужны события аудита за период оценки."
    ),
    "A supplied manifest, export, or inventory artifact.": (
        "Укажите манифест, экспорт или файл инвентаризации."
    ),
    "The cluster identifier matching the inventory.": (
        "Идентификатор кластера должен совпадать с инвентаризацией."
    ),
    "A supplied audit-event export and capture window.": (
        "Укажите экспорт событий аудита и период сбора."
    ),
    "At least two comparable workload snapshots.": (
        "Нужны как минимум два сопоставимых снимка нагрузок."
    ),
    "Audit events covering the compared snapshots.": (
        "Нужны события аудита, охватывающие сравниваемые снимки."
    ),
    "Two or more timestamped workload snapshots.": (
        "Укажите два или более снимка нагрузок с временными метками."
    ),
    "Trusted evidence artifact (optional)": "Доверенный артефакт доказательства (необязательно)",
    "Select a persisted evidence artifact": "Выберите сохранённый артефакт доказательства",
    "Selected evidence source is invalid.": "Выбран некорректный источник доказательства.",
    "Enter the operation target before using this evidence.": (
        "Укажите цель операции перед использованием этого доказательства."
    ),
    "Enter the base URL before using this evidence.": (
        "Укажите базовый URL перед использованием этого доказательства."
    ),
    "native_adapter": "встроенный адаптер",
    "import_only": "только импорт", "guidance_only": "только инструкции",
    "command_guidance": "инструкции команд", "Yes": "Да", "No": "Нет",
    "active_scanning": "активное сканирование",
    "low_impact_discovery": "обнаружение с низким воздействием",
    "passive_collection": "пассивный сбор",
    "linux": "Linux", "windows": "Windows",
    "Timeline": "Хронология", "Knowledge Base": "База знаний",
    "Adapters": "Адаптеры", "Diagnostics": "Диагностика",
    "Help & shortcuts": "Справка и клавиши",
    "Engagement Timeline": "Хронология кампании",
    "Adapter management": "Управление адаптерами",
    "Diagnostics & Backups": "Диагностика и резервные копии",
    "Help & keyboard shortcuts": "Справка и горячие клавиши",
    "Color theme": "Цветовая тема", "Result density": "Подробность результатов",
    "Default": "Автоматически", "Dark": "Тёмная", "Light": "Светлая",
    "Detailed": "Подробно", "Compact": "Компактно",
    "Save workspace settings": "Сохранить настройки интерфейса",
    "Refresh reports": "Обновить отчёты", "Compare two reports": "Сравнить два отчёта",
    "Earlier report": "Предыдущий отчёт", "Later report": "Следующий отчёт",
    "Compare": "Сравнить", "All reports": "Все отчёты",
    "Active Engagement": "Активная кампания", "Saved reports": "Сохранённые отчёты",
    "Select a report to inspect its saved results.": "Выберите отчёт для просмотра результатов.",
    "Select an active Engagement or switch the filter to all reports.": (
        "Выберите активную кампанию или переключите фильтр на все отчёты."
    ),
    "No saved reports in this selection.": "В выбранной области нет сохранённых отчётов.",
    "Choose two different reports to compare.": "Выберите два разных отчёта для сравнения.",
    "One of the selected reports is unavailable.": "Один из выбранных отчётов недоступен.",
    "Could not load reports": "Не удалось загрузить отчёты",
    "Could not load report details": "Не удалось загрузить сведения об отчёте",
    "Could not compare reports": "Не удалось сравнить отчёты",
    "Timeline events": "События хронологии",
    "Select an active Engagement to view its timeline.": (
        "Выберите активную кампанию для просмотра хронологии."
    ),
    "Event limit (1–500)": "Лимит событий (1–500)",
    "Refresh timeline": "Обновить хронологию",
    "All event types": "Все типы событий",
    "Search timeline events": "Поиск по событиям хронологии",
    "Apply timeline filters": "Применить фильтры хронологии",
    "Showing": "Показано",
    "of": "из",
    "Select an event to inspect its provenance.": "Выберите событие для просмотра подробностей.",
    "Could not load timeline": "Не удалось загрузить хронологию",
    "Could not load timeline event": "Не удалось загрузить событие хронологии",
    "Offline reference library. Reading articles does not change assessment state.": (
        "Локальная библиотека справки. Чтение статей не меняет состояние оценки."
    ),
    "Search articles": "Поиск статей", "All categories": "Все категории",
    "Validate Knowledge Base": "Проверить базу знаний",
    "Offline articles": "Локальные статьи", "Categories": "Категории",
    "Knowledge Base unavailable": "База знаний недоступна",
    "Could not open KB article": "Не удалось открыть статью базы знаний",
    "Source provenance": "Источники и происхождение",
    "No source records are declared.": "Источники не указаны.",
    "Validation passed": "Проверка пройдена", "articles checked": "статей проверено",
    "Validation issues": "Проблемы проверки",
    "Registered capabilities": "Зарегистрированные возможности",
    "Execution adapters": "Исполняемые адаптеры",
    "Refresh adapters": "Обновить адаптеры",
    "This inventory reports registered capabilities; it does not enable or execute tools. "
    "Only explicitly implemented adapters are executable.": (
        "Этот список показывает зарегистрированные возможности, но не включает и не запускает "
        "инструменты. Выполнять задачи могут только явно реализованные адаптеры."
    ),
    "Read-only environment checks. Credential values are never displayed.": (
        "Проверки окружения только для чтения. Значения учётных данных не отображаются."
    ),
    "Run diagnostics": "Запустить диагностику",
    "Environment checks": "Проверки окружения", "Errors": "Ошибки",
    "Database configuration": "Настройка базы данных",
    "Database connectivity": "Подключение к базе данных", "Tool registry": "Реестр инструментов",
    "Database backup": "Резервная копия базы данных",
    "Destination .dump file path": "Путь к файлу резервной копии .dump",
    "Type BACKUP to confirm": "Введите BACKUP для подтверждения",
    "Create PostgreSQL backup": "Создать резервную копию PostgreSQL",
    "Verify backup": "Проверить резервную копию",
    "Backup archive verified": "Архив резервной копии проверен",
    "Backup verification failed": "Ошибка проверки резервной копии",
    "Backup archive verification completed.": "Проверка архива резервной копии завершена.",
    "Choose a backup file to verify.": "Выберите файл резервной копии для проверки.",
    "Backup created": "Резервная копия создана", "Backup failed": "Ошибка резервного копирования",
    "Type BACKUP to confirm database backup creation.": (
        "Введите BACKUP для подтверждения создания резервной копии."
    ),
    "Choose a destination path for the backup.": "Укажите путь для резервной копии.",
    "Database backup completed.": "Резервное копирование базы данных завершено.",
    "Workspace settings saved.": "Настройки интерфейса сохранены.",
    "Settings could not be saved": "Не удалось сохранить настройки",
    "Preferences are local to this workstation; secrets are not stored here.": (
        "Настройки хранятся локально; секреты здесь не сохраняются."
    ),
    (
        "Navigation: arrows and Enter activate controls; Tab moves focus; Escape closes "
        "an open selector. Shortcuts: D dashboard · G assessment stages · P projects · "
        "E engagements · K container/Kubernetes · S settings · O planner · T tools · "
        "R reports · L timeline · B knowledge base · A adapters · X diagnostics · "
        "H help · Q quit. Other workspaces (Scope, Assets & Evidence, Findings, Tasks, "
        "PoC, Analyze) are available from the sidebar. Press H to open this Help panel."
    ): (
        "Навигация: стрелки и Enter активируют элементы; Tab перемещает фокус; Escape "
        "закрывает раскрытый список. Клавиши: D обзор · G этапы оценки · P проекты · "
        "E кампании · K контейнеры/Kubernetes · S настройки · O планировщик · "
        "T инструменты · R отчёты · L хронология · B база знаний · A адаптеры · "
        "X диагностика · H справка · Q выход. Остальные рабочие области (Scope, "
        "активы и доказательства, уязвимости, задачи, PoC и анализ) доступны через "
        "боковую панель. Нажмите H, чтобы открыть эту справку."
    ),
    "Not found on PATH": "Не найден в PATH",
    "No execution adapter": "Адаптер запуска не реализован",
    "Assessment stages": "Этапы оценки",
    "Open stage workspace": "Открыть рабочую область этапа",
    "Open selected operation in Core Planner": "Открыть выбранную операцию в планировщике",
    (
        "Choose one of the twelve assessment areas. Entry is independent: start "
        "wherever the required context and evidence exist."
    ): (
        "Выберите одну из двенадцати областей оценки. Начинать можно с любого этапа, "
        "если есть необходимые контекст и доказательства."
    ),
    "Stage": "Этап",
    "Campaign progress": "Прогресс кампании",
    "Start stage": "Начать этап",
    "Complete stage": "Завершить этап",
    "Skip stage": "Пропустить этап",
    "Transition reason (optional; saved to campaign history)": (
        "Причина перехода (необязательно; сохраняется в истории кампании)"
    ),
    "Stage progress updated": "Прогресс этапа обновлён",
    "Stage progress could not be updated": "Не удалось обновить прогресс этапа",
    "Visit count": "Количество посещений",
    "Stage transition history": "История переходов этапа",
    "Available operations": "Доступные операции",
    "Entry points": "Точки входа",
    "Required inputs": "Обязательные входные данные",
    "Required evidence": "Необходимые доказательства",
    "Assessment profiles": "Профили оценки",
    "Action category": "Категория действия",
    "Produces evidence": "Результаты-доказательства",
    "authenticated_checks": "Аутентифицированные проверки",
    "diagnostic_validation": "Диагностическая проверка",
    "exploit_execution": "Выполнение эксплойта",
    "post_access_research": "Исследование после доступа",
    "persistence_validation": "Проверка закрепления",
    "lateral_movement_validation": "Проверка горизонтального перемещения",
    "cleanup": "Очистка",
    (
        "Select a stage to inspect its workflow, current implementation boundary, and "
        "available Core operations."
    ): (
        "Выберите этап, чтобы посмотреть его процесс, текущую степень реализации "
        "и доступные операции Core."
    ),
    (
        "No registered Core operations for this stage yet. The stage remains "
        "selectable, but its dedicated workflow is not implemented."
    ): (
        "Для этого этапа пока нет зарегистрированных операций Core. Этап доступен "
        "для выбора, но отдельный рабочий процесс ещё не реализован."
    ),
    (
        "Open the stage's related workspace. Existing capabilities remain subject to "
        "the active Engagement and its policies."
    ): (
        "Откройте связанную рабочую область. Доступные функции по-прежнему учитывают "
        "активную кампанию и её политики."
    ),
    "Generate diagnostic PoC": "Сгенерировать диагностический PoC",
    "Run selected PoC revision": "Запустить выбранную ревизию PoC",
    "Execution mode": "Режим выполнения",
    "Run on this operator host": "Запустить на машине оператора",
    "Queue in APTT Worker": "Поставить в очередь APTT Worker",
    "PoC execution queued": "Выполнение PoC поставлено в очередь",
    "Runtime command (optional)": "Команда интерпретатора (необязательно)",
    "Runtime arguments (shell-style)": "Аргументы запуска (в формате командной строки)",
    "Working directory (optional)": "Рабочий каталог (необязательно)",
    "Timeout seconds (optional)": "Тайм-аут в секундах (необязательно)",
    "I acknowledge the execution risks.": "Я принимаю риски выполнения PoC.",
    "PoC execution completed": "Выполнение PoC завершено",

    "PoC Workbench": "Рабочая область PoC",
    "Back to Stage Hub": "Назад в Stage Hub",
    "Use selected Finding": "Использовать выбранный Finding",
    "Campaign": "Кампания",
    "Finding": "Finding",
    "Workflow": "Процесс",
    "No Finding selected": "Finding не выбран",
    "No stage selected": "Этап не выбран",
    "Edit source → save revision → validate → run → attach evidence": (
        "Редактирование исходника → сохранение ревизии → проверка → запуск → "
        "привязка доказательств"
    ),
    "PoC workbench opened with campaign context.": (
        "Рабочая область PoC открыта в контексте кампании."
    ),
    "Select a Finding in the Findings workspace first.": (
        "Сначала выберите Finding в рабочей области уязвимостей."
    ),
    "Finding context applied to PoC workbench": (
        "Контекст Finding применён в рабочей области PoC"
    ),
    "Generate diagnostics from Finding": "Сгенерировать проверки из Finding",
    "CWE-79 reflected input diagnostic": "Диагностика отражения ввода (CWE-79)",
    "CWE-693 browser security header review": "Проверка заголовков безопасности (CWE-693)",
    "CWE-614/1004 cookie attribute review": "Проверка атрибутов cookie (CWE-614/1004)",
    "CWE-942 controlled CORS origin review": "Проверка CORS Origin (CWE-942)",
    "Select an active Engagement before generating from a Finding.": (
        "Выберите активную кампанию перед генерацией PoC из Finding."
    ),
    "Enter the Finding ID to generate diagnostic PoCs.": (
        "Укажите ID Finding для генерации диагностических PoC."
    ),
    "Generated {count} diagnostic PoC(s) from Finding; no network requests "
    "or source execution performed.": (
        "Из Finding создано диагностических PoC: {count}; сетевые запросы "
        "и выполнение не производились."
    ),
    "No supported diagnostic template could be generated; review skipped reasons.": (
        "Не удалось подобрать поддерживаемый шаблон; проверьте причины пропуска."
    ),
    "Finding-based PoC generation failed": "Не удалось сгенерировать PoC из Finding",
    "Generate exploit PoC from Finding": "Сгенерировать exploit PoC из Finding",
    "Generate CWE/CVE templates from Finding": "Сгенерировать шаблоны CWE/CVE из Finding",
    "Enter the Finding ID to generate PoC templates.": (
        "Укажите ID Finding для генерации шаблонов PoC."
    ),
    "Finding number or ID (optional)": "Номер или ID Finding (необязательно)",
    "Select a Finding in the Findings workspace or enter its displayed number.": (
        "Выберите Finding в разделе Findings или укажите его отображаемый номер."
    ),
    "No Findings are available in the active Engagement.": (
        "В активном Engagement пока нет Findings."
    ),
    "The selected Finding is no longer available in this Engagement.": (
        "Выбранный Finding больше недоступен в этом Engagement."
    ),
    "Generated {count} editable CWE/CVE PoC template(s).": (
        "Сгенерировано редактируемых шаблонов PoC CWE/CVE: {count}."
    ),
    "PoC template generation failed": "Не удалось сгенерировать шаблоны PoC",

    "Enter a Finding ID to generate an exploit PoC.": (
        "Укажите ID Finding для генерации exploit PoC."
    ),
    "Editable exploit-development scaffold": "Редактируемый PoC для разработки exploit",
    "editable source": "исходный код можно менять вручную",
    "Static validation": "Статическая проверка",
    "HTTP check template": "Шаблон HTTP-проверки",
    "HTTP status": "HTTP-статус",
    "HTTP header": "HTTP-заголовок",
    "HTTP body marker": "Маркер тела HTTP-ответа",
    "Expected HTTP status": "Ожидаемый HTTP-статус",
    "Header name": "Имя заголовка",
    "Expected header value": "Ожидаемое значение заголовка",
    "Body marker": "Маркер тела ответа",
    "Timeout seconds (1-30)": "Тайм-аут в секундах (1–30)",
    "Diagnostic source generated; no network request or execution performed.": (
        "Диагностический исходный код создан; сетевые запросы и выполнение не производились."
    ),
    "Partially implemented": "Реализовано частично",
    "Not implemented": "Не реализовано",
    "Documented target": "Описано в документации",
    "PoC Engine not implemented": "PoC Engine не реализован",
    "No exploit execution adapter or confirmed Access Context workflow.": (
        "Адаптер эксплуатации и подтверждённый процесс управления контекстом доступа "
        "отсутствуют."
    ),
    (
        "Public PoC references can be researched; authoring, revision history, "
        "validation, and repair are not available yet."
    ): (
        "Можно изучать публичные ссылки на PoC; создание, версии, проверка и "
        "исправление пока недоступны."
    ),
    (
        "Use imported evidence and bounded Nmap support; broad autonomous discovery "
        "and adapters remain incomplete."
    ): (
        "Используйте импорт доказательств и ограниченный запуск Nmap; полноценная "
        "автоматическая разведка и адаптеры ещё не реализованы."
    ),
    (
        "CVE and selected advisory research are available; complete CWE-first "
        "workflows and broad coverage remain incomplete."
    ): (
        "Доступны исследования CVE и отдельных бюллетеней; полноценные CWE-first "
        "процессы и широкий охват ещё не реализованы."
    ),
    (
        "Kubernetes inventory and selected RBAC/audit analysis are available; general "
        "session-bound internal reconnaissance is incomplete."
    ): (
        "Доступны импорт Kubernetes и отдельный анализ RBAC/аудита; полноценная "
        "внутренняя разведка с привязкой к сессии ещё не реализована."
    ),
    (
        "Selected Kubernetes RBAC privilege-path analysis is available; host "
        "privilege-escalation workflows are incomplete."
    ): (
        "Доступен отдельный анализ путей повышения привилегий Kubernetes RBAC; "
        "процессы для хостов ещё не реализованы."
    ),
    (
        "Asset and evidence views are available, but a dedicated persistence "
        "assessment workflow is not implemented."
    ): (
        "Доступны представления активов и доказательств, но отдельный процесс "
        "исследования закрепления не реализован."
    ),
    (
        "Asset and evidence views are available, but session-bound post-exploitation "
        "workflows are not implemented."
    ): (
        "Доступны представления активов и доказательств, но процессы постэксплуатации "
        "с привязкой к сессии не реализованы."
    ),
    (
        "Asset and relationship views are available, but validated lateral-movement "
        "and pivot workflows are not implemented."
    ): (
        "Доступны представления активов и связей, но проверенные процессы "
        "горизонтального перемещения и pivot не реализованы."
    ),
    (
        "Task history is available; cleanup obligations, restoration execution, and "
        "verification are not implemented."
    ): (
        "Доступна история задач; обязательства по очистке, восстановление и проверка "
        "результата не реализованы."
    ),
    (
        "Engagement-linked reports and history are available; complete lifecycle "
        "coverage reporting remains in progress."
    ): (
        "Доступны отчёты и история кампании; полноценная отчётность по покрытию "
        "всего жизненного цикла ещё в разработке."
    ),
    "Select an active Engagement before opening this stage workspace.": (
        "Перед открытием этой рабочей области выберите активную кампанию."
    ),
    "Select an active Engagement before planning this stage.": (
        "Перед планированием этого этапа выберите активную кампанию."
    ),
    "Selected assessment stage": "Выбран этап оценки",
    "Engagement Setup": "Настройка кампании",
    "PoC Engineering": "Разработка PoC",
    "Privilege Escalation Research": "Исследование повышения привилегий",
    "Persistence Research": "Исследование закрепления",
    "Post-Exploitation Research": "Исследование после эксплуатации",
    "Lateral Movement & Pivot Research": "Горизонтальное перемещение и pivot",
    "Cleanup & Recovery": "Очистка и восстановление",
    (
        "Establish the Project and Engagement, objectives, assessment profile, "
        "operating mode, Scope, impact policy, and starting point."
    ): (
        "Настройте проект и кампанию, цели, профиль оценки, режим работы, Scope, "
        "политику воздействия и начальный этап."
    ),
    (
        "Collect passive and permitted active observations, import scanner results, "
        "enumerate services and endpoints, and track coverage gaps."
    ): (
        "Собирайте пассивные и разрешённые активные наблюдения, импортируйте "
        "результаты сканеров, выявляйте сервисы и конечные точки, отслеживайте пробелы покрытия."
    ),
    (
        "Correlate assets, components, versions, CVE/CWE hypotheses, advisories, "
        "applicability evidence, and confidence."
    ): (
        "Сопоставляйте активы, компоненты, версии, гипотезы CVE/CWE, бюллетени, "
        "применимость и достоверность."
    ),
    (
        "Discover and review public PoCs, author diagnostic or exploit PoCs, manage "
        "revisions, validate, repair, and retain provenance."
    ): (
        "Ищите и анализируйте публичные PoC, создавайте диагностические и "
        "эксплуатационные PoC, управляйте версиями, проверяйте и исправляйте их, "
        "сохраняя происхождение."
    ),
    (
        "Review an access hypothesis, validate prerequisites and policy, select a PoC "
        "revision, and record only evidence-backed outcomes."
    ): (
        "Проверяйте гипотезу первичного доступа, предварительные условия и политики, "
        "выбирайте версию PoC и фиксируйте только подтверждённые доказательствами результаты."
    ),
    (
        "Review internal assets, services, identities, network context, Kubernetes "
        "inventory, RBAC, and audit evidence."
    ): (
        "Исследуйте внутренние активы, сервисы, учётные записи, сетевой контекст, "
        "инвентаризацию Kubernetes, RBAC и аудит."
    ),
    (
        "Inspect identity and privilege evidence, build candidate paths, and "
        "distinguish hypotheses from verified privilege transitions."
    ): (
        "Анализируйте идентичности и привилегии, строьте возможные пути и отделяйте "
        "гипотезы от подтверждённых переходов привилегий."
    ),
    (
        "Assess persistence mechanisms, ownership, changes, defensive controls, and "
        "restoration obligations."
    ): (
        "Оценивайте механизмы закрепления, владельцев, изменения, защитные меры "
        "и обязательства по восстановлению."
    ),
    (
        "Assess effective access, reachable resources, and impact with minimal, "
        "attributable evidence collection."
    ): (
        "Оценивайте фактический доступ, доступные ресурсы и влияние, собирая "
        "минимальные доказательства с установленным происхождением."
    ),
    (
        "Analyze trust relationships, candidate paths, vantage changes, and "
        "independently verified access transitions."
    ): (
        "Анализируйте доверительные отношения, возможные пути, изменение точки "
        "наблюдения и независимо подтверждённые переходы доступа."
    ),
    (
        "Track temporary artifacts, restoration procedures, residual state, and "
        "independently verified cleanup results."
    ): (
        "Отслеживайте временные артефакты, процедуры восстановления, остаточные "
        "изменения и независимо проверенные результаты очистки."
    ),
    (
        "Produce engagement-linked reports with findings, evidence lineage, "
        "limitations, unassessed areas, and coverage gaps."
    ): (
        "Формируйте отчёты кампании с результатами, происхождением доказательств, "
        "ограничениями, непроверенными областями и пробелами покрытия."
    ),
    (
        "Persistent Project/Engagement setup and policy foundations exist; complete "
        "campaign setup coverage is still in progress."
    ): (
        "Реализованы основы проектов, кампаний и политик; полноценная настройка "
        "кампании ещё в разработке."
    ),
    "No Core operation available for this stage": "Для этого этапа пока нет операции Core",
    "Assessment lifecycle": "Жизненный цикл оценки",
    "1 · Assessment stages": "1 · Этапы оценки",
    "Choose any of the twelve stages. Start where context and evidence permit.": (
        "Выберите любой из двенадцати этапов. Начинайте там, где есть контекст и доказательства."
    ),
    "Select a stage to inspect its workflow, status, and Core operations.": (
        "Выберите этап, чтобы посмотреть его процесс, статус и операции Core."
    ),
    "No Core operation is registered for this stage; its workflow is not implemented.": (
        "Для этого этапа пока нет операции Core; отдельный рабочий процесс ещё не реализован."
    ),

    "Undo last transition": "Отменить последний переход",
    "The path draft is already empty.": "Черновик пути уже пуст.",
    "Removed last transition": "Удалён последний переход",
    "The path draft contains a disconnected transition sequence.": (
        "Черновик пути содержит разорванную последовательность переходов."
    ),
    "Validated evidence requires a succeeded in-scope Task.": (
        "Для подтверждённого доказательства нужна успешно выполненная задача в Scope."
    ),
    "Task ID (required for validation)": "ID задачи (обязателен для подтверждения)",
}
def _stage_operation_records(
    stage: dict[str, Any],
    operations: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Return every registered Core operation belonging to a Stage Hub stage."""
    from vre.core.operations import stage_phase

    phase = stage_phase(str(stage["stage_id"]))
    configured_ids = set(map(str, stage.get("operations", ())))
    return [
        item for item in operations
        if str(item.get("phase", "")) == phase
        or str(item.get("operation_id", "")) in configured_ids
    ]


_ASSESSMENT_STAGES: tuple[dict[str, Any], ...] = (
    {
        "stage_id": "engagement_setup",
        "title": "Engagement Setup",
        "summary": (
            "Establish the Project and Engagement, objectives, assessment profile, "
            "operating mode, Scope, impact policy, and starting point."
        ),
        "status": "Partially implemented",
        "note": (
            "Persistent Project/Engagement setup and policy foundations exist; "
            "complete campaign setup coverage is still in progress."
        ),
        "workspace": "engagements",
        "operations": (),
    },
    {
        "stage_id": "external_reconnaissance",
        "title": "External Reconnaissance",
        "summary": (
            "Collect passive and permitted active observations, import scanner results, "
            "enumerate services and endpoints, and track coverage gaps."
        ),
        "status": "Partially implemented",
        "note": (
            "Use imported evidence and bounded Nmap support; broad autonomous discovery "
            "and adapters remain incomplete."
        ),
        "workspace": "analyze",
        "operations": (
            "network.service_inventory",
            "network.subdomain_enumeration",
            "network.dns_resolution",
            "web.endpoint_inventory",
            "source.sbom_import",
        ),
    },
    {
        "stage_id": "vulnerability_research",
        "title": "Vulnerability Research",
        "summary": (
            "Correlate assets, components, versions, CVE/CWE hypotheses, advisories, "
            "applicability evidence, and confidence."
        ),
        "status": "Partially implemented",
        "note": (
            "CVE and selected advisory research are available; complete CWE-first "
            "workflows and broad coverage remain incomplete."
        ),
        "workspace": "findings",
        "operations": (
            "source.dependency_review", "source.code_review",
            "vulnerability.finding_review", "web.vulnerability_scan",
        ),
    },
    {
        "stage_id": "poc_engineering",
        "title": "PoC Engineering",
        "summary": (
            "Discover and review public PoCs, author diagnostic or exploit PoCs, manage "
            "revisions, validate, repair, and retain provenance."
        ),
        "status": "Partially implemented",
        "note": (
            "Local authoring, immutable revisions, provenance hashes and non-executing "
            "static validation are available; public discovery, generation and repair remain."
        ),
        "workspace": "poc",
        "operations": ("poc.engineering_review",),
    },
    {
        "stage_id": "initial_access",
        "title": "Initial Access",
        "summary": (
            "Review an access hypothesis, validate prerequisites and policy, select a "
            "PoC revision, and record only evidence-backed outcomes."
        ),
        "status": "Partially implemented",
        "note": (
            "Readiness review is available; exploit execution adapters and confirmed "
            "Access Context/session workflows remain unimplemented."
        ),
        "workspace": "tasks",
        "operations": ("access.initial_access_readiness",),
    },
    {
        "stage_id": "internal_reconnaissance",
        "title": "Internal Reconnaissance",
        "summary": (
            "Review internal assets, services, identities, network context, Kubernetes "
            "inventory, RBAC, and audit evidence."
        ),
        "status": "Partially implemented",
        "note": (
            "Kubernetes inventory and selected RBAC/audit analysis are available; "
            "general session-bound internal reconnaissance is incomplete."
        ),
        "workspace": "inventory",
        "operations": (
            "kubernetes.inventory_import",
            "kubernetes.audit_import",
            "kubernetes.rbac_path_review",
            "kubernetes.workload_snapshot_import",
            "kubernetes.workload_change_review",
            "internal.environment_review",
        ),
    },
    {
        "stage_id": "privilege_escalation_research",
        "title": "Privilege Escalation Research",
        "summary": (
            "Inspect identity and privilege evidence, build candidate paths, and "
            "distinguish hypotheses from verified privilege transitions."
        ),
        "status": "Partially implemented",
        "note": (
            "Selected Kubernetes RBAC privilege-path analysis is available; host "
            "privilege-escalation workflows are incomplete."
        ),
        "workspace": "inventory",
        "operations": (
            "kubernetes.rbac_path_review",
            "privilege_escalation.path_review",
        ),
    },
    {
        "stage_id": "persistence_research",
        "title": "Persistence Research",
        "summary": (
            "Assess persistence mechanisms, ownership, changes, defensive controls, "
            "and restoration obligations."
        ),
        "status": "Partially implemented",
        "note": (
            "Evidence-based persistence research is available; mechanism execution "
            "and restoration workflows remain unimplemented."
        ),
        "workspace": "assets",
        "operations": ("persistence.research_review",),
    },
    {
        "stage_id": "post_exploitation_research",
        "title": "Post-Exploitation Research",
        "summary": (
            "Assess effective access, reachable resources, and impact with minimal, "
            "attributable evidence collection."
        ),
        "status": "Partially implemented",
        "note": (
            "Evidence review is available; session-bound post-exploitation actions "
            "remain unimplemented."
        ),
        "workspace": "assets",
        "operations": ("post_exploitation.evidence_review",),
    },
    {
        "stage_id": "lateral_movement_pivot_research",
        "title": "Lateral Movement & Pivot Research",
        "summary": (
            "Analyze trust relationships, candidate paths, vantage changes, and "
            "independently verified access transitions."
        ),
        "status": "Partially implemented",
        "note": (
            "Candidate path research is available; validated pivot execution "
            "remains unimplemented."
        ),
        "workspace": "assets",
        "operations": ("lateral_movement.path_review",),
    },
    {
        "stage_id": "cleanup_recovery",
        "title": "Cleanup & Recovery",
        "summary": (
            "Track temporary artifacts, restoration procedures, residual state, and "
            "independently verified cleanup results."
        ),
        "status": "Partially implemented",
        "note": (
            "Recovery review is available; cleanup execution, restoration, and "
            "independent verification remain unimplemented."
        ),
        "workspace": "tasks",
        "operations": ("cleanup.recovery_review",),
    },
    {
        "stage_id": "reporting",
        "title": "Reporting",
        "summary": (
            "Produce engagement-linked reports with findings, evidence lineage, "
            "limitations, unassessed areas, and coverage gaps."
        ),
        "status": "Partially implemented",
        "note": (
            "Engagement-linked reports and history are available; complete lifecycle "
            "coverage reporting remains in progress."
        ),
        "workspace": "reports",
        "operations": ("report.evidence_synthesis",),
    },
)


class OperatorWorkspaceApp(App[None]):
    """Native terminal workspace; workflows are migrated screen by screen."""

    TITLE = "APTT Operator Workspace"
    SUB_TITLE = "Assessment operations"
    CSS = """
    Screen {
        background: #111116;
        color: #E8E3E5;
        scrollbar-size-vertical: 1;
        scrollbar-background: #101015;
        scrollbar-color: #651B2A;
        scrollbar-background-hover: #1B151A;
        scrollbar-color-hover: #A83A50;
        scrollbar-background-active: #24151B;
        scrollbar-color-active: #C65A70;
        scrollbar-corner-color: #101015;
    }
    Header {
        background: #1D1D24;
        color: #E8E3E5;
    }
    Header .header--title {
        color: #D8798A;
        text-style: bold;
    }
    Header .header--subtitle {
        color: #B0A6AA;
    }
    Footer {
        background: #1D1D24;
        color: #B0A6AA;
    }
    Footer > .footer--key {
        background: #651B2A;
        color: #FFF4F5;
        text-style: bold;
    }
    Footer > .footer--description { color: #B0A6AA; }

    #workspace { height: 1fr; }
    #sidebar {
        width: 28;
        min-width: 23;
        height: 1fr;
        background: #1D1D24;
        border: round #4A2630;
        padding: 1;
        overflow-y: auto;
        scrollbar-gutter: stable;
        scrollbar-size-vertical: 1;
        scrollbar-background: #101015;
        scrollbar-color: #651B2A;
        scrollbar-color-hover: #A83A50;
        scrollbar-color-active: #C65A70;
    }
    #sidebar > Label {
        color: #D8798A;
        text-style: bold;
        margin: 0 0 1 1;
    }
    #sidebar Button {
        width: 100%;
        min-height: 3;
        margin-bottom: 0;
        padding: 0 1;
        background: #25252E;
        color: #E8E3E5;
        border: tall #393039;
        text-align: left;
    }
    #sidebar Button:hover {
        background: #651B2A 18%;
        color: #E8E3E5;
        border: tall #7D293A;
    }
    #sidebar Button:focus {
        border: tall #A83A50;
        text-style: bold;
    }
    #sidebar Button.-primary {
        background: #651B2A;
        color: #FFF4F5;
        border: tall #A83A50;
        text-style: bold;
    }

    #main {
        width: 1fr;
        height: 1fr;
        padding: 1 2;
        overflow-y: auto;
        scrollbar-gutter: stable;
        scrollbar-size-vertical: 1;
        scrollbar-background: #101015;
        scrollbar-color: #651B2A;
        scrollbar-color-hover: #A83A50;
        scrollbar-color-active: #C65A70;
    }
    .section-title {
        color: #D8798A;
        text-style: bold;
        margin: 1 0;
        padding: 0 1;
        border-left: tall #A83A50;
        background: #651B2A 16%;
    }
    .view-panel {
        background: #1D1D24;
        border: round #4A2630;
        padding: 1 2;
        margin-bottom: 1;
    }
    .view-intro {
        color: #B0A6AA;
        background: #25252E;
        border: round #39232A;
        padding: 1;
        margin-bottom: 1;
    }
    .workflow-step {
        background: #25252E;
        border: round #5A2936;
        padding: 1;
        margin: 0 0 1 0;
    }
    .workflow-actions {
        width: 100%;
        height: auto;
        min-height: 3;
        margin: 1 0;
    }
    .workflow-actions Button {
        width: 100%;
        min-width: 0;
        max-width: 100%;
        margin-bottom: 0;
    }
    #engagement-form { height: auto; max-height: 1fr; overflow-y: auto; }
    #engagement-form .editor { height: auto; max-height: 1fr; overflow-y: auto; }
    #engagements-view DataTable { height: 7; min-height: 5; max-height: 9; }
    #engagements-view .editor Button { min-width: 14; }
    .field-label {
        color: #D8798A;
        text-style: bold;
        margin-top: 1;
    }
    #context {
        color: #E8E3E5;
        background: #25252E;
        border: round #4A2630;
        padding: 0 1;
        margin-bottom: 1;
        min-height: 3;
    }
    #workspace-notice {
        color: #E8E3E5;
        background: #7D293A 18%;
        border: round #7D293A;
        padding: 0 1;
        min-height: 3;
        margin-top: 1;
    }

    Button {
        min-height: 3;
        padding: 0 1;
        background: #25252E;
        color: #E8E3E5;
        border: round #4A2630;
    }
    Button:hover {
        background: #651B2A 16%;
        border: round #7D293A;
    }
    Button:focus {
        border: round #A83A50;
        text-style: bold;
    }
    Button:disabled {
        color: #766D72;
        background: #25252E;
        border: round #393039;
    }
    Button.-primary {
        background: #651B2A;
        color: #FFF4F5;
        border: round #A83A50;
        text-style: bold;
    }
    Button.-success {
        background: #8C3548 22%;
        color: #F0C5CC;
        border: round #8C3548;
    }
    Button.-warning {
        background: #A85A46 22%;
        color: #F0C5B9;
        border: round #A85A46;
    }
    Button.-error {
        background: #C65A70 22%;
        color: #FFE4E8;
        border: round #C65A70;
    }

    Input, Select {
        background: #25252E;
        color: #E8E3E5;
        border: round #393039;
    }
    Input:focus, Select:focus {
        border: round #A83A50;
    }
    Input:disabled, Select:disabled {
        color: #766D72;
    }
    Input.-invalid, Select.-invalid {
        border: round #C65A70;
    }

    TextArea {
        background: #25252E;
        color: #E8E3E5;
        border: round #4A2630;
        scrollbar-gutter: stable;
        scrollbar-size-vertical: 1;
        scrollbar-background: #101015;
        scrollbar-color: #651B2A;
        scrollbar-color-hover: #A83A50;
        scrollbar-color-active: #C65A70;
    }
    TextArea:focus {
        border: round #A83A50;
    }
    Select:focus {
        border: round #A83A50;
    }
    Checkbox, RadioButton {
        color: #E8E3E5;
    }
    Checkbox:focus, RadioButton:focus {
        color: #F0C5CC;
    }
    Switch {
        color: #D8798A;
    }
    Switch > .switch--slider {
        background: #4A2630;
    }
    Switch.-on > .switch--slider {
        background: #A83A50;
    }
    ScrollBar {
        background: #101015;
    }
    DataTable {
        height: auto;
        min-height: 5;
        max-height: 12;
        border: round #4A2630;
        margin-bottom: 1;
    }
    DataTable > .datatable--header {
        background: #651B2A 22%;
        color: #E8E3E5;
        text-style: bold;
    }
    DataTable > .datatable--cursor {
        background: #A83A50 26%;
        color: #E8E3E5;
        text-style: bold;
    }
    DataTable > .datatable--hover {
        background: #7D293A 14%;
    }

    #dashboard-view, #stages-view, #poc-view, #analyze-view, #projects-view, #engagements-view,
    #scope-view, #assets-view, #findings-view, #recommendations-view,
    #inventory-view, #planner-view, #tasks-view, #tools-view, #settings-view,
    #reports-view, #timeline-view, #kb-view, #diagnostics-view, #adapters-view,
    #help-view {
        height: auto;
        min-height: 1;
        background: #1D1D24;
        border: round #4A2630;
        padding: 1 2;
        margin-bottom: 1;
    }
    #planner-preview-details, #planner-task-results, #planner-review-history,
    #tools-details, #tasks-intro, #tasks-detail, #tasks-graph, #tasks-dependencies,
    #tasks-events, #tasks-artifacts,
    #reports-overview, #report-detail, #reports-compare-result,
    #timeline-detail, #kb-article, #kb-sources, #diagnostics-summary,
    #backup-summary, #adapter-detail, #help-content,
    #scope-summary, #asset-details, #asset-classification-details,
    #finding-details, #recommendation-details,
    #project-details, #engagement-details {
        background: #25252E;
        border: round #4A2630;
        padding: 1;
        margin-top: 1;
        margin-bottom: 1;
    }
    #tasks-overview {
        background: #1D1D24;
        border: round #651B2A;
        padding: 0 1;
        min-height: 3;
    }
    #tasks-result {
        background: #8C3548 14%;
        border: round #8C3548;
        padding: 1;
        min-height: 3;
    }
    #tasks-title { margin-bottom: 0; }
    #tasks-intro {
        color: #B0A6AA;
        border: round #4A2630;
        margin-bottom: 1;
    }
    #tasks-toolbar { height: auto; align: center middle; }
    #tasks-select, #tasks-action, #tasks-actor, #tasks-dependency-ids,
    #tasks-artifact-select, #tasks-artifact-path,
    #planner-input-0, #planner-input-1, #planner-input-2, #planner-input-3,
    #planner-target, #tools-search, #tools-target,
    #reports-filter, #kb-category, #kb-search, #timeline-limit, #backup-path,
    #settings-theme, #settings-output-style {
        width: 1fr;
    }
    #tasks-status-filter { width: 28; }
    #tasks-detail {
        min-height: 8;
        border: round #A83A50;
    }
    #tasks-events, #tasks-artifacts {
        min-height: 4;
        background: #25252E;
    }
    #tasks-events-title, #tasks-artifacts-title { margin-top: 1; }

    #planner-history-table, #tools-table { min-height: 8; max-height: 12; }
    #assessment-stages-table { height: 15; min-height: 10; max-height: 18; }
    #reports-table, #timeline-table, #kb-table, #diagnostics-table, #adapters-table {
        height: auto;
        min-height: 6;
        max-height: 12;
    }
    #kb-article { min-height: 12; }
    #reports-compare, #diagnostics-run, #backup-create, #backup-verify,
    #kb-validate { width: auto; }

    .editor {
        height: auto;
        max-height: 1fr;
        border: round #A83A50;
        background: #1D1D24;
        padding: 1;
        margin-top: 1;
        margin-bottom: 1;
    }
    .editor Input, .editor Select { margin-bottom: 1; }
    .editor Button { width: 1fr; }
    #scope-target, #finding-note { width: 1fr; }
    #scope-eval-action { width: 34; }
    .hidden { display: none; }
    """

    BINDINGS = [
        ("q", "quit", "Quit"),
        ("d", "show_dashboard", "Dashboard"),
        ("g", "show_stages", "Assessment stages"),
        ("p", "show_projects", "Projects"),
        ("e", "show_engagements", "Engagements"),
        ("k", "show_inventory", "Container & Kubernetes"),
        ("s", "show_settings", "Settings"),
        ("o", "show_planner", "Core Planner"),
        ("t", "show_tools", "Tools"),
        ("r", "show_reports", "Reports"),
        ("l", "show_timeline", "Timeline"),
        ("b", "show_kb", "Knowledge Base"),
        ("a", "show_adapters", "Adapters"),
        ("x", "show_diagnostics", "Diagnostics"),
        ("h", "show_help", "Help"),
    ]

    def __init__(
        self,
        *,
        context_service: Any | None = None,
        project_loader: Callable[[], Sequence[Any]] | None = None,
        project_creator: Callable[[str, str | None], Any] | None = None,
        project_status_setter: Callable[[str, str], None] | None = None,
        project_updater: Callable[[str, str, str | None], Any] | None = None,
        engagement_loader: Callable[[str], Sequence[Any]] | None = None,
        engagement_creator: Callable[..., Any] | None = None,
        engagement_updater: Callable[..., Any] | None = None,
        engagement_status_setter: Callable[[str, str], None] | None = None,
        preferences_store: Any | None = None,
        scope_policy_saver: Callable[..., Any] | None = None,
        scope_policy_loader: Callable[[str], Any] | None = None,
        scope_history_loader: Callable[[str], Sequence[Any]] | None = None,
        scope_decision_recorder: Callable[..., Any] | None = None,
        scope_decision_loader: Callable[..., Sequence[Any]] | None = None,
        asset_adder: Callable[..., Any] | None = None,
        asset_loader: Callable[[str], Sequence[Any]] | None = None,
        observation_loader: Callable[[str, str], Sequence[Any]] | None = None,
        engagement_observation_loader: Callable[[str], Sequence[Any]] | None = None,
        asset_relationship_adder: Callable[..., Any] | None = None,
        relationship_loader: Callable[..., Sequence[Any]] | None = None,
        attack_path_claim_creator: Callable[..., Any] | None = None,
        attack_path_claim_loader: Callable[..., Sequence[Any]] | None = None,
        attack_path_evaluator: Callable[[str, str], Any] | None = None,
        evidence_record_loader: Callable[..., Sequence[Any]] | None = None,
        evidence_record_adder: Callable[..., Any] | None = None,
        access_context_creator: Callable[..., Any] | None = None,
        access_context_loader: Callable[..., Sequence[Any]] | None = None,
        access_context_transition: Callable[..., Any] | None = None,
        access_context_events_loader: Callable[..., Sequence[Any]] | None = None,
        finding_loader: Callable[[str], Sequence[Any]] | None = None,
        poc_creator: Callable[..., Any] | None = None,
        poc_public_source_inspector: Callable[..., Any] | None = None,
        poc_public_source_importer: Callable[..., Any] | None = None,
        poc_public_source_searcher: Callable[..., Any] | None = None,
        poc_source_applicability_assessor: Callable[..., Any] | None = None,
        poc_loader: Callable[..., Sequence[Any]] | None = None,
        poc_getter: Callable[[str], Any] | None = None,
        poc_revision_loader: Callable[[str], Sequence[Any]] | None = None,
        poc_revision_getter: Callable[[str, int], Any] | None = None,
        poc_revision_adder: Callable[..., Any] | None = None,
        poc_validator: Callable[..., Any] | None = None,
        poc_execution_starter: Callable[..., Any] | None = None,
        poc_execution_recorder: Callable[..., Any] | None = None,
        poc_execution_attempt_loader: Callable[[str], Sequence[Any]] | None = None,
        poc_execution_events_loader: Callable[[str], Sequence[Any]] | None = None,
        finding_status_updater: Callable[..., Any] | None = None,
        finding_events_loader: Callable[[str, str], Sequence[Any]] | None = None,
        recommendation_loader: Callable[[str], Sequence[Any]] | None = None,
        recommendation_status_updater: Callable[..., Any] | None = None,
        stealth_strategy_updater: Callable[..., Any] | None = None,
        stealth_history_loader: Callable[[str], Sequence[Any]] | None = None,
        report_importer: Callable[..., Any] | None = None,
        report_analyzer: Callable[..., Any] | None = None,
        report_loader: Callable[..., Sequence[Any]] | None = None,
        report_detail_loader: Callable[[int], Any] | None = None,
        report_source_loader: Callable[[str, int], Any] | None = None,
        engagement_report_loader: Callable[..., dict[str, Any]] | None = None,
        docker_container_importer: Callable[..., Any] | None = None,
        docker_image_importer: Callable[..., Any] | None = None,
        kubernetes_importer: Callable[..., Any] | None = None,
        kubernetes_history_loader: Callable[..., Sequence[Any]] | None = None,
        kubernetes_analysis_loader: Callable[..., Any] | None = None,
        kubernetes_analysis_saver: Callable[..., Any] | None = None,
        operation_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_plan_builder: Callable[..., dict[str, Any]] | None = None,
        operation_plan_saver: Callable[..., Any] | None = None,
        operation_plan_getter: Callable[..., Any] | None = None,
        operation_plan_history_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        task_loader: Callable[..., Sequence[Any]] | None = None,
        task_events_loader: Callable[..., Sequence[Any]] | None = None,
        task_queue_overview_loader: Callable[[str], dict[str, Any]] | None = None,
        task_dependency_graph_loader: Callable[..., dict[str, Any]] | None = None,
        task_dependencies_loader: Callable[[str], Sequence[dict[str, Any]]] | None = None,
        task_dependencies_adder: Callable[..., Sequence[dict[str, Any]]] | None = None,
        stage_progress_loader: Callable[[str], Sequence[Any]] | None = None,
        stage_progress_transition: Callable[..., Any] | None = None,
        stage_progress_events_loader: Callable[..., Sequence[Any]] | None = None,
        operation_refresh_event_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_handoffs_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_evidence_resolver: Callable[..., dict[str, Any]] | None = None,
        operation_reviewed_evidence_loader: Callable[..., dict[str, Any]] | None = None,
        operation_handoff: Callable[..., Any] | None = None,
        operation_task_results_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_review_history_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        discovery_snapshot_saver: Callable[..., dict[str, Any]] | None = None,
        discovery_snapshot_history_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        discovery_snapshot_revision_loader: Callable[..., dict[str, Any] | None] | None = None,
        operation_artifact_reviewer: Callable[..., Any] | None = None,
        sbom_document_loader: Callable[..., Any] | None = None,
        tool_registry: Any | None = None,
        timeline_loader: Callable[..., Sequence[Any]] | None = None,
        knowledge_base_factory: Callable[[], Any] | None = None,
        backup_creator: Callable[[str, str], Any] | None = None,
        backup_verifier: Callable[[str], Any] | None = None,
        worker_once_runner: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__()
        self.title = TUI_WORDMARK
        self.sub_title = f"{PROJECT_NAME} · v{get_version()} · PostgreSQL"
        from vre.application.assessment import import_scan_report, import_scan_report_file
        from vre.application.context import WorkspaceContextService
        from vre.application.preferences import WorkspacePreferencesStore
        from vre.core.engagement_report import build_engagement_report
        from vre.core.evidence_resolver import resolve_core_evidence_sources
        from vre.core.operating import StealthStrategy
        from vre.core.operations import (
            build_campaign_operation_candidates,
            build_operation_plan,
            list_core_operations,
        )
        from vre.core.scope import ScopeAction, ScopeMode, ScopePolicy, ScopeRequest, ScopeRule
        from vre.core.task_handoff import handoff_core_operation_plan
        from vre.input.docker import parse_docker_inspect_json
        from vre.input.docker_image import parse_docker_image_inspect_json
        from vre.input.kubernetes import (
            correlate_kubernetes_audit_events,
            correlate_kubernetes_workload_changes,
            parse_kubernetes_audit_events_json,
            parse_kubernetes_inventory_json,
        )
        from vre.input.kubernetes_analysis import (
            KUBERNETES_ANALYZER_VERSION,
            analyze_kubernetes_assessment,
            diff_kubernetes_workload_templates,
        )
        from vre.input.kubernetes_rbac import summarize_kubernetes_privilege_analysis
        from vre.poc_engine import (
            add_poc_revision,
            create_poc,
            get_poc,
            get_poc_revision,
            list_poc_execution_attempts,
            list_poc_execution_events,
            list_poc_revisions,
            list_pocs,
            record_poc_execution_result,
            start_poc_execution_attempt,
            validate_poc,
        )
        from vre.poc_sources import (
            assess_poc_source_applicability,
            import_reviewed_public_poc_source,
            inspect_public_poc_source,
            search_public_poc_repositories,
        )
        from vre.storage import (
            add_asset_observation,
            add_asset_relationship,
            add_task_dependencies,
            append_evidence_record,
            count_engagement_attack_path_claims,
            count_engagement_reports,
            create_access_context,
            create_attack_path_claim,
            create_engagement,
            create_project,
            evaluate_engagement_attack_path,
            get_campaign_discovery_snapshot_by_revision,
            get_core_operation_plan,
            get_engagement,
            get_engagement_attack_graph_projection,
            get_engagement_findings,
            get_engagement_recommendations,
            get_engagement_report_source,
            get_engagement_sbom_document,
            get_engagement_task_dependency_graph,
            get_engagement_timeline,
            get_kubernetes_assessment_analysis,
            get_report,
            get_scope_policy,
            get_task,
            get_task_artifact,
            get_task_queue_overview,
            import_docker_image_inventory,
            import_docker_inventory,
            import_kubernetes_inventory,
            list_access_context_events,
            list_access_contexts,
            list_all_engagement_core_operation_handoffs,
            list_all_engagement_core_operation_refreshes,
            list_asset_observations,
            list_asset_relationships,
            list_assets,
            list_campaign_discovery_snapshots,
            list_core_operation_plans,
            list_core_operation_task_results,
            list_core_task_artifact_reviews,
            list_engagement_asset_observations,
            list_engagement_attack_path_claims,
            list_engagement_evidence_records,
            list_engagement_stage_events,
            list_engagement_stage_progress,
            list_engagement_stealth_strategy_events,
            list_engagements,
            list_finding_events,
            list_kubernetes_assessment_analyses,
            list_projects,
            list_reports,
            list_scope_decisions,
            list_scope_policy_history,
            list_task_artifacts,
            list_task_dependencies,
            list_task_events,
            list_tasks,
            record_scope_decision,
            resolve_core_task_artifact_evidence,
            review_core_task_artifact,
            save_campaign_discovery_snapshot,
            save_core_operation_plan,
            save_kubernetes_assessment_analysis,
            save_scope_policy,
            set_engagement_status,
            set_project_status,
            transition_access_context,
            transition_engagement_stage,
            transition_task_record,
            update_engagement,
            update_engagement_stealth_strategy,
            update_finding_status,
            update_project,
            update_recommendation_status,
        )
        from vre.tools.integrations import create_default_adapter_registry
        from vre.tools.registry import create_default_tool_registry

        self.context_service = context_service or WorkspaceContextService()
        if preferences_store is None:
            preferences_store = WorkspacePreferencesStore()
        self.preferences_store = preferences_store
        self.scope_policy_saver = scope_policy_saver or save_scope_policy
        self.scope_policy_loader = scope_policy_loader or get_scope_policy
        self.scope_history_loader = scope_history_loader or list_scope_policy_history
        self.scope_decision_recorder = scope_decision_recorder or record_scope_decision
        self.scope_decision_loader = scope_decision_loader or list_scope_decisions
        self.asset_adder = asset_adder or add_asset_observation
        self.asset_loader = asset_loader or list_assets
        self.observation_loader = observation_loader or list_asset_observations
        self.engagement_observation_loader = (
            engagement_observation_loader or list_engagement_asset_observations
        )
        self.asset_relationship_adder = asset_relationship_adder or add_asset_relationship
        self.relationship_loader = relationship_loader or list_asset_relationships
        self.attack_path_claim_creator = attack_path_claim_creator or create_attack_path_claim
        self.attack_path_claim_loader = (
            attack_path_claim_loader or list_engagement_attack_path_claims
        )
        self.attack_path_evaluator = attack_path_evaluator or evaluate_engagement_attack_path
        def load_evidence_history(engagement_id: str) -> Sequence[Any]:
            return list_engagement_evidence_records(engagement_id, limit=None)

        self.evidence_record_loader = evidence_record_loader or load_evidence_history
        self.evidence_record_adder = evidence_record_adder or append_evidence_record
        self.access_context_creator = access_context_creator or create_access_context
        self.access_context_loader = access_context_loader or list_access_contexts
        self.access_context_transition = access_context_transition or transition_access_context
        self.access_context_events_loader = (
            access_context_events_loader or list_access_context_events
        )
        self.selected_access_context_id: str | None = None
        self._post_access_operation_candidates_by_id: dict[str, dict[str, object]] = {}
        self._attack_graph_projection = None
        self._attack_graph_edges_by_id: dict[str, Any] = {}
        self._attack_graph_paths_by_id: dict[str, Any] = {}
        self._attack_graph_evidence_by_id: dict[str, Any] = {}
        self._campaign_discovery_snapshot: dict[str, Any] | None = None
        self._campaign_discovery_snapshot_record: dict[str, Any] | None = None
        self._campaign_discovery_actions_by_id: dict[str, dict[str, Any]] = {}
        self.selected_campaign_discovery_action_id: str | None = None
        self._attack_path_relationships_by_id: dict[str, Any] = {}
        self._attack_path_assets_by_id: dict[str, Any] = {}
        self._attack_path_draft_relationships: list[Any] = []
        self.selected_attack_path_claim_id: str | None = None
        self.poc_creator = poc_creator or create_poc
        self.poc_public_source_inspector = (
            poc_public_source_inspector or inspect_public_poc_source
        )
        self.poc_public_source_importer = (
            poc_public_source_importer or import_reviewed_public_poc_source
        )
        self.poc_public_source_searcher = (
            poc_public_source_searcher or search_public_poc_repositories
        )
        self._reviewed_source_sha256: str | None = None
        self._reviewed_license_spdx_id: str | None = None
        self.poc_source_applicability_assessor = (
            poc_source_applicability_assessor or assess_poc_source_applicability
        )
        self.poc_loader = poc_loader or list_pocs
        self.poc_getter = poc_getter or get_poc
        self.poc_revision_loader = poc_revision_loader or list_poc_revisions
        self.poc_revision_getter = poc_revision_getter or get_poc_revision
        self.poc_revision_adder = poc_revision_adder or add_poc_revision
        self.poc_validator = poc_validator or validate_poc
        self.poc_execution_starter = poc_execution_starter or start_poc_execution_attempt
        self.poc_execution_recorder = poc_execution_recorder or record_poc_execution_result
        self.poc_execution_attempt_loader = (
            poc_execution_attempt_loader or list_poc_execution_attempts
        )
        self.poc_execution_events_loader = (
            poc_execution_events_loader or list_poc_execution_events
        )
        self.selected_poc_execution_attempt_id: str | None = None
        self.selected_poc_id: str | None = None
        self.selected_poc_revision_number: int | None = None
        self._poc_context_preview: dict[str, Any] | None = None
        self.finding_loader = finding_loader or get_engagement_findings
        self.finding_status_updater = finding_status_updater or update_finding_status
        self.finding_events_loader = finding_events_loader or list_finding_events
        self.recommendation_loader = recommendation_loader or get_engagement_recommendations
        self.recommendation_status_updater = (
            recommendation_status_updater or update_recommendation_status
        )
        self.stealth_strategy_updater = (
            stealth_strategy_updater or update_engagement_stealth_strategy
        )
        self.stealth_history_loader = (
            stealth_history_loader or list_engagement_stealth_strategy_events
        )
        self._stealth_strategy_type = StealthStrategy
        self.report_importer = report_importer or import_scan_report_file
        self.report_analyzer = report_analyzer or import_scan_report
        self.report_loader = report_loader or list_reports
        self.report_detail_loader = report_detail_loader or get_report
        self.report_source_loader = report_source_loader or get_engagement_report_source

        def load_engagement_report(
            engagement_id: str, *, graph_limit: int = 1000
        ) -> dict[str, Any]:
            engagement = get_engagement(engagement_id)
            if engagement is None:
                raise ValueError("Engagement does not exist.")
            scan_reports = [
                report
                for item in list_reports(200, engagement_id)
                if (report := get_report(int(item["id"]))) is not None
            ]
            return build_engagement_report(
                engagement,
                scan_reports=scan_reports,
                findings=get_engagement_findings(engagement_id),
                recommendations=get_engagement_recommendations(engagement_id),
                graph=get_engagement_attack_graph_projection(
                    engagement_id, limit=graph_limit
                ),
                finding_evidence=list_engagement_evidence_records(
                    engagement_id, subject_kind="finding", limit=None
                ),
                source_totals={
                    "scan_reports": count_engagement_reports(engagement_id),
                    "path_claims": count_engagement_attack_path_claims(engagement_id),
                },
            )

        self.engagement_report_loader = engagement_report_loader or load_engagement_report
        self._engagement_report_payload: dict[str, Any] | None = None
        self.sbom_document_loader = (
            sbom_document_loader or get_engagement_sbom_document
        )
        self.docker_container_importer = docker_container_importer or import_docker_inventory
        self.docker_image_importer = docker_image_importer or import_docker_image_inventory
        self.kubernetes_importer = kubernetes_importer or import_kubernetes_inventory
        self.kubernetes_history_loader = (
            kubernetes_history_loader or list_kubernetes_assessment_analyses
        )
        self.kubernetes_analysis_loader = (
            kubernetes_analysis_loader or get_kubernetes_assessment_analysis
        )
        self.kubernetes_analysis_saver = (
            kubernetes_analysis_saver or save_kubernetes_assessment_analysis
        )
        self.operation_loader = operation_loader or list_core_operations
        self.operation_plan_builder = operation_plan_builder or build_operation_plan
        self.campaign_operation_refresh_builder = build_campaign_operation_candidates
        self.operation_plan_saver = operation_plan_saver or save_core_operation_plan
        self.discovery_snapshot_saver = (
            discovery_snapshot_saver or save_campaign_discovery_snapshot
        )
        self.discovery_snapshot_history_loader = (
            discovery_snapshot_history_loader or list_campaign_discovery_snapshots
        )
        self.discovery_snapshot_revision_loader = (
            discovery_snapshot_revision_loader or get_campaign_discovery_snapshot_by_revision
        )
        self.operation_plan_getter = operation_plan_getter or get_core_operation_plan
        self.operation_plan_history_loader = (
            operation_plan_history_loader or list_core_operation_plans
        )
        self.operation_evidence_resolver = (
            operation_evidence_resolver or resolve_core_evidence_sources
        )
        self.operation_reviewed_evidence_loader = (
            operation_reviewed_evidence_loader or resolve_core_task_artifact_evidence
        )
        self.operation_handoff = operation_handoff or handoff_core_operation_plan
        self.operation_task_results_loader = (
            operation_task_results_loader or list_core_operation_task_results
        )
        self.operation_review_history_loader = (
            operation_review_history_loader or list_core_task_artifact_reviews
        )
        self.operation_artifact_reviewer = (
            operation_artifact_reviewer or review_core_task_artifact
        )
        self.tool_registry = tool_registry or create_default_tool_registry()
        self.tool_adapter_registry = create_default_adapter_registry()
        self.timeline_loader = timeline_loader or get_engagement_timeline
        from vre.knowledge_base import KnowledgeBase
        self.knowledge_base_factory = knowledge_base_factory or KnowledgeBase
        self._knowledge_base: Any | None = None
        self._kb_category_options: tuple[tuple[str, str], ...] | None = None
        from vre.application.backup import create_postgres_backup, verify_postgres_backup
        from vre.config import settings
        self.backup_creator = backup_creator or create_postgres_backup
        self.backup_verifier = backup_verifier or verify_postgres_backup
        self.database_url = settings.database_url
        self.selected_report_id: int | None = None
        self.selected_timeline_event_id: str | None = None
        self.task_loader = task_loader or list_tasks
        self.task_events_loader = task_events_loader or list_task_events
        self.task_queue_overview_loader = task_queue_overview_loader or get_task_queue_overview
        self.task_dependency_graph_loader = (
            task_dependency_graph_loader or get_engagement_task_dependency_graph
        )
        self.task_dependencies_loader = task_dependencies_loader or list_task_dependencies
        self.task_dependencies_adder = task_dependencies_adder or add_task_dependencies
        self.stage_progress_loader = stage_progress_loader or list_engagement_stage_progress
        self.stage_progress_transition = stage_progress_transition or transition_engagement_stage
        self.stage_progress_events_loader = (
            stage_progress_events_loader or list_engagement_stage_events
        )
        self.operation_refresh_event_loader = (
            operation_refresh_event_loader or list_all_engagement_core_operation_refreshes
        )
        self.operation_handoffs_loader = (
            operation_handoffs_loader or list_all_engagement_core_operation_handoffs
        )
        self.task_getter = get_task
        self.task_transition = transition_task_record
        self.task_events_loader = list_task_events
        self.task_artifacts_loader = list_task_artifacts
        self.task_artifact_getter = get_task_artifact
        self.worker_once_runner = worker_once_runner or self._execute_worker_once
        self._worker_run_active = False
        self.selected_task_id: str | None = None
        self.pending_operation_plan: dict[str, Any] | None = None
        self.pending_operation_request: dict[str, Any] = {}
        self.pending_worker_feedback_source: dict[str, Any] | None = None
        self._planner_preview_text = ""
        self._manual_import_context: dict[str, Any] | None = None
        self._configured_operation_id: str | None = None
        self._discovery_entry_points: dict[str, tuple[str, ...]] = {}
        self.selected_assessment_stage_id = "external_reconnaissance"
        self.selected_operation_plan_id: str | None = None
        self.selected_tool_id: str | None = None
        self._tool_profile_capability: Any | None = None
        self._tool_profile_draft: dict[str, Any] = {}
        self._planner_artifacts: list[dict[str, Any]] = []
        self.parse_docker_inspect_json = parse_docker_inspect_json
        self.parse_docker_image_inspect_json = parse_docker_image_inspect_json
        self.parse_kubernetes_inventory_json = parse_kubernetes_inventory_json
        self.parse_kubernetes_audit_events_json = parse_kubernetes_audit_events_json
        self.correlate_kubernetes_audit_events = correlate_kubernetes_audit_events
        self.correlate_kubernetes_workload_changes = correlate_kubernetes_workload_changes
        self.analyze_kubernetes_assessment = analyze_kubernetes_assessment
        self.diff_kubernetes_workload_templates = diff_kubernetes_workload_templates
        self.kubernetes_analyzer_version = KUBERNETES_ANALYZER_VERSION
        self.summarize_kubernetes_privilege_analysis = summarize_kubernetes_privilege_analysis
        self._scope_action_type = ScopeAction
        self._scope_mode_type = ScopeMode
        self._scope_policy_type = ScopePolicy
        self._scope_request_type = ScopeRequest
        self._scope_rule_type = ScopeRule
        self.selected_asset_id: str | None = None
        self.selected_finding_id: str | None = None
        self.selected_recommendation_id: str | None = None
        try:
            if hasattr(self.preferences_store, "load_preferences"):
                self.workspace_preferences = self.preferences_store.load_preferences()
            else:
                self.workspace_preferences = {
                    "language": self.preferences_store.load_language(),
                    "theme": "auto",
                    "output_style": "detailed",
                }
            self.language = self.workspace_preferences["language"]
        except (OSError, ValueError):
            self.workspace_preferences = {
                "language": "en", "theme": "auto", "output_style": "detailed"
            }
            self.language = "en"
        self.workspace_theme = self.workspace_preferences.get("theme", "auto")
        self.output_style = self.workspace_preferences.get("output_style", "detailed")
        self.theme = (
            "textual-light" if self.workspace_theme == "light" else "textual-dark"
        )
        self.project_loader = project_loader or list_projects
        self.project_creator = project_creator or create_project
        self.project_updater = project_updater or update_project
        self.project_status_setter = project_status_setter or set_project_status
        self.engagement_loader = engagement_loader or (
            lambda project_id: list_engagements(project_id=project_id)
        )
        self.engagement_creator = engagement_creator or (
            lambda project_id, name, objective, **configuration: create_engagement(
                project_id,
                name,
                objective=objective,
                **configuration,
            )
        )
        self.engagement_updater = engagement_updater or update_engagement
        self.engagement_status_setter = (
            engagement_status_setter or set_engagement_status
        )
        self.active_project: Any | None = None
        self.active_engagement: Any | None = None
        self.selected_engagement_id: str | None = None
        self.editing_project_id: str | None = None
        self.editing_engagement_id: str | None = None
        self._campaign_setup_pending = False
        self.notice = ""

    def _tr(self, value: str) -> str:
        if self.language != "ru":
            return value
        translated = _RU.get(value)
        if translated is not None:
            return translated
        # Core metadata uses stable machine identifiers. Render those as readable
        # Russian labels instead of leaking snake_case keys into the operator UI.
        machine_labels = {
            "Network service inventory": "Инвентаризация сетевых служб",
            "Web/API endpoint inventory": "Инвентаризация веб/API",
            "Source and dependency review": "Анализ исходного кода и зависимостей",
            "Import source/SBOM inventory": "Импорт инвентаризации исходного кода/SBOM",
            "Source code security review": "Анализ безопасности исходного кода",
            "Kubernetes RBAC and audit-path review": "Анализ RBAC и событий аудита Kubernetes",
            "Import Kubernetes inventory": "Импорт инвентаризации Kubernetes",
            "Import Kubernetes audit events": "Импорт событий аудита Kubernetes",
            "Kubernetes workload-change review": "Анализ изменений рабочих нагрузок Kubernetes",
            "Import Kubernetes workload snapshots": "Импорт снимков рабочих нагрузок Kubernetes",
            "external_reconnaissance": "Внешняя разведка",
            "vulnerability_assessment": "Оценка уязвимостей",
            "vulnerability_research": "Исследование уязвимостей",
            "exploit_research": "Исследование эксплойтов",
            "initial_access": "Первичный доступ",
            "internal_reconnaissance": "Внутренняя разведка",
            "privilege_escalation": "Повышение привилегий",
            "persistence_assessment": "Оценка закрепления",
            "lateral_movement": "Горизонтальное перемещение",
            "post_exploitation": "Постэксплуатация",
            "cleanup_recovery": "Очистка и восстановление",
            "network_target": "Сетевая цель",
            "web_url": "Веб-адрес",
            "openapi_schema": "Схема OpenAPI",
            "graphql_schema": "Схема GraphQL",
            "source_repository": "Репозиторий исходного кода",
            "source_archive": "Архив исходного кода",
            "source_file": "Файл исходного кода",
            "kubernetes_cluster": "Кластер Kubernetes",
            "kubernetes_inventory": "Инвентаризация Kubernetes",
            "audit_events": "События аудита",
            "ip": "IP-адрес",
            "cidr": "Сеть CIDR",
            "hostname": "Имя узла",
            "sbom": "Состав компонентов (SBOM)",
            "network.hosts": "Сетевые узлы",
            "network.services": "Сетевые службы",
            "web.endpoints": "Веб-конечные точки",
            "web.api_surface": "Поверхность API",
            "source.components": "Компоненты исходного кода",
            "source.dependencies": "Зависимости",
            "source.advisories": "Бюллетени безопасности",
            "source.code_findings": "Находки анализа исходного кода",
            "kubernetes.rbac_paths": "Пути повышения привилегий RBAC",
            "kubernetes.actor_target_links": "Связи субъектов и целей",
            "kubernetes.audit_correlations": "Корреляции событий аудита",
            "target": "Цель",
            "base_url": "Базовый URL",
            "source_ref": "Источник исходного кода",
            "cluster_id": "Идентификатор кластера",
            "inventory_source": "Источник инвентаризации",
            "audit_source": "Источник событий аудита",
            "source.findings": "Находки анализа исходного кода",
            "network.service_inventory": "Инвентаризация сетевых служб",
            "web.endpoint_inventory": "Инвентаризация веб/API",
            "source.dependency_review": "Анализ зависимостей",
            "source.sbom_import": "Импорт инвентаризации исходного кода/SBOM",
            "source.code_review": "Анализ безопасности исходного кода",
            "kubernetes.rbac_path_review": "Анализ RBAC и событий аудита Kubernetes",
            "kubernetes.inventory_import": "Импорт инвентаризации Kubernetes",
            "kubernetes.audit_import": "Импорт событий аудита Kubernetes",
            "kubernetes.workload_change_review": "Анализ изменений рабочих нагрузок Kubernetes",
            "proposed": "Предложено",
            "ready": "Готов",
            "blocked": "Заблокирован",
            "inconclusive": "Недостаточно данных",
            "unknown": "Неизвестно",
            "unavailable": "Недоступно",
            "Docker container inventory": "Инвентаризация контейнеров Docker",
            "Path to Docker container inspect JSON": "Путь к JSON-инвентаризации контейнера Docker",
            "Import containers": "Импортировать контейнеры",
            "Docker image inventory": "Инвентаризация образов Docker",
            "Path to Docker image inspect JSON": "Путь к JSON-инвентаризации образа Docker",
            "Import images": "Импортировать образы",
            "Kubernetes inventory and RBAC": "Инвентаризация Kubernetes и RBAC",
            "Explicit cluster ID": "Идентификатор кластера",
            "Cluster display name (optional)": "Отображаемое имя кластера (необязательно)",
            "Path to Kubernetes inventory JSON": "Путь к JSON-инвентаризации Kubernetes",
            "Review RBAC": "Проверить RBAC",
            "Import Kubernetes": "Импортировать данные Kubernetes",
            "Temporal assessment and workload comparison": (
                "Анализ изменений и сравнение рабочих нагрузок"
            ),
            "Previous snapshot JSON": "JSON предыдущего снимка",
            "Current snapshot JSON": "JSON текущего снимка",
            "Kubernetes Audit Events JSON": "JSON событий аудита Kubernetes",
            "Previous capture time (ISO-8601)": "Время предыдущего снимка (ISO-8601)",
            "Current capture time (ISO-8601)": "Время текущего снимка (ISO-8601)",
            "Compare workloads": "Сравнить рабочие нагрузки",
            "Type SAVE to persist immutable analysis": (
                "Введите SAVE для сохранения неизменяемого анализа"
            ),
            "Analyze and save": "Проанализировать и сохранить",
            "Kubernetes assessment history": "История анализа Kubernetes",
            "Select an analysis to inspect its integrity-checked details.": (
                "Выберите анализ, чтобы проверить его целостность и подробности."
            ),
            "Select a tool for Task handoff": "Выберите инструмент для передачи задачи",
            "Task": "Задача",
            "Artifact": "Артефакт",
            "SHA-256 verified": "SHA-256 проверен",
            "semantic review required": "требуется семантическая проверка",
            "Task handoff failed": "Не удалось передать задачу",
            "The selected report is no longer available.": "Выбранный отчёт больше недоступен.",
            "Audit note (optional)": "Примечание аудита (необязательно)",
            "Task created; execution was not started": "Задача создана; выполнение не запускалось",
            "new": "Новая",
            "confirmed": "Подтверждена",
            "false_positive": "Ложное срабатывание",
            "accepted": "Принята",
            "fixed": "Исправлена",
            "suggested": "Предложена",
            "executed": "Выполнена",
            "completed": "Завершена",
            "failed": "Ошибка",
            "pending": "Ожидает",
            "running": "Выполняется",
            "cancelled": "Отменена",
            "succeeded": "Успешно",
            "created": "Создана",
            "Generated": "Сформирован",
            "Engagement": "Кампания",
            "Hosts": "Узлы",
            "Services": "Службы",
            "Findings": "Находки",
            "CVE candidates": "Кандидаты CVE",
            "Components": "Компоненты",
            "Source": "Источник",
            "Source SHA-256": "SHA-256 источника",
            "Report": "Отчёт",
            "operator": "Оператор",
            "integrity": "целостность",
            "sha256": "SHA-256",
            "Projects": "Проекты",
            "Assets & Evidence": "Активы и доказательства",
    "Attack Surface Map": "Карта поверхности атаки",
    "Confirmed relationships": "Подтверждённые связи",
    "Hypotheses": "Гипотезы",
    "Unknown asset domains": "Неизвестные домены активов",
    "No assets are available for the attack surface map.": (
        "Нет активов для построения карты поверхности атаки."
    ),
    "Read-only projection over engagement assets and evidence.": (
        "Проекция активов и доказательств кампании только для чтения."
    ),
    "Domain workflow candidates": "Кандидаты доменных процессов",
    "profile-incompatible": "несовместимы с профилем",
    "No declared entry-point workflow for:": "Нет объявленного процесса для точек входа:",
    "Scope and prerequisites are not evaluated here; review candidates in Core Planner.": (
        "Scope и предпосылки здесь не оцениваются; проверьте кандидатов в Core Planner."
    ),
            "Container & Kubernetes": "Контейнеры и Kubernetes",
            "Core Planner": "Планировщик",
            "Tasks": "Задачи",
            "Reports & History": "Отчёты и история",
            "Knowledge Base": "База знаний",
            "Diagnostics": "Диагностика",
            "2 · Campaigns": "2 · Кампании",
            "4 · Tasks": "4 · Задачи",
            "Cancel": "Отмена",
            "Gray box": "Серая коробка",
            "Hybrid": "Гибридный",
            "Operating mode": "Режим работы",
            "Assisted": "С ассистированием",
            "Automated": "Автоматический",
            "Unscoped": "Без ограничения области",
            "Execution impact": "Воздействие выполнения",
            "Low impact": "Низкое воздействие",
            "Intrusive": "Инвазивное",
            "Inclusion kind": "Тип включения",
            "Created by": "Создатель",
            "Create engagement": "Создать кампанию",
            "Save scope policy": "Сохранить политику области тестирования",
            "Confidence": "Уверенность",
            "Update finding": "Обновить находку",
            "Lifecycle entry point": "Начальная точка этапа",
            "Starting asset type": "Тип исходного актива",
            "Discover operations": "Найти операции",
            "IP address": "IP-адрес",
            "Network": "Сеть",
            "Hostname": "Имя узла",
            "Domain": "Домен",
            "Web URL": "Веб-адрес",
            "Source repository": "Репозиторий исходного кода",
            "Source archive": "Архив исходного кода",
            "SBOM document": "Документ SBOM",
            "Mobile application": "Мобильное приложение",
            "Wi-Fi network": "Сеть Wi-Fi",
            "Bluetooth device": "Устройство Bluetooth",
            "Linux host": "Узел Linux",
            "Windows host": "Узел Windows",
            "Cloud account": "Учётная запись облака",
            "Container image": "Образ контейнера",
            "Database instance": "Экземпляр базы данных",
            "IoT device": "Устройство IoT",
            "Firmware image": "Образ прошивки",
            "Network appliance": "Сетевое устройство",
            "Manual evidence": "Ручные доказательства",
            "Recognized domain": "Распознанный домен",
            (
                "No domain-specific Core operation is registered yet. "
                "Manual evidence import remains available."
            ): (
                "Для домена пока нет специализированной операции Core. "
                "Доступен ручной импорт доказательств."
            ),
            (
                "Unknown entry point. Identify the asset or import evidence manually; "
                "no operations were selected."
            ): (
                "Исходная точка неизвестна. Определите актив или импортируйте "
                "доказательства вручную; операции не выбраны."
            ),
            (
                "Manual evidence is a valid starting point. Import operator-provided "
                "output to continue."
            ): (
                "Ручные доказательства — допустимая точка старта. Импортируйте "
                "результаты оператора для продолжения."
            ),
            "Kubernetes cluster": "Кластер Kubernetes",
            "Kubernetes node": "Узел Kubernetes",
            "Kubernetes namespace": "Пространство имён Kubernetes",
            "Kubernetes workload": "Рабочая нагрузка Kubernetes",
            "Kubernetes pod": "Pod Kubernetes",
            "Kubernetes service": "Сервис Kubernetes",
            "Discovery candidates": "Кандидаты разведки",
            "Profile-incompatible candidates": "Несовместимые с профилем кандидаты",
            "Select an entry-point type before discovery.": (
                "Сначала выберите тип исходной точки."
            ),
            "Assessment discovery failed": "Не удалось выполнить подбор разведки",
            (
                "No compatible Core operations were found for this entry point and "
                "assessment profile."
            ): (
                "Для этой исходной точки и профиля нет совместимых операций Core."
            ),
            "No compatible discovery operations found.": (
                "Совместимые операции разведки не найдены."
            ),
            (
                "Select an operation, provide its inputs, and preview the plan. "
                "Discovery does not create Tasks or execute tools."
            ): (
                "Выберите операцию, заполните входные данные и просмотрите план. "
                "Разведка не создаёт задачи и не запускает инструменты."
            ),
            "Assessment discovery candidates loaded into Core Planner.": (
                "Кандидаты разведки загружены в планировщик Core."
            ),
            "Save plan": "Сохранить план",
            "Task handoff": "Передача задачи",
            "Third-party: no": "Сторонняя система: нет",
            "Review rationale": "Обоснование проверки",
            "Refresh queue": "Обновить очередь",
            "Start manually": "Запустить вручную",
            "Retry": "Повторить",
            "Select an action": "Выберите действие",
            "Task events": "События задачи",
            "Search tool, ID, domain, action or platform": (
                "Поиск инструмента, ID, домена, действия или платформы"
            ),
            "Operator": "Оператор",
            "Russian": "Русский",
            "Dark": "Тёмная",
            "Light": "Светлая",
            "Result density": "Подробность результатов",
            "Compact": "Компактный",
            "All reports": "Все отчёты",
            "Compare two reports": "Сравнить два отчёта",
            "Later report": "Более поздний отчёт",
            "No project selected": "Проект не выбран",
            "None": "Нет",
            "Active engagement": "Активная кампания",
            "Project": "Проект",
            "Selected engagement": "Выбранная кампания",
            "Status": "Статус",
            "Phase": "Этап",
            "Entry point": "Начальная точка",
            "Expected evidence": "Ожидаемые доказательства",
            "Missing": "Отсутствует",
            "Linked Task results and artifacts:": "Связанные результаты задач и артефакты:",
            "Yes": "Да",
            "No": "Нет",
            "Execution adapter": "Адаптер выполнения",
            "not available": "недоступен",
            "Actions": "Действия",
            "Platforms": "Платформы",
            "Output formats": "Форматы вывода",
            "Saved reports": "Сохранённые отчёты",
            "All categories": "Все категории",
            "Categories": "Категории",
            "articles checked": "статей проверено",
            "Errors": "Ошибки",
            "Warnings": "Предупреждения",
            "Backup failed": "Ошибка резервного копирования",
            "Queue overview": "Состояние очереди",
            "Finished": "Завершено",
            "Updated": "Обновлено",
            "Payload": "Полезная нагрузка",
            "Valid from (ISO-8601)": "Действует с (ISO-8601)",
            "Target": "Цель",
            "Asset value": "Значение актива",
            "Objective": "Цель",
            "Inclusions": "Включения",
            "Exclusions": "Исключения",
            "Validity": "Срок действия",
            "Denied": "Запрещено",
            "Reason": "Причина",
            "Tool": "Инструмент",
            "Constraints": "Ограничения",
            "awaiting_operator": "Ожидает оператора",
            "awaiting_approval": "Ожидает подтверждения",
            "queued": "В очереди",
            "cancellation_requested": "Запрошена отмена",
            "available": "Доступен",
            "not_available": "Недоступен",
            "rejected": "Отклонено",
            "trusted source": "доверенный источник",
        }
        if value in machine_labels:
            return machine_labels[value]
        if value.startswith("CWE-") or value.startswith("CVE-") or value.startswith("SHA-"):
            return value
        if value.replace("_", "").isalnum() and "_" in value:
            return " ".join(part.capitalize() for part in value.split("_"))
        return value

    def on_resize(self, event) -> None:
        """Keep navigation and the working pane usable in compact terminals."""
        sidebar = self.query_one("#sidebar")
        if event.size.width < 100:
            sidebar.styles.width = 18
            sidebar.styles.min_width = 16
        else:
            sidebar.styles.width = 28
            sidebar.styles.min_width = 23

    def compose(self) -> ComposeResult:
        yield Header()
        with Horizontal(id="workspace"):
            with Vertical(id="sidebar"):
                yield Label("APTT", classes="section-title")
                yield Button(self._tr("Dashboard"), id="nav-dashboard", variant="primary")
                yield Button(self._tr("Assessment stages"), id="nav-stages")
                yield Button(self._tr("Projects"), id="nav-projects")
                yield Button(self._tr("Analyze"), id="nav-analyze")
                yield Button(self._tr("Engagements"), id="nav-engagements")
                yield Button(self._tr("Scope"), id="nav-scope")
                yield Button(self._tr("Assets & Evidence"), id="nav-assets")
                yield Button(self._tr("Attack Graph"), id="nav-attack-graph")
                yield Button(self._tr("Findings"), id="nav-findings")
                yield Button(self._tr("Recommendations"), id="nav-recommendations")
                yield Button(self._tr("Container & Kubernetes"), id="nav-inventory")
                yield Button(self._tr("Core Planner"), id="nav-planner")
                yield Button(self._tr("PoC Engine"), id="nav-poc")
                yield Button(self._tr("Tasks"), id="nav-tasks")
                yield Button(self._tr("Tools"), id="nav-tools")
                yield Button(self._tr("Reports & History"), id="nav-reports")
                yield Button(self._tr("Timeline"), id="nav-timeline")
                yield Button(self._tr("Knowledge Base"), id="nav-kb")
                yield Button(self._tr("Adapters"), id="nav-adapters")
                yield Button(self._tr("Diagnostics"), id="nav-diagnostics")
                yield Button(self._tr("Workspace preferences"), id="nav-settings")
                yield Button(self._tr("Help & shortcuts"), id="nav-help")
            with Vertical(id="main"):
                yield Static("Loading workspace…", id="context")
                with Vertical(id="dashboard-view"):
                    yield Label(
                        self._tr("Operator Dashboard"),
                        id="dashboard-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr("Welcome to APTT. Select a workspace section from the sidebar."),
                        id="dashboard-summary",
                        classes="view-intro",
                    )
                    yield Label(self._tr("Assessment workflow"), classes="section-title")
                    yield Static(
                        self._tr(
                            "1. Select or create a Project.  2. Create an Engagement (campaign). "
                            "3. Choose its starting lifecycle phase and operating profile. "
                            "4. Configure Scope and evidence. 5. Open Core Planner, choose an "
                            "operation and phase, inspect prerequisites, then preview and save "
                            "the plan. 6. Hand off a saved plan to Tasks. 7. Start/approve the "
                            "Task in Task Manager or run the Worker separately."
                        ),
                        id="dashboard-workflow-guide",
                        classes="workflow-step",
                    )
                    with Vertical(classes="workflow-actions"):
                        yield Button(
                            self._tr("1 · Assessment stages"), id="dashboard-stages",
                            variant="primary"
                        )
                        yield Button(
                            self._tr("Start new campaign"),
                            id="dashboard-campaign-start",
                            variant="primary",
                        )
                        yield Button(self._tr("2 · Projects"), id="dashboard-projects")
                        yield Button(self._tr("3 · Campaigns"), id="dashboard-engagements")
                        yield Button(self._tr("4 · Core Planner"), id="dashboard-planner")
                        yield Button(self._tr("5 · Tasks"), id="dashboard-tasks")
                with Vertical(id="stages-view", classes="hidden"):
                    yield Label(self._tr("Assessment lifecycle"), id="stages-title",
                        classes="section-title")
                    yield Static(
                        self._tr(
                            "Choose any of the twelve stages. "
                            "Start where context and evidence permit."
                        ),
                        id="stages-intro", classes="view-intro")
                    yield DataTable(id="assessment-stages-table", cursor_type="row")
                    yield Static(
                        self._tr(
                            "Select a stage to inspect its workflow, status, and Core operations."
                        ),
                        id="stage-details", classes="view-panel")
                    yield Label(self._tr("Available operations"), id="stage-operation-label",
                        classes="field-label")
                    yield Select([], allow_blank=True,
                        prompt=self._tr("No Core operation available for this stage"),
                        id="stage-operation")
                    yield Static(
                        self._tr("Stage activity is shared with the active Engagement."),
                        id="stage-activity", classes="view-panel",
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Open stage workspace"), id="stage-open",
                            variant="primary")
                        yield Button(self._tr("Open selected operation in Core Planner"),
                            id="stage-open-planner", disabled=True)
                    yield Input(
                        placeholder=self._tr(
                            "Transition reason (optional; saved to campaign history)"
                        ),
                        id="stage-progress-reason",
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Start stage"), id="stage-progress-start",
                            disabled=True)
                        yield Button(self._tr("Complete stage"), id="stage-progress-complete",
                            disabled=True)
                        yield Button(self._tr("Skip stage"), id="stage-progress-skip",
                            disabled=True)
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Tasks"), id="stage-open-tasks")
                        yield Button(self._tr("Findings"), id="stage-open-findings")
                        yield Button(self._tr("Assets & Evidence"), id="stage-open-assets")
                        yield Button(self._tr("Scope"), id="stage-open-scope")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Attack Graph"), id="stage-open-attack-graph")
                        yield Button(self._tr("Recommendations"), id="stage-open-recommendations")
                        yield Button(self._tr("Tools"), id="stage-open-tools")
                        yield Button(self._tr("Reports"), id="stage-open-reports")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Timeline"), id="stage-open-timeline")
                        yield Button(self._tr("PoC Workbench"), id="stage-open-poc")
                        yield Button(self._tr("Knowledge Base"), id="stage-open-kb")
                with Vertical(id="poc-view", classes="hidden"):
                    yield Label(self._tr("PoC Engine"), id="poc-title", classes="section-title")
                    yield Static(
                        self._tr(
                            "Create and maintain PoC source snapshots. Validation is static "
                            "and never executes source code."
                        ),
                        id="poc-intro",
                    )
                    yield Static("", id="poc-workbench-context", classes="view-panel")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Back to Stage Hub"), id="poc-back-to-stage")
                        yield Button(
                            self._tr("Use selected Finding"),
                            id="poc-use-selected-finding",
                        )
                    yield DataTable(id="poc-table", cursor_type="row")
                    yield Static(self._tr("Select a PoC to inspect its revisions."),
                        id="poc-details", classes="view-panel")
                    yield DataTable(id="poc-revision-table", cursor_type="row")
                    yield Label(self._tr("PoC title"), classes="field-label")
                    yield Input(placeholder=self._tr("PoC title"), id="poc-name")
                    yield Label(self._tr("Public GitHub source URL"), classes="field-label")
                    yield Input(id="poc-source-url",
                        placeholder="https://github.com/owner/repo/blob/ref/path.py",
                    )
                    yield Button(
                        self._tr("Search GitHub repositories"), id="poc-source-search"
                    )
                    yield Static(
                        "", id="poc-source-search-results", classes="view-panel"
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Inspect public source"), id="poc-source-inspect")
                        yield Checkbox(
                            self._tr("I reviewed source content"), id="poc-source-review-ack"
                        )
                        yield Checkbox(
                            self._tr("I reviewed the repository license"),
                            id="poc-license-review-ack",
                        )
                    yield Static("", id="poc-source-review-details", classes="view-panel")
                    yield Label(self._tr("Source claims JSON"), classes="field-label")
                    yield TextArea(id="poc-source-claims", soft_wrap=True)
                    yield Label(self._tr("Target evidence JSON"), classes="field-label")
                    yield TextArea(id="poc-target-evidence", soft_wrap=True)
                    yield Button(
                        self._tr("Assess source applicability"),
                        id="poc-source-applicability",
                    )
                    yield Static("", id="poc-source-applicability-result", classes="view-panel")
                    yield Label(self._tr("Purpose"), classes="field-label")
                    yield Input(placeholder=self._tr("Purpose"), id="poc-purpose")
                    with Horizontal():
                        yield Select(
                            [("User authored", "user_authored"), ("Imported", "imported"),
                             ("Diagnostic generated", "generated_diagnostic"),
                             ("Exploit generated", "generated_exploit")],
                            value="user_authored", allow_blank=False, id="poc-origin",
                        )
                        yield Select(
                            [
                                (self._tr("Diagnostic"), "diagnostic"),
                                (self._tr("Exploit"), "exploit"),
                             (self._tr("Written"), "written")],
                            value="diagnostic", allow_blank=False, id="poc-type",
                        )
                        yield Select(
                            [("Python", "python"), ("PowerShell", "powershell"),
                             ("Bash", "bash"), ("JavaScript", "javascript"),
                             ("Other", "other")],
                            value="python", allow_blank=False, id="poc-language",
                        )
                    yield Input(
                        value="operator", placeholder=self._tr("Author"), id="poc-author"
                    )
                    yield Input(
                        placeholder=self._tr("CVE identifiers (comma-separated)"),
                        id="poc-cves",
                    )
                    yield Input(
                        placeholder=self._tr("CWE identifiers (comma-separated)"),
                        id="poc-cwes",
                    )
                    yield Input(
                        placeholder=self._tr("Finding number or ID (optional)"),
                        id="poc-finding",
                    )
                    yield Button(
                        self._tr("Preview CVE/CWE context"),
                        id="poc-context-preview",
                    )
                    yield Static(
                        self._tr("CVE/CWE context is read-only and independently sourced."),
                        id="poc-context-preview-details",
                        classes="view-panel",
                    )
                    yield Label(self._tr("Additional context JSON"), classes="field-label")
                    yield TextArea(
                        id="poc-validation-contract",
                        soft_wrap=True,
                    )
                    yield TextArea(id="poc-source", soft_wrap=True)
                    yield Input(
                        placeholder=self._tr("Revision rationale (optional)"),
                        id="poc-revision-rationale",
                    )
                    yield Label(self._tr("HTTP check template"), classes="field-label")
                    yield Select(
                        [
                            (self._tr("HTTP status"), "http_status"),
                            (self._tr("HTTP header"), "http_header"),
                            (self._tr("HTTP body marker"), "http_body_marker"),
                            (self._tr("HTTP reflected marker (CWE-79)"), "http_reflected_marker"),
                            (
                                self._tr("HTTP security headers (CWE-693)"),
                                "http_security_headers",
                            ),
                            (
                                self._tr("HTTP cookie flags (CWE-614/1004)"),
                                "http_cookie_flags",
                            ),
                            (self._tr("HTTP CORS origin (CWE-942)"), "http_cors_origin"),
                        ],
                        value="http_status", allow_blank=False, id="poc-generation-template",
                    )
                    with Horizontal():
                        yield Input(
                            value="200", placeholder=self._tr("Expected HTTP status"),
                            id="poc-generation-status",
                        )
                        yield Input(
                            value="10", placeholder=self._tr("Timeout seconds"),
                            id="poc-generation-timeout",
                        )
                    with Horizontal():
                        yield Input(
                            placeholder=self._tr("Header name"), id="poc-generation-header"
                        )
                        yield Input(
                            placeholder=self._tr("Expected header value"),
                            id="poc-generation-header-value",
                        )
                    yield Input(
                        placeholder=self._tr("Body marker"), id="poc-generation-body-marker"
                    )
                    with Horizontal():
                        yield Input(
                            placeholder=self._tr("Query parameter name"),
                            id="poc-generation-parameter",
                        )
                        yield Input(
                            placeholder=self._tr("Reflection marker"),
                            id="poc-generation-reflection-marker",
                        )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(
                            self._tr("Generate diagnostic PoC"), id="poc-generate-diagnostic"
                        )
                        yield Button(
                            self._tr("Generate diagnostics from Finding"),
                            id="poc-generate-from-finding",
                        )
                        yield Button(
                            self._tr("Generate exploit PoC from Finding"),
                            id="poc-generate-exploit-from-finding",
                        )
                        yield Button(self._tr("Create PoC"), id="poc-create", variant="primary")
                        yield Button(self._tr("Save new revision"), id="poc-revise")
                        yield Button(self._tr("Validate selected revision"), id="poc-validate")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(
                            self._tr("Generate CWE/CVE templates from Finding"),
                            id="poc-generate-vulnerability-templates",
                        )
                    yield Static("", id="poc-validation-result", classes="view-panel")
                    yield Label(
                        self._tr("Operator execution acknowledgement"),
                        classes="field-label",
                    )
                    yield Input(
                        placeholder=self._tr("Runtime command (optional)"),
                        id="poc-runtime-command",
                    )
                    yield Input(
                        placeholder=self._tr("Runtime arguments (shell-style)"),
                        id="poc-runtime-arguments",
                    )
                    yield Input(
                        placeholder=self._tr("Working directory (optional)"),
                        id="poc-runtime-cwd",
                    )
                    yield Input(
                        placeholder=self._tr("Timeout seconds (optional)"),
                        id="poc-runtime-timeout",
                    )
                    yield Label(self._tr("Execution mode"), classes="field-label")
                    yield Select(
                        [
                            (self._tr("Run on this operator host"), "operator_mediated"),
                            (self._tr("Queue in APTT Worker"), "worker_queued"),
                        ],
                        value="operator_mediated", allow_blank=False,
                        id="poc-execution-mode",
                    )
                    yield Checkbox(
                        self._tr("I acknowledge the execution risks."),
                        id="poc-risk-ack",
                    )
                    yield Input(
                        placeholder=self._tr("Reason for approving this execution"),
                        id="poc-risk-reason",
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(
                            self._tr("Run selected PoC revision"), id="poc-execution-run",
                            variant="primary",
                        )
                        yield Button(
                            self._tr("Start acknowledged attempt"), id="poc-execution-start"
                        )
                    yield Label(
                        self._tr("Operator-reported execution result"),
                        classes="field-label",
                    )
                    yield Select(
                        [("Succeeded", "succeeded"), ("Failed", "failed"),
                         ("Inconclusive", "inconclusive"), ("Cancelled", "cancelled")],
                        value="inconclusive", allow_blank=False, id="poc-execution-outcome",
                    )
                    yield Input(
                        placeholder=self._tr("Execution result summary"),
                        id="poc-execution-summary",
                    )
                    yield Input(
                        placeholder=self._tr("Evidence record IDs (comma-separated)"),
                        id="poc-execution-evidence",
                    )
                    yield Button(
                        self._tr("Record operator result"), id="poc-execution-result"
                    )
                    yield DataTable(id="poc-execution-table", cursor_type="row")
                    yield Static("", id="poc-execution-history", classes="view-panel")
                    yield Static("", id="poc-execution-output", classes="view-panel")
                with Vertical(id="analyze-view", classes="hidden"):
                    yield Label(
                        self._tr("Analyze scanner output"),
                        id="analyze-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr(
                            "Choose a local file or paste scanner output. "
                            "Parsing uses the shared assessment service."
                        ),
                        id="analyze-description",
                    )
                    yield Input(
                        placeholder=self._tr("Input file path (optional when pasting)"),
                        id="analyze-file",
                    )
                    yield TextArea(id="analyze-paste", soft_wrap=True)
                    yield Label(self._tr("Operator stderr (optional)"))
                    yield TextArea(id="analyze-stderr", soft_wrap=True)
                    yield Select(
                        [
                            (x.replace("_", " ").upper(), x)
                            for x in (
                                "auto", "source_code", "nmap", "nmap_xml", "nmap_grepable",
                                "nessus_xml", "zap_xml", "nuclei_jsonl", "nuclei_json",
                                "nuclei_text", "sarif", "trivy_json", "sqlmap_text",
                                "whatweb_json", "masscan_json", "openvas_xml", "nikto_text",
                                "burp_xml", "grype_json", "osv_scanner_json", "cyclonedx_json",
                                "spdx_json", "json",
                            )
                        ],
                        value="auto",
                        allow_blank=False,
                        id="analyze-format",
                    )
                    with Horizontal():
                        yield Select(
                            [
                                (self._tr("Enrichment off"), "false"),
                                (self._tr("Enrichment on"), "true"),
                            ],
                            value="false",
                            allow_blank=False,
                            id="analyze-enrich",
                        )
                        yield Select(
                            [
                                (self._tr("Save to history"), "true"),
                                (self._tr("Do not save"), "false"),
                            ],
                            value="true",
                            allow_blank=False,
                            id="analyze-store",
                        )
                        yield Select(
                            [
                                (self._tr("Text result"), "text"),
                                (self._tr("JSON result"), "json"),
                            ],
                            value="text",
                            allow_blank=False,
                            id="analyze-output-format",
                        )
                    yield Input(
                        placeholder=self._tr("Optional JSON output path (new file only)"),
                        id="analyze-output-path",
                    )
                    yield Button(self._tr("Run analysis"), id="analyze-run", variant="primary")
                    yield Static("", id="analyze-result")
                with Vertical(id="projects-view", classes="hidden"):
                    yield Label(self._tr("Projects"), id="projects-title", classes="section-title")
                    yield Static(
                        self._tr("Select a project row to make it the active workspace."),
                        id="project-details",
                    )
                    yield DataTable(id="project-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            "＋ New project", id="project-new", variant="primary"
                        )
                        yield Button(
                            "Edit active project",
                            id="project-edit",
                            disabled=True,
                        )
                        yield Button(
                            "Archive active project",
                            id="project-archive",
                            variant="warning",
                        )
                    with Vertical(id="project-form", classes="editor hidden"):
                        yield Input(placeholder="Project name", id="project-name")
                        yield Input(
                            placeholder="Description (optional)",
                            id="project-description",
                        )
                        with Horizontal():
                            yield Button(
                                "Create project", id="project-save", variant="success"
                            )
                            yield Button("Cancel", id="project-cancel")
                with Vertical(id="engagements-view", classes="hidden"):
                    yield Label(
                        self._tr("Engagements"),
                        id="engagements-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr("Select an engagement to activate it. A Project must be active."),
                        id="engagement-details",
                    )
                    yield DataTable(id="engagement-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            "＋ New engagement",
                            id="engagement-new",
                            variant="primary",
                        )
                        yield Button(
                            "Edit active engagement",
                            id="engagement-edit",
                            disabled=True,
                        )
                        yield Button(
                            "Close active engagement",
                            id="engagement-close",
                            variant="warning",
                        )
                        yield Button("Edit Stealth Strategy", id="engagement-strategy-edit",
                            disabled=True)
                    with Vertical(id="engagement-strategy-form", classes="editor hidden"):
                        yield Label(self._tr("Stealth Strategy profile"),
                            id="strategy-profile-label")
                        yield Select([(x.replace("_", " ").title(), x) for x in ("standard",
                            "low_observability", "controlled_detection_validation")],
                                value="standard", allow_blank=False, id="strategy-profile")
                        yield Label(self._tr("Execution approach"), id="strategy-execution-label")
                        yield Select([(x.replace("_", " ").title(), x) for x in ("simulation",
                            "controlled_validation", "analysis")], value="controlled_validation",
                                allow_blank=False, id="strategy-execution")
                        yield Label(self._tr("Request rate per second"), id="strategy-rate-label")
                        yield Input(value="5", id="strategy-rate")
                        yield Label(self._tr("Maximum concurrency"),
                            id="strategy-concurrency-label")
                        yield Input(value="1", id="strategy-concurrency")
                        yield Label(self._tr("Collection depth"), id="strategy-depth-label")
                        yield Select([(x.title(), x) for x in ("minimal", "standard",
                            "comprehensive")], value="standard", allow_blank=False,
                                id="strategy-depth")
                        yield Label(self._tr("Retry budget"), id="strategy-retries-label")
                        yield Input(value="2", id="strategy-retries")
                        yield Label(self._tr("Scheduling windows (comma-separated)"),
                            id="strategy-windows-label")
                        yield Input(id="strategy-windows")
                        yield Label(self._tr("Are defenders informed?"),
                            id="strategy-defenders-label")
                        yield Select([("Unknown", "unknown"), ("Yes", "true"), ("No", "false")],
                            value="unknown", allow_blank=False, id="strategy-defenders")
                        yield Label(self._tr("Expected telemetry (comma-separated)"),
                            id="strategy-telemetry-label")
                        yield Input(id="strategy-telemetry")
                        yield Label(self._tr("Detection objectives (comma-separated)"),
                            id="strategy-objectives-label")
                        yield Input(id="strategy-objectives")
                        yield Label(self._tr("Stop conditions (comma-separated)"),
                            id="strategy-stop-conditions-label")
                        yield Input(id="strategy-stop-conditions")
                        yield Label(self._tr("Recovery plan"), id="strategy-recovery-label")
                        yield Input(id="strategy-recovery")
                        yield Label(self._tr("Pause between phases"),
                            id="strategy-phase-pause-label")
                        yield Select([("No", "false"), ("Yes", "true")], value="false",
                            allow_blank=False, id="strategy-phase-pause")
                        yield Input(placeholder="Reason for strategy change", id="strategy-reason")
                        with Horizontal():
                            yield Button("Save Stealth Strategy", id="strategy-save",
                                variant="success")
                            yield Button(self._tr("Cancel"), id="strategy-cancel")
                    yield Label(self._tr("Stealth Strategy history"), id="strategy-history-title",
                        classes="section-title")
                    yield DataTable(id="strategy-history-table")
                    with Vertical(
                        id="engagement-form", classes="editor hidden"
                    ):
                        yield Input(
                            placeholder="Engagement name", id="engagement-name"
                        )
                        yield Input(
                            placeholder="Objective (optional)",
                            id="engagement-objective",
                        )
                        yield Label(self._tr("Assessment profile"), id="engagement-profile-label")
                        yield Select(
                            [
                                (self._tr("Black box"), "black_box"),
                                (self._tr("Gray box"), "gray_box"),
                                (self._tr("White box"), "white_box"),
                                (self._tr("Hybrid"), "hybrid"),
                            ],
                            value="black_box",
                            allow_blank=False,
                            id="engagement-profile",
                        )
                        yield Label(self._tr("Operating mode"), id="engagement-mode-label")
                        yield Select(
                            [
                                (self._tr("Manual"), "manual"),
                                (self._tr("Assisted"), "assisted"),
                                (self._tr("Automated"), "automated"),
                            ],
                            value="manual",
                            allow_blank=False,
                            id="engagement-mode",
                        )
                        yield Label(self._tr("Scope mode"), id="engagement-scope-mode-label")
                        yield Select(
                            [(self._tr("Scoped"), "scoped"), (self._tr("Unscoped"), "unscoped")],
                            value="scoped",
                            allow_blank=False,
                            id="engagement-scope-mode",
                        )
                        yield Label(
                            self._tr("Starting lifecycle phase"),
                            id="engagement-entry-point-label",
                            classes="field-label",
                        )
                        yield Select(
                            [(self._tr(x.replace("_", " ").title()), x) for x in (
                                "campaign_planning", "external_reconnaissance", "enumeration",
                                "vulnerability_assessment", "vulnerability_research",
                                "exploit_research", "exploit_poc", "initial_access",
                                "internal_reconnaissance", "privilege_escalation",
                                "persistence_assessment", "lateral_movement",
                                "post_exploitation", "cleanup_recovery", "reporting",
                            )],
                            value="external_reconnaissance", allow_blank=False,
                            id="engagement-entry-point",
                        )
                        yield Static(
                            self._tr(
                                "This sets the campaign starting context; it does not force "
                                "a fixed phase order. You can enter any supported phase."
                            ),
                            id="engagement-entry-point-help", classes="view-intro",
                        )
                        yield Label(self._tr("Execution impact"), id="engagement-impact-label")
                        yield Select(
                            [
                                (self._tr("Passive"), "passive"),
                                (self._tr("Low impact"), "low_impact"),
                                (self._tr("Active"), "active"),
                                (self._tr("Intrusive"), "intrusive"),
                            ],
                            value="passive",
                            allow_blank=False,
                            id="engagement-impact",
                        )
                        with Horizontal():
                            yield Button(
                                "Create engagement",
                                id="engagement-save",
                                variant="success",
                            )
                            yield Button(
                                "Cancel", id="engagement-cancel"
                            )
                with Vertical(id="scope-view", classes="hidden"):
                    yield Label(self._tr("Scope"), id="scope-title", classes="section-title")
                    yield Static("", id="scope-summary")
                    yield DataTable(id="scope-history-table")
                    yield Label(self._tr("Scope policy history"), id="scope-history-title",
                        classes="section-title")
                    with Vertical(classes="editor"):
                        yield Label(self._tr("Inclusion kind"), id="scope-kind-label")
                        yield Select([(x.title(), x) for x in ("ip", "cidr", "hostname", "domain")],
                            value="hostname", allow_blank=False, id="scope-rule-kind")
                        yield Input(placeholder="Inclusion rules separated by ;",
                            id="scope-inclusion")
                        yield Input(placeholder="Exclusion rules separated by ; (optional)",
                            id="scope-exclusion")
                        yield Input(
                            placeholder=self._tr(
                                "Ports applied to every rule (optional, comma-separated)"
                            ),
                            id="scope-ports",
                        )
                        yield Input(
                            placeholder=self._tr(
                                "Protocols applied to every rule (optional, comma-separated)"
                            ),
                            id="scope-protocols",
                        )
                        yield Input(value="passive_collection,low_impact_discovery,active_scanning",
                            placeholder="passive_collection,active_scanning", id="scope-actions")
                        yield Input(placeholder="Reason for this policy change", id="scope-reason")
                        yield Input(id="scope-valid-from")
                        yield Input(id="scope-valid-until")
                        yield Input(
                            placeholder=self._tr("Optional scope policy JSON file"),
                            id="scope-policy-json-file",
                        )
                        yield Input(
                            value="operator",
                            placeholder=self._tr("Created by"),
                            id="scope-created-by",
                        )
                        yield Button(self._tr("Save scope policy"), id="scope-save",
                            variant="success")
                    yield Label(self._tr("Evaluate target"), id="scope-evaluate-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(placeholder="https://target.example/", id="scope-target")
                        yield Select([(x.value, x.value) for x in self._scope_action_type],
                            value="passive_collection", allow_blank=False, id="scope-eval-action")
                        yield Button(self._tr("Evaluate target"), id="scope-evaluate",
                            variant="primary")
                    yield DataTable(id="scope-decisions-table")
                with Vertical(id="assets-view", classes="hidden"):
                    yield Label(self._tr("Assets & Evidence"), id="assets-title",
                        classes="section-title")
                    yield Static("", id="attack-surface-summary")
                    yield Static(self._tr("Select an asset to inspect its evidence provenance."),
                        id="asset-details")
                    yield Static("", id="asset-classification-details", classes="hidden")
                    yield DataTable(id="asset-table", cursor_type="row")
                    with Horizontal():
                        yield Button(self._tr("Add asset observation"), id="asset-new",
                            variant="primary")
                    with Vertical(id="asset-form", classes="editor hidden"):
                        yield Label(self._tr("Asset type"), id="asset-type-label")
                        yield Select([(self._tr(x.replace("_", " ").title()), x) for x in (
                            "ip_address", "hostname", "domain", "network", "url", "application",
                            "cloud_resource", "device", "software_component", "host",
                            "container_instance", "container_image", "oci_image", "sbom_document",
                            "k8s_cluster", "k8s_node", "k8s_namespace", "k8s_workload",
                            "k8s_pod", "k8s_service",
                        )], value="hostname", allow_blank=False, id="asset-type")
                        yield Input(placeholder="Asset value", id="asset-value")
                        yield Input(placeholder="Display name (optional)", id="asset-display-name")
                        yield Input(value="manual", placeholder="Evidence source",
                            id="asset-source")
                        yield Input(placeholder="Evidence source reference (optional)",
                            id="asset-source-ref")
                        yield Label(self._tr("Confidence"), id="asset-confidence-label")
                        yield Select([(self._tr(x.title()), x) for x in ("high", "medium", "low",
                            "unverified")], value="medium", allow_blank=False,
                                id="asset-confidence")
                        yield Input(value="{}", placeholder=self._tr("Asset details JSON object"),
                            id="asset-details-json")
                        yield Input(placeholder=self._tr("Observed at (ISO-8601, optional)"),
                            id="asset-observed-at")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="asset-created-by")
                        with Horizontal():
                            yield Button(self._tr("Add asset observation"), id="asset-save",
                                variant="success")
                            yield Button(self._tr("Cancel"), id="asset-cancel")
                    yield Label(self._tr("Evidence observations"), id="evidence-observations-title",
                        classes="section-title")
                    yield DataTable(id="asset-evidence-table")
                    with Collapsible(
                        title=self._tr("Evidence Records"), collapsed=True,
                        id="evidence-records-panel",
                    ):
                        yield Label(
                            self._tr("Evidence Records"),
                            id="evidence-records-title",
                            classes="section-title",
                        )
                        yield DataTable(id="evidence-record-table", cursor_type="row")
                        yield Button(self._tr("Add evidence record to selected subject"),
                            id="evidence-record-new", variant="primary")
                        with Vertical(id="evidence-record-form", classes="editor hidden"):
                            yield Label(self._tr("Evidence subject type"),
                                id="evidence-record-subject-kind-label")
                            yield Select(
                                [(self._tr("Asset"), "asset"),
                                 (self._tr("Relationship"), "relationship"),
                                 (self._tr("Finding"), "finding"),
                                 (self._tr("Attack Path claim"), "path_claim")],
                                value="asset", allow_blank=False,
                                id="evidence-record-subject-kind",
                            )
                            yield Select([], allow_blank=True,
                                prompt=self._tr("Select evidence subject"),
                                id="evidence-record-subject")
                            yield Select(
                                [(self._tr("Observation"), "observation"),
                                 (self._tr("Validation"), "validation"),
                                 (self._tr("Contradiction"), "contradiction"),
                                 (self._tr("Review"), "review")],
                                value="observation", allow_blank=False,
                                id="evidence-record-kind",
                            )
                            yield Select(
                                [(self._tr("Observed"), "observed"),
                                 (self._tr("Validated"), "validated"),
                                 (self._tr("Contradicted"), "contradicted"),
                                 (self._tr("Inconclusive"), "inconclusive")],
                                value="observed", allow_blank=False,
                                id="evidence-record-outcome",
                            )
                            yield Input(value="manual", placeholder=self._tr("Evidence source"),
                                id="evidence-record-source")
                            yield Input(value="operator", placeholder=self._tr("Evidence actor"),
                                id="evidence-record-actor")
                            yield Input(placeholder=self._tr("Source version (optional)"),
                                id="evidence-record-version")
                            yield Input(placeholder=self._tr("Task ID (required for validation)"),
                                id="evidence-record-task")
                            yield Input(placeholder=self._tr("Source reference (optional)"),
                                id="evidence-record-ref")
                            yield Input(placeholder=self._tr("Immutable Task Artifact ID"),
                                id="evidence-record-artifact")
                            yield Input(placeholder=self._tr("Artifact SHA-256"),
                                id="evidence-record-sha256")
                            yield Input(placeholder=self._tr("Observed at (ISO-8601, optional)"),
                                id="evidence-record-observed-at")
                            yield Input(value="{}", placeholder=self._tr("Evidence context JSON"),
                                id="evidence-record-context")
                            yield Input(
                                placeholder=self._tr("Supersedes evidence record ID (optional)"),
                                id="evidence-record-supersedes",
                            )
                            yield Static(self._tr(
                                "Validated evidence requires a succeeded in-scope Task and an "
                                "immutable Task Artifact whose SHA-256 is verified."
                            ), id="evidence-record-note")
                            with Horizontal(classes="workflow-actions"):
                                yield Button(self._tr("Append evidence record"),
                                    id="evidence-record-save", variant="success")

                            yield Button(self._tr("Cancel"), id="evidence-record-cancel")
                    yield Label(self._tr("Asset relationships"), id="asset-relationships-title",
                        classes="section-title")
                    yield DataTable(id="asset-relationship-table")
                    yield Button(self._tr("Add asset relationship"), id="asset-relationship-new",
                        variant="primary")
                    yield Label(self._tr("Post-access contexts"), id="access-context-title",
                        classes="section-title")
                    yield Static(
                        self._tr(
                            "Record operator-observed access metadata; "
                            "this does not open a remote session."
                        ),
                        id="access-context-intro",
                    )
                    yield DataTable(id="access-context-table", cursor_type="row")
                    with Horizontal():
                        yield Button(
                            self._tr("Register observed access"),
                            id="access-context-new",
                            variant="primary",
                        )
                        yield Select(
                            [(self._tr(x.title()), x) for x in (
                                "validated", "expired", "revoked", "inconclusive"
                            )],
                            value="validated",
                            allow_blank=False,
                            id="access-context-state",
                        )
                        yield Input(
                            value="operator",
                            placeholder=self._tr("Transition actor"),
                            id="access-context-transition-actor",
                        )
                        yield Input(
                            value="State changed from the Textual Access Context workspace",
                            placeholder=self._tr("Transition reason"),
                            id="access-context-transition-reason",
                        )
                        yield Button(
                            self._tr("Apply state"),
                            id="access-context-transition",
                        )
                        yield Button(
                            self._tr("Analyze selected access"),
                            id="access-context-analyze",
                            variant="primary",
                        )
                    yield Static(
                        self._tr("Select an access record and run read-only post-access analysis."),
                        id="post-access-summary",
                    )
                    yield DataTable(id="post-access-analysis-table")
                    yield Label(
                        self._tr("Suggested Core operations"),
                        id="post-access-operations-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr(
                            "Candidates are prerequisite-gated review plans. "
                            "Missing evidence must be collected and reviewed before any handoff."
                        ),
                        id="post-access-operations-intro",
                    )
                    yield DataTable(id="post-access-operation-table", cursor_type="row")
                    with Vertical(id="access-context-form", classes="editor hidden"):
                        yield Input(
                            placeholder=self._tr("Principal / account"),
                            id="access-context-principal",
                        )
                        yield Select([(x.upper(), x) for x in (
                            "ssh", "rdp", "winrm", "smb", "http", "database",
                            "kubernetes", "cloud_console", "local", "other"
                        )], value="ssh", allow_blank=False, id="access-context-method")
                        yield Select([(self._tr(x.title()), x) for x in (
                            "unknown", "user", "administrator", "root", "service", "system"
                        )], value="unknown", allow_blank=False, id="access-context-privilege")
                        yield Input(
                            value="operator_observation",
                            placeholder=self._tr("Observation source"),
                            id="access-context-source",
                        )
                        yield Input(value="operator", placeholder=self._tr("Actor / operator"),
                            id="access-context-actor")
                        yield Input(
                            placeholder=self._tr(
                                "Evidence record IDs (comma-separated, optional)"
                            ),
                            id="access-context-evidence",
                        )
                        yield Input(placeholder=self._tr("Non-secret note (optional)"),
                            id="access-context-note")
                        with Horizontal():
                            yield Button(self._tr("Save observed access"), id="access-context-save",
                                variant="success")
                            yield Button(self._tr("Cancel"), id="access-context-cancel")
                    yield Label(self._tr("Attack Paths"), id="attack-paths-title",
                        classes="section-title")
                    yield Static(
                        self._tr(
                            "Build an ordered path from existing engagement relationships. "
                            "Only validated evidence with immutable task artifacts "
                            "can confirm transitions."
                        ),
                        id="attack-path-intro",
                    )
                    yield DataTable(id="attack-path-table", cursor_type="row")
                    yield Label(self._tr("Draft path transitions"), id="attack-path-draft-label",
                        classes="field-label")
                    yield DataTable(id="attack-path-draft-table")
                    with Horizontal():
                        yield Select([], allow_blank=True,
                            prompt=self._tr("Select relationship"), id="attack-path-relationship")
                        yield Button(self._tr("Add transition"), id="attack-path-add-edge")
                        yield Button(self._tr("Undo last transition"), id="attack-path-undo-edge")
                        yield Button(self._tr("Clear draft"), id="attack-path-clear")
                    yield Input(
                        placeholder=self._tr("Declared terminal impact objective"),
                        id="attack-path-impact",
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Create path claim"), id="attack-path-create",
                            variant="primary")
                        yield Button(self._tr("Evaluate selected path"), id="attack-path-evaluate",
                            variant="success", disabled=True)
                    yield Static("", id="attack-path-details", classes="view-panel")
                    yield Label(self._tr("Path evidence history"), id="attack-path-evidence-label",
                        classes="field-label")
                    yield DataTable(id="attack-path-evidence-table")
                    yield Button(
                        self._tr("Add evidence record"), id="attack-path-evidence-new",
                        variant="primary", disabled=True,
                    )
                    with Vertical(id="attack-path-evidence-form", classes="editor hidden"):
                        yield Select(
                            [], prompt=self._tr("Select evidence subject"),
                            allow_blank=True, id="attack-path-evidence-subject",
                        )
                        yield Select(
                            [
                                (self._tr("Observation"), "observation"),
                                (self._tr("Validation"), "validation"),
                                (self._tr("Contradiction"), "contradiction"),
                                (self._tr("Review"), "review"),
                            ],
                            value="observation", allow_blank=False,
                            id="attack-path-evidence-kind",
                        )
                        yield Select(
                            [
                                (self._tr("Observed"), "observed"),
                                (self._tr("Validated"), "validated"),
                                (self._tr("Contradicted"), "contradicted"),
                                (self._tr("Inconclusive"), "inconclusive"),
                            ],
                            value="observed", allow_blank=False,
                            id="attack-path-evidence-outcome",
                        )
                        yield Input(value="manual", placeholder=self._tr("Evidence source"),
                            id="attack-path-evidence-source")
                        yield Input(placeholder=self._tr("Source version (optional)"),
                            id="attack-path-evidence-version")
                        yield Input(value="operator", placeholder=self._tr("Actor"),
                            id="attack-path-evidence-actor")
                        yield Input(placeholder=self._tr("Task ID (required for validation)"),
                            id="attack-path-evidence-task")
                        yield Input(placeholder=self._tr("Immutable Task Artifact ID"),
                            id="attack-path-evidence-artifact")
                        yield Input(placeholder=self._tr("Artifact SHA-256"),
                            id="attack-path-evidence-sha256")
                        yield Input(placeholder=self._tr("Source reference (optional)"),
                            id="attack-path-evidence-ref")
                        yield Input(placeholder=self._tr("Observed at (ISO-8601, optional)"),
                            id="attack-path-evidence-observed-at")
                        yield Input(value="{}", placeholder=self._tr("Additional context JSON"),
                            id="attack-path-evidence-context")
                        yield Input(
                            placeholder=self._tr("Supersedes evidence record ID (optional)"),
                            id="attack-path-evidence-supersedes",
                        )
                        yield Static(
                            self._tr(
                                "Validated evidence requires a succeeded in-scope Task and "
                                "an immutable Task Artifact whose SHA-256 is verified."
                            ),
                            id="attack-path-evidence-note",
                        )
                        with Horizontal(classes="workflow-actions"):
                            yield Button(
                                self._tr("Append evidence record"),
                                id="attack-path-evidence-save", variant="success",
                            )
                            yield Button(
                                self._tr("Cancel"), id="attack-path-evidence-cancel"
                            )
                    with Vertical(id="asset-relationship-form", classes="editor hidden"):
                        yield Label(self._tr("Target asset"), id="asset-relationship-target-label")
                        yield Select([], prompt=self._tr("Target asset"), allow_blank=True,
                            id="asset-relationship-target")
                        yield Label(
                            self._tr("Relationship type"), id="asset-relationship-type-label"
                        )
                        yield Select(
                            [
                                (self._tr(label.replace("_", " ").title()), label)
                                for label in (
                            "contains_component", "runs_component", "serves_application",
                            "hosts_service", "depends_on", "runs_image", "runs_on_host",
                            "has_manifest", "describes_image", "contains_node",
                            "contains_namespace", "contains_resource", "owns_workload",
                            "manages_pod", "schedules_pod", "selects_pod", "routes_to_pod",
                        )], value="depends_on", allow_blank=False, id="asset-relationship-type")
                        yield Label(
                            self._tr("Relationship source"), id="asset-relationship-source-label"
                        )
                        yield Input(value="manual", placeholder=self._tr("Relationship source"),
                            id="asset-relationship-source")
                        yield Label(
                            self._tr("Relationship evidence reference"),
                            id="asset-relationship-ref-label",
                        )
                        yield Input(placeholder=self._tr("Relationship evidence reference"),
                            id="asset-relationship-ref")
                        yield Label(
                            self._tr("Confidence"), id="asset-relationship-confidence-label"
                        )
                        yield Select(
                            [
                                (self._tr(x.title()), x)
                                for x in ("high", "medium", "low", "unverified")
                            ],
                            value="medium", allow_blank=False, id="asset-relationship-confidence")
                        yield Input(
                            value="{}",
                            placeholder=self._tr("Relationship evidence JSON object"),
                            id="asset-relationship-evidence",
                        )
                        yield Input(placeholder=self._tr("Observed at (ISO-8601, optional)"),
                            id="asset-relationship-observed-at")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="asset-relationship-created-by")
                        with Horizontal():
                            yield Button(
                                self._tr("Save relationship"), id="asset-relationship-save",
                                variant="success")
                            yield Button(self._tr("Cancel"), id="asset-relationship-cancel")
                    yield Label(self._tr("Scanner evidence artifacts"),
                        id="evidence-artifacts-title", classes="section-title")
                    with Horizontal():
                        yield Input(placeholder="Path to scanner output file", id="evidence-file")
                        yield Select(
                            [(x.replace("_", " ").upper(), x) for x in (
                                "auto", "nmap", "nmap_xml", "nmap_grepable", "nessus_xml",
                                "zap_xml", "nuclei_jsonl", "nuclei_json", "nuclei_text",
                                "sarif", "trivy_json", "sqlmap_text", "whatweb_json",
                                "masscan_json", "openvas_xml", "nikto_text", "burp_xml",
                                "grype_json", "osv_scanner_json", "cyclonedx_json", "spdx_json",
                            )],
                            value="auto", allow_blank=False, id="evidence-format",
                        )
                        yield Button("Import artifact", id="evidence-import", variant="success")
                    yield Static(
                        self._tr(
                            "Scanner imports are parsed locally; online enrichment is not run. "
                            "Original scanner bytes are retained as immutable report evidence "
                            "with SHA-256 integrity verification."
                        ),
                        id="evidence-import-note",
                    )
                    yield DataTable(id="evidence-report-table", cursor_type="row")
                    yield Static("", id="evidence-report-details")
                with Vertical(id="attack-graph-view", classes="hidden"):
                    yield Label(
                        self._tr("Attack Graph"),
                        id="attack-graph-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr(
                            "Engagement-scoped evidence-derived graph; "
                            "inventory relationships are not proof."
                        ),
                        id="attack-graph-intro",
                    )
                    with Horizontal(classes="workflow-actions"):
                        yield Input(
                            placeholder=self._tr("Search graph nodes, edges and paths"),
                            id="attack-graph-search",
                        )
                        yield Select(
                            [
                                (self._tr("All edge states"), "all"),
                                ("Observed", "observed"),
                                ("Validated", "validated"),
                                ("Contradicted", "contradicted"),
                                ("Inconclusive", "inconclusive"),
                            ],
                            value="all",
                            allow_blank=False,
                            id="attack-graph-edge-state",
                        )
                        yield Select(
                            [
                                (self._tr("All path states"), "all"),
                                ("Hypothesized", "hypothesized"),
                                ("Partially confirmed", "partially_confirmed"),
                                ("Confirmed", "confirmed"),
                                ("Rejected", "rejected"),
                                ("Inconclusive", "inconclusive"),
                            ],
                            value="all",
                            allow_blank=False,
                            id="attack-graph-path-state",
                        )
                        yield Button(
                            self._tr("Apply filters"),
                            id="attack-graph-apply-filters",
                        )
                        yield Button(
                            self._tr("Refresh Attack Graph"),
                            id="attack-graph-refresh",
                            variant="primary",
                        )
                    yield Static("", id="attack-graph-summary", classes="view-panel")
                    yield Label(
                        self._tr("Campaign discovery"),
                        id="campaign-discovery-title",
                        classes="section-title",
                    )
                    yield Static("", id="campaign-discovery-summary", classes="view-panel")
                    with Horizontal(classes="workflow-actions"):
                        yield Select(
                            [],
                            allow_blank=True,
                            prompt="Compare baseline revision",
                            id="campaign-discovery-baseline-revision",
                        )
                        yield Button(
                            "Compare with latest",
                            id="campaign-discovery-compare",
                            disabled=True,
                        )
                    yield Static("", id="campaign-discovery-history", classes="view-panel")
                    yield Static("", id="campaign-discovery-diff", classes="view-panel")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(
                            self._tr("Refresh campaign discovery"),
                            id="campaign-discovery-refresh",
                        )
                        yield Button(
                            self._tr("Open selected operation"),
                            id="campaign-discovery-open",
                            variant="primary",
                            disabled=True,
                        )
                    yield DataTable(id="campaign-discovery-coverage-table")
                    yield DataTable(
                        id="campaign-discovery-actions-table",
                        cursor_type="row",
                    )
                    yield Static(
                        self._tr(
                            "Select a candidate to inspect evidence and open it in Core Planner."
                        ),
                        id="campaign-discovery-details",
                        classes="view-panel",
                    )
                    yield Label(self._tr("Nodes"), id="attack-graph-nodes-title",
                        classes="section-title")
                    yield DataTable(id="attack-graph-nodes-table", cursor_type="row")
                    yield Label(self._tr("Edges"), id="attack-graph-edges-title",
                        classes="section-title")
                    yield DataTable(id="attack-graph-edges-table", cursor_type="row")
                    yield Label(self._tr("Path claims"), id="attack-graph-paths-title",
                        classes="section-title")
                    yield DataTable(id="attack-graph-paths-table", cursor_type="row")
                    yield Label(
                        self._tr("Evidence records"),
                        id="attack-graph-evidence-title",
                        classes="section-title",
                    )
                    yield DataTable(id="attack-graph-evidence-table")
                    yield Static(
                        self._tr("Select an asset, edge or path to inspect its evidence state."),
                        id="attack-graph-details",
                        classes="view-panel",
                    )
                with Vertical(id="findings-view", classes="hidden"):
                    yield Label(self._tr("Findings"), id="findings-title", classes="section-title")
                    yield Static(self._tr("Select a finding to inspect its lifecycle."),
                        id="finding-details")
                    yield DataTable(id="finding-table", cursor_type="row")
                    with Horizontal():
                        yield Select([(self._tr(x.replace("_", " ").title()), x) for x in (
                            "new", "confirmed", "false_positive", "accepted", "fixed"
                        )], value="confirmed", allow_blank=False, id="finding-status")
                        yield Input(placeholder="Audit note (optional)", id="finding-note")
                        yield Button(self._tr("Update finding"), id="finding-update",
                            variant="primary", disabled=True)
                    yield Label(self._tr("Finding events"), id="finding-events-title",
                        classes="section-title")
                    yield DataTable(id="finding-events-table")
                with Vertical(id="recommendations-view", classes="hidden"):
                    yield Label(self._tr("Recommendations"), id="recommendations-title",
                        classes="section-title")
                    yield Static(self._tr("Select a recommendation to update its lifecycle."),
                        id="recommendation-details")
                    yield DataTable(id="recommendation-table", cursor_type="row")
                    with Horizontal():
                        yield Select([(self._tr(x.title()), x) for x in (
                            "suggested", "executed", "inconclusive", "completed"
                        )], value="suggested", allow_blank=False, id="recommendation-status")
                        yield Button(self._tr("Update recommendation"), id="recommendation-update",
                            variant="primary", disabled=True)
                with Vertical(id="inventory-view", classes="hidden"):
                    yield Label(self._tr("Container & Kubernetes"), id="inventory-title",
                        classes="section-title")
                    yield Label(self._tr("Docker container inventory"), id="docker-container-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Path to Docker container inspect JSON"),
                            id="docker-container-file")
                        yield Input(placeholder=self._tr("Source name (optional)"),
                            id="docker-container-source-name")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="docker-container-created-by")
                        yield Button(self._tr("Import containers"), id="docker-container-import",
                            variant="success")
                    yield Label(self._tr("Docker image inventory"), id="docker-image-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Path to Docker image inspect JSON"),
                            id="docker-image-file")
                        yield Input(placeholder=self._tr("Source name (optional)"),
                            id="docker-image-source-name")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="docker-image-created-by")
                        yield Button(self._tr("Import images"), id="docker-image-import",
                            variant="success")
                    yield Label(
                        self._tr(
                            "Paste Docker/Kubernetes inventory JSON when the corresponding "
                            "file path is empty."
                        ),
                        id="inventory-paste-label",
                    )
                    yield TextArea(id="inventory-paste", soft_wrap=True)
                    yield Label(self._tr("Kubernetes inventory and RBAC"), id="k8s-inventory-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(
                            placeholder=self._tr("Explicit cluster ID"), id="k8s-cluster-id"
                        )
                        yield Input(placeholder=self._tr("Cluster display name (optional)"),
                            id="k8s-cluster-name")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Path to Kubernetes inventory JSON"),
                            id="k8s-inventory-file")
                        yield Input(placeholder=self._tr("Source name (optional)"),
                            id="k8s-source-name")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="k8s-created-by")
                        yield Button(self._tr("Review RBAC"), id="k8s-rbac-review")
                        yield Button(self._tr("Import Kubernetes"), id="k8s-inventory-import",
                            variant="success")
                    yield Static("", id="k8s-rbac-summary")
                    yield Label(self._tr("Temporal assessment and workload comparison"),
                        id="k8s-assessment-title", classes="section-title")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Previous snapshot JSON"),
                            id="k8s-previous-file")
                        yield Input(placeholder=self._tr("Current snapshot JSON"),
                            id="k8s-current-file")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Kubernetes Audit Events JSON"),
                            id="k8s-audit-file")
                        yield Input(placeholder=self._tr("Previous capture time (ISO-8601)"),
                            id="k8s-previous-time")
                        yield Input(placeholder=self._tr("Current capture time (ISO-8601)"),
                            id="k8s-current-time")
                    with Horizontal():
                        yield Button(self._tr("Compare workloads"), id="k8s-workload-diff")
                        yield Button(self._tr("Preview full assessment"), id="k8s-assess-preview")
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="k8s-assessment-created-by")
                        yield Input(placeholder=self._tr("Type SAVE to persist immutable analysis"),
                            id="k8s-save-confirm")
                        yield Button(self._tr("Analyze and save"), id="k8s-assess-save",
                            variant="success")
                    yield Static("", id="k8s-assessment-summary")
                    yield Label(self._tr("Kubernetes assessment history"),
                        id="k8s-history-title", classes="section-title")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Filter history by cluster ID"),
                            id="k8s-history-cluster-filter")
                        yield Input(value="100", placeholder=self._tr("History limit"),
                            id="k8s-history-limit")
                        yield Button(self._tr("Refresh history"), id="k8s-history-refresh")
                    yield DataTable(id="k8s-history-table", cursor_type="row")
                    yield Static(
                        self._tr("Select an analysis to inspect its integrity-checked details."),
                        id="k8s-analysis-details")
                with Vertical(id="planner-view", classes="hidden"):
                    yield Label(
                        self._tr("Core Planner"),
                        id="planner-title",
                        classes="section-title",
                    )
                    yield Static(
                        self._tr(
                            "Choose any supported operation and lifecycle entry point. "
                            "Planning is analysis-only; it never executes a tool."
                        ),
                        id="planner-intro",
                    )
                    yield Label(
                        self._tr("Starting asset type"),
                        id="planner-discovery-type-label",
                    )
                    with Horizontal():
                        yield Select(
                            [
                                (self._tr("IP address"), "ip_address"),
                                (self._tr("Network"), "network"),
                                (self._tr("Hostname"), "hostname"),
                                (self._tr("Domain"), "domain"),
                                (self._tr("Web URL"), "url"),
                                (self._tr("Source repository"), "source_repository"),
                                (self._tr("Source archive"), "source_archive"),
                                (self._tr("SBOM document"), "sbom_document"),
                                (self._tr("Mobile application"), "mobile_application"),
                                (self._tr("Wi-Fi network"), "wifi"),
                                (self._tr("Bluetooth device"), "bluetooth"),
                                (self._tr("Linux host"), "linux_host"),
                                (self._tr("Windows host"), "windows_host"),
                                (self._tr("Cloud account"), "cloud_account"),
                                (self._tr("Container image"), "container_image"),
                                (self._tr("Database instance"), "database_instance"),
                                (self._tr("IoT device"), "iot_device"),
                                (self._tr("Firmware image"), "firmware_image"),
                                (self._tr("Network appliance"), "network_appliance"),
                                (self._tr("Manual evidence"), "manual_evidence"),
                                (self._tr("Kubernetes cluster"), "k8s_cluster"),
                                (self._tr("Kubernetes node"), "k8s_node"),
                                (self._tr("Kubernetes namespace"), "k8s_namespace"),
                                (self._tr("Kubernetes workload"), "k8s_workload"),
                                (self._tr("Kubernetes pod"), "k8s_pod"),
                                (self._tr("Kubernetes service"), "k8s_service"),
                            ],
                            value="ip_address",
                            allow_blank=False,
                            id="planner-discovery-type",
                        )
                        yield Button(
                            self._tr("Discover operations"),
                            id="planner-discover",
                            variant="primary",
                        )
                    yield Label(self._tr("Operation"), id="planner-operation-label")
                    yield Select(
                        [
                            (self._tr(str(item["title"])), item["operation_id"])
                            for item in self.operation_loader()
                        ],
                        # Discovery can legitimately return zero compatible operations
                        # for a recognized domain. Keep the selector empty/blankable rather
                        # than crashing the entire TUI while presenting that state.
                        allow_blank=True,
                        id="planner-operation",
                    )
                    yield Label(self._tr("Lifecycle entry point"), id="planner-entry-label")
                    yield Select([], allow_blank=True, id="planner-entry-point")
                    yield Label(self._tr("Required operator inputs"), id="planner-inputs-label",
                        classes="section-title")
                    yield Label(self._tr("Trusted evidence artifact (optional)"),
                        id="planner-evidence-source-label")
                    yield Select(
                        [], allow_blank=True,
                        prompt=self._tr("Select a persisted evidence artifact"),
                        id="planner-evidence-source",
                    )
                    for index in range(4):
                        yield Input(id=f"planner-input-{index}")
                    with Horizontal():
                        yield Button(self._tr("Preview plan"), id="planner-preview",
                            variant="primary")
                        yield Button(self._tr("Refresh campaign"), id="planner-campaign-refresh")
                        yield Button(
                            self._tr("Review campaign discovery"),
                            id="planner-discovery-return",
                        )
                        yield Button(self._tr("Save plan"), id="planner-save",
                            variant="success", disabled=True)
                        yield Button(self._tr("Refresh history"), id="planner-history-refresh")
                    with Horizontal():
                        yield Button(
                            self._tr("Preview manual command"),
                            id="planner-manual-preview",
                        )
                        yield Button(
                            self._tr("Import operator output"),
                            id="planner-manual-import",
                            disabled=True,
                        )
                    yield Static("", id="planner-preview-details")
                    yield Label(self._tr("Saved plan history"), id="planner-history-title",
                        classes="section-title")
                    yield DataTable(id="planner-history-table", cursor_type="row")
                    yield Label(self._tr("Task handoff"), id="planner-handoff-title",
                        classes="section-title")
                    yield Select([], allow_blank=True, prompt=self._tr("Select a saved plan"),
                        id="planner-plan-select")
                    with Horizontal():
                        yield Input(placeholder=self._tr("Task target"), id="planner-target")
                        yield Select(
                            [], allow_blank=True,
                            prompt=self._tr("Select a tool for Task handoff"),
                            id="planner-tool-select",
                        )
                    with Horizontal():
                        yield Input(value="operator", placeholder=self._tr("Created by"),
                            id="planner-actor")
                        yield Select(
                            [(self._tr("Approval required"), "true"),
                             (self._tr("No additional approval"), "false")],
                            value="false", allow_blank=False, id="planner-approval",
                        )
                        yield Select(
                            [(self._tr("Third-party unknown"), "unknown"),
                             (self._tr("Third-party: yes"), "true"),
                             (self._tr("Third-party: no"), "false")],
                            value="unknown", allow_blank=False, id="planner-third-party",
                        )
                    with Horizontal():
                        yield Label(self._tr("Task priority"))
                        yield Select(
                            [
                                (self._tr("Low priority"), "25"),
                                (self._tr("Normal priority"), "50"),
                                (self._tr("High priority"), "75"),
                                (self._tr("Critical priority"), "100"),
                            ],
                            value="50", allow_blank=False, id="planner-priority",
                        )
                    yield Button(self._tr("Create Task from saved plan"), id="planner-handoff",
                        variant="warning")
                    yield Static("", id="planner-handoff-guide")
                    yield Static("", id="planner-task-results")
                    yield Label(self._tr("Artifact review"), id="planner-review-title",
                        classes="section-title")
                    yield Select(
                        [], allow_blank=True,
                        prompt=self._tr("Select a verified Task artifact"),
                        id="planner-artifact-select")
                    with Horizontal():
                        yield Select(
                            [(self._tr("Accept as evidence"), "accepted"),
                             (self._tr("Reject"), "rejected")],
                            value="rejected", allow_blank=False, id="planner-review-decision",
                        )
                        yield Select([], allow_blank=True, prompt=self._tr("Evidence category"),
                            id="planner-evidence-category")
                    with Horizontal():
                        yield Input(value="operator", placeholder=self._tr("Reviewer"),
                            id="planner-review-actor")
                        yield Input(
                            placeholder=self._tr("Review rationale"),
                            id="planner-review-rationale",
                        )
                    yield Button(self._tr("Record artifact review"), id="planner-review-save",
                        variant="success")
                    yield Static("", id="planner-review-history")

                with Vertical(id="tasks-view", classes="hidden"):
                    yield Label(
                        self._tr("Task Manager"),
                        id="tasks-title",
                        classes="section-title",
                    )
                    yield Static(self._tr(
                        "Engagement-scoped task queue. Dispatch remains Worker-controlled."
                    ), id="tasks-intro")
                    yield Static("", id="tasks-overview")
                    yield Static("", id="tasks-graph")
                    with Horizontal(id="tasks-toolbar"):
                        yield Select(
                            [(self._tr("All statuses"), "all"),
                             (self._tr("awaiting_operator"), "awaiting_operator"),
                             (self._tr("awaiting_approval"), "awaiting_approval"),
                             (self._tr("queued"), "queued"),
                             (self._tr("running"), "running"),
                             (
                                 self._tr("cancellation_requested"),
                                 "cancellation_requested",
                             ),
                             (self._tr("succeeded"), "succeeded"),
                             (self._tr("failed"), "failed"),
                             (self._tr("cancelled"), "cancelled"),
                             (self._tr("blocked"), "blocked")],
                            value="all", allow_blank=False, id="tasks-status-filter",
                        )
                        yield Select(
                            [],
                            allow_blank=True,
                            prompt=self._tr("Select a Task"),
                            id="tasks-select",
                        )
                        yield Button(
                            self._tr("Refresh queue"),
                            id="tasks-refresh",
                            variant="primary",
                        )
                    yield Static("", id="tasks-detail")
                    with Horizontal(id="tasks-dependency-toolbar"):
                        yield Input(
                            placeholder=self._tr(
                                "Enter prerequisite Task IDs separated by commas or spaces"
                            ),
                            id="tasks-dependency-ids",
                        )
                        yield Button(
                            self._tr("Attach prerequisites"),
                            id="tasks-dependencies-add",
                            variant="warning",
                        )
                    yield Static("", id="tasks-dependencies")
                    yield Static("", id="tasks-result")
                    with Horizontal(id="tasks-worker-toolbar"):
                        yield Button(
                            self._tr("Run Worker once"),
                            id="tasks-worker-run-once",
                            variant="primary",
                        )
                        yield Static("", id="tasks-worker-status")
                    with Horizontal():
                        yield Select(
                            [(self._tr("Approve"), "approve"),
                             (self._tr("Start manually"), "operator_start"),
                             (self._tr("Cancel"), "cancel"),
                             (self._tr("Retry"), "retry")],
                            allow_blank=True, prompt=self._tr("Select an action"),
                            id="tasks-action")
                        yield Input(value="operator", placeholder=self._tr("Actor"),
                            id="tasks-actor")
                        yield Input(
                            placeholder=self._tr("Retry reason (required for retry)"),
                            id="tasks-retry-reason",
                        )
                        yield Checkbox(
                            self._tr(
                                "I acknowledge the previous attempt may have completed externally"
                            ),
                            value=False,
                            id="tasks-retry-acknowledge",
                        )
                        yield Button(self._tr("Apply action"), id="tasks-apply",
                            variant="warning")
                    yield Label(
                        self._tr("Task events"),
                        id="tasks-events-title",
                        classes="section-title",
                    )
                    yield Static("", id="tasks-events")
                    yield Label(
                        self._tr("Task artifacts"),
                        id="tasks-artifacts-title",
                        classes="section-title",
                    )
                    yield Static("", id="tasks-artifacts")
                    with Horizontal(id="tasks-artifact-export"):
                        yield Select(
                            [],
                            allow_blank=True,
                            prompt=self._tr("Select artifact to export"),
                            id="tasks-artifact-select",
                        )
                        yield Input(
                            placeholder=self._tr("Destination path"),
                            id="tasks-artifact-path",
                        )
                        yield Button(
                            self._tr("Export artifact"),
                            id="tasks-artifact-export-button",
                            disabled=True,
                        )
                    yield Static("", id="tasks-artifact-export-status")

                with Vertical(id="tools-view", classes="hidden"):
                    yield Label(self._tr("Tools"), id="tools-title", classes="section-title")
                    yield Static(
                        self._tr(
                            "The catalog describes declared capabilities. Presence in the "
                            "catalog does not imply execution support."
                        ),
                        id="tools-intro",
                    )
                    with Horizontal():
                        yield Input(
                            placeholder=self._tr("Search tool, ID, domain, action or platform"),
                            id="tools-search")
                        yield Button(self._tr("Search"), id="tools-search-button",
                            variant="primary")
                        yield Button(
                            self._tr("Check installed adapters"),
                            id="tools-status-check",
                        )
                    yield Static(
                        self._tr("Adapter status has not been checked in this session."),
                        id="tools-status",
                    )
                    yield DataTable(id="tools-table", cursor_type="row")
                    yield Static(
                        self._tr(
                            "Select a tool to inspect its integration and execution limits."
                        ),
                        id="tools-details", markup=False)
                    with Vertical(id="tools-profile-editor", classes="hidden"):
                        yield Label(
                            self._tr("Tool option profile"),
                            id="tools-profile-editor-title",
                            classes="section-title",
                        )
                        yield Select(
                            [],
                            allow_blank=True,
                            prompt=self._tr("Select a native option"),
                            id="tools-option-select",
                        )
                        yield Static("", id="tools-option-description", classes="view-panel")
                        yield Select(
                            [],
                            allow_blank=True,
                            id="tools-option-value-select",
                        )
                        yield Input(
                            placeholder=self._tr("Enter a value or '-' to clear"),
                            id="tools-option-value-input",
                        )
                        yield Button(
                            self._tr("Apply option to profile draft"),
                            id="tools-option-apply",
                        )
                        yield Static("", id="tools-profile-draft", classes="view-panel")
                        yield Select(
                            [],
                            allow_blank=True,
                            prompt=self._tr("Select a saved named preset"),
                            id="tools-named-preset-select",
                        )
                        yield Input(
                            placeholder=self._tr("Named preset name"),
                            id="tools-named-preset-name",
                        )
                        with Horizontal():
                            yield Button(
                                self._tr("Save named preset"),
                                id="tools-named-preset-save",
                            )
                            yield Button(
                                self._tr("Activate preset"),
                                id="tools-named-preset-use",
                            )
                            yield Button(
                                self._tr("Delete preset"),
                                id="tools-named-preset-delete",
                            )
                        with Horizontal():
                            yield Button(
                                self._tr("Save tool profile"),
                                id="tools-profile-save",
                                variant="primary",
                            )
                            yield Button(
                                self._tr("Reset saved profile"),
                                id="tools-profile-reset",
                            )
                    yield Label(self._tr("Prepare supported Nmap task"), id="tools-nmap-form-title",
                        classes="section-title")
                    yield Label(self._tr("Nmap discovery profile"), id="tools-profile-label")
                    yield Select(
                        [
                            (self._tr("Quick TCP · 100 common ports"), "quick_tcp"),
                            (self._tr("Top TCP · 1,000 common ports"), "top_tcp"),
                            (self._tr("SYN TCP · 1,000 common ports"), "syn_tcp"),
                            (self._tr("Full TCP · all 65,535 ports"), "full_tcp"),
                            (self._tr("OS detection · TCP fingerprint"), "os_detection"),
                            (self._tr("NSE · default and safe scripts"), "nse"),
                            (self._tr("Top UDP · 100 common ports"), "top_udp"),
                            (self._tr("Common UDP · selected service ports"), "common_udp"),
                            (self._tr("Combined TCP + UDP · top 100 each"), "tcp_udp"),
                        ],
                        value="quick_tcp",
                        allow_blank=False,
                        id="tools-nmap-profile",
                    )
                    yield Label(
                        self._tr("NSE script selector (comma-separated)"),
                        id="tools-nmap-scripts-label",
                    )
                    yield Input(
                        value="default,safe",
                        placeholder=self._tr("NSE script selector (comma-separated)"),
                        id="tools-nmap-scripts",
                    )
                    yield Input(
                        placeholder=self._tr(
                            "Port selection (optional, e.g. 22,80,443 or 1-1024)"
                        ),
                        id="tools-nmap-ports",
                    )
                    yield Select(
                        [(self._tr("Automatic / profile default"), "auto")]
                        + [
                            (f"T{i} · {self._tr(label)}", f"T{i}")
                            for i, label in enumerate(
                                ("Paranoid", "Sneaky", "Polite", "Normal", "Aggressive", "Insane")
                            )
                        ],
                        value="auto",
                        allow_blank=False,
                        id="tools-nmap-timing",
                    )
                    yield Input(
                        placeholder=self._tr("Max retries (optional, 0–10)"),
                        id="tools-nmap-retries",
                    )
                    yield Label(
                        self._tr("Additional native Nmap flags"),
                        classes="field-label",
                    )
                    for flag_id, label, default in (
                        ("tools-nmap-service-version", "-sV · Service/version detection", "auto"),
                        ("tools-nmap-default-scripts", "-sC · Default NSE scripts", "auto"),
                        ("tools-nmap-os-detection", "-O · OS fingerprinting", "auto"),
                    ):
                        yield Label(self._tr(label))
                        yield Select(
                            [
                                (self._tr("Automatic / profile default"), "auto"),
                                (self._tr("Disabled"), "false"),
                                (self._tr("Enabled"), "true"),
                            ],
                            value=default, allow_blank=False, id=flag_id,
                        )
                    yield Static(
                        self._tr("Enter a target to preview the exact Nmap argv."),
                        id="tools-nmap-argv-preview",
                        classes="view-panel",
                    )
                    yield Input(
                        placeholder=self._tr("Target IP, CIDR or DNS hostname"),
                        id="tools-target",
                    )
                    yield Input(
                        value="operator", placeholder=self._tr("Operator"), id="tools-actor"
                    )
                    yield Select(
                        [(self._tr("Third-party unknown"), "unknown"),
                         (self._tr("Third-party: yes"), "true"),
                         (self._tr("Third-party: no"), "false")],
                        value="unknown", allow_blank=False, id="tools-third-party",
                    )
                    yield Button(self._tr("Create Nmap Task"), id="tools-nmap-prepare",
                        variant="warning", disabled=True)
                    yield Label(self._tr("Prepare Subfinder task"), id="tools-subfinder-title",
                        classes="section-title")
                    yield Input(
                        placeholder=self._tr("Subfinder domain"),
                        id="tools-subfinder-target",
                    )
                    yield Button(
                        self._tr("Create Subfinder Task"),
                        id="tools-subfinder-prepare",
                        variant="warning",
                        disabled=True,
                    )
                    yield Label(self._tr("Prepare HTTPX task"), id="tools-httpx-title",
                        classes="section-title")
                    yield Input(
                        placeholder=self._tr("HTTPX origin URL"),
                        id="tools-httpx-target",
                    )
                    yield Button(
                        self._tr("Create HTTPX Task"),
                        id="tools-httpx-prepare",
                        variant="warning",
                        disabled=True,
                    )
                    yield Label(self._tr("Prepare dnsx task"), id="tools-dnsx-title",
                        classes="section-title")
                    yield Input(
                        placeholder=self._tr("dnsx domain"),
                        id="tools-dnsx-target",
                    )
                    yield Button(
                        self._tr("Create dnsx Task"),
                        id="tools-dnsx-prepare",
                        variant="warning",
                        disabled=True,
                    )
                    yield Label(
                        self._tr("Prepare Nuclei vulnerability scan"),
                        id="tools-nuclei-title",
                        classes="section-title",
                    )
                    yield Input(
                        placeholder=self._tr("Nuclei HTTP(S) target URL or hostname"),
                        id="tools-nuclei-target",
                    )
                    yield Button(
                        self._tr("Create Nuclei Task"),
                        id="tools-nuclei-prepare",
                        variant="warning",
                        disabled=True,
                    )
                    yield Label(
                        self._tr("Prepare external reconnaissance workflow"),
                        id="tools-recon-title",
                        classes="section-title",
                    )
                    yield Input(
                        placeholder=self._tr("Root domain for reconnaissance"),
                        id="tools-recon-domain",
                    )
                    yield Select(
                        [
                            (self._tr("No HTTPS probe"), "no"),
                            (self._tr("Include HTTPS probe"), "yes"),
                        ],
                        value="no",
                        allow_blank=False,
                        id="tools-recon-httpx",
                    )
                    yield Button(
                        self._tr("Queue external reconnaissance"),
                        id="tools-recon-start",
                        variant="warning",
                    )

                with Vertical(id="settings-view", classes="hidden"):
                    yield Label(
                        self._tr("Workspace preferences"),
                        id="settings-title",
                        classes="section-title",
                    )
                    yield Label(self._tr("Workspace language"), id="language-label")
                    yield Static(
                        self._tr("Choose the language used by the interactive workspace."),
                        id="language-description",
                    )
                    with Horizontal(id="language-select"):
                        yield Button(self._tr("English"), id="language-en")
                        yield Button(self._tr("Russian"), id="language-ru")
                    yield Label(self._tr("Color theme"), id="settings-theme-label")
                    yield Select(
                        [(self._tr("Default"), "auto"), (self._tr("Dark"), "dark"),
                         (self._tr("Light"), "light")],
                        value=self.workspace_theme, allow_blank=False, id="settings-theme",
                    )
                    yield Label(self._tr("Result density"), id="settings-output-label")
                    yield Select(
                        [(self._tr("Detailed"), "detailed"), (self._tr("Compact"), "compact")],
                        value=self.output_style, allow_blank=False, id="settings-output-style",
                    )
                    yield Button(self._tr("Save workspace settings"), id="settings-save",
                        variant="success")
                    yield Static(self._tr(
                        "Preferences are local to this workstation; secrets are not stored here."
                    ), id="settings-note")
                with Vertical(id="reports-view", classes="hidden"):
                    yield Label(self._tr("Reports & History"), id="reports-title",
                        classes="section-title")
                    yield Static("", id="reports-overview")
                    with Horizontal():
                        yield Select(
                            [(self._tr("Active Engagement"), "active"),
                             (self._tr("All reports"), "all")],
                            value="active", allow_blank=False, id="reports-filter",
                        )
                        yield Button(self._tr("Refresh reports"), id="reports-refresh",
                            variant="primary")
                    yield DataTable(id="reports-table", cursor_type="row")
                    yield Static(self._tr("Select a report to inspect its saved results."),
                        id="report-detail")
                    with Horizontal():
                        yield Input(id="report-export-path",
                            placeholder=self._tr("Export selected report to JSON path"))
                        yield Button(self._tr("Export report"), id="report-export",
                            variant="primary", disabled=True)
                    yield Label(self._tr("Compare two reports"), id="reports-compare-title",
                        classes="section-title")
                    with Horizontal():
                        yield Select([], allow_blank=True, prompt=self._tr("Earlier report"),
                            id="reports-before")
                        yield Select([], allow_blank=True, prompt=self._tr("Later report"),
                            id="reports-after")
                        yield Button(self._tr("Compare"), id="reports-compare",
                            variant="primary")
                    yield Static("", id="reports-compare-result")
                    yield Label(
                        self._tr("Engagement report"),
                        id="engagement-report-title",
                        classes="section-title",
                    )
                    with Horizontal():
                        yield Button(
                            self._tr("Build engagement report"),
                            id="engagement-report-build",
                            variant="primary",
                        )
                        yield Input(
                            placeholder=self._tr("Export engagement report to JSON path"),
                            id="engagement-report-export-path",
                        )
                        yield Button(
                            self._tr("Export engagement report"),
                            id="engagement-report-export",
                            disabled=True,
                        )
                    yield Static(
                        self._tr(
                            "Build a read-only evidence-linked snapshot for the active Engagement."
                        ),
                        id="engagement-report-details",
                        classes="view-panel",
                    )
                with Vertical(id="timeline-view", classes="hidden"):
                    yield Label(self._tr("Engagement Timeline"), id="timeline-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(value="200", id="timeline-limit",
                            placeholder=self._tr("Event limit (1–500)"))
                        yield Select(
                            [(self._tr("All event types"), "all")]
                            + [(self._tr(item.replace("_", " ").title()), item) for item in (
                                "report_saved", "task_event", "scope_decision",
                                "asset_observed", "finding_lifecycle", "evidence_recorded",
                                "attack_path_claimed",
                            )],
                            value="all", allow_blank=False, id="timeline-type-filter",
                        )
                    with Horizontal():
                        yield Input(placeholder=self._tr("Search timeline events"),
                            id="timeline-search")
                        yield Button(self._tr("Apply timeline filters"), id="timeline-refresh",
                            variant="primary")
                    yield DataTable(id="timeline-table", cursor_type="row")
                    yield Static(self._tr("Select an event to inspect its provenance."),
                        id="timeline-detail")
                with Vertical(id="kb-view", classes="hidden"):
                    yield Label(self._tr("Knowledge Base"), id="kb-title",
                        classes="section-title")
                    yield Static(self._tr(
                        "Offline reference library. Reading articles does not change "
                        "assessment state."
                    ), id="kb-intro")
                    with Horizontal():
                        yield Select([], allow_blank=True, id="kb-category")
                        yield Input(placeholder=self._tr("Search articles"), id="kb-search")
                        yield Button(self._tr("Search"), id="kb-search-button",
                            variant="primary")
                    yield DataTable(id="kb-table", cursor_type="row")
                    yield Static("", id="kb-article")
                    yield Static("", id="kb-sources")
                    with Horizontal():
                        yield Button(self._tr("Validate Knowledge Base"), id="kb-validate")
                        yield Static("", id="kb-validation")
                with Vertical(id="adapters-view", classes="hidden"):
                    yield Label(self._tr("Adapter management"), id="adapters-title",
                        classes="section-title")
                    yield Static(self._tr(
                        "This inventory reports registered capabilities; it does not enable "
                        "or execute tools. Only explicitly implemented adapters are executable."
                    ), id="adapters-intro")
                    yield Button(self._tr("Refresh adapters"), id="adapters-refresh",
                        variant="primary")
                    yield DataTable(id="adapters-table", cursor_type="row")
                    yield Static("", id="adapter-detail")
                with Vertical(id="diagnostics-view", classes="hidden"):
                    yield Label(self._tr("Diagnostics & Backups"), id="diagnostics-title",
                        classes="section-title")
                    yield Static(self._tr(
                        "Read-only environment checks. Credential values are never displayed."
                    ), id="diagnostics-summary")
                    yield Button(self._tr("Run diagnostics"), id="diagnostics-run",
                        variant="primary")
                    yield DataTable(id="diagnostics-table")
                    yield Label(self._tr("Database backup"), id="backup-title",
                        classes="section-title")
                    yield Input(placeholder=self._tr("Destination .dump file path"),
                        id="backup-path")
                    yield Input(placeholder=self._tr("Type BACKUP to confirm"),
                        id="backup-confirm")
                    with Horizontal():
                        yield Button(self._tr("Create PostgreSQL backup"), id="backup-create",
                            variant="warning")
                        yield Button(self._tr("Verify backup"), id="backup-verify")
                    yield Static("", id="backup-summary")
                with Vertical(id="help-view", classes="hidden"):
                    yield Label(self._tr("Help & keyboard shortcuts"), id="help-title",
                        classes="section-title")
                    yield Static("", id="help-content")
                yield Static("", id="workspace-notice")
        yield Footer()

    def on_mount(self) -> None:
        theme_type = importlib.import_module("textual.theme").Theme
        self.register_theme(theme_type(
            name="aptt-dark",
            primary="#651B2A",
            secondary="#8A3548",
            accent="#A83A50",
            foreground="#E8E6E8",
            background="#0B0D12",
            surface="#15151B",
            panel="#111116",
            success="#347A55",
            warning="#9B7134",
            error="#B0445A",
            dark=True,
            variables={
                "footer-key-foreground": "#FFF4F5",
                "footer-key-background": "#651B2A",
                "input-selection-background": "#A83A50 38%",
                "block-cursor-text-style": "bold",
            },
        ))
        self.register_theme(theme_type(
            name="aptt-light",
            primary="#651B2A",
            secondary="#8A3548",
            accent="#A83A50",
            foreground="#211B1E",
            background="#F4F1F2",
            surface="#FFFFFF",
            panel="#EAE4E7",
            success="#276343",
            warning="#875C1B",
            error="#9C2D45",
            dark=False,
            variables={
                "footer-key-foreground": "#FFF4F5",
                "footer-key-background": "#651B2A",
                "input-selection-background": "#A83A50 24%",
                "block-cursor-text-style": "bold",
            },
        ))
        self.theme = "aptt-light" if self.workspace_theme == "light" else "aptt-dark"
        self.query_one("#poc-table", DataTable).add_columns(
            "Title", "Language", "Origin", "Revision", "Updated"
        )
        self.query_one("#poc-revision-table", DataTable).add_columns(
            "Revision", "SHA-256", "Author", "Created"
        )
        self.query_one("#poc-execution-table", DataTable).add_columns(
            "Status", "Revision", "Created", "Attempt"
        )
        self.query_one("#project-table", DataTable).add_columns(
            "Project", "Status", "Description"
        )
        self.query_one("#engagement-table", DataTable).add_columns(
            "Engagement", "Status", "Objective"
        )
        self.query_one("#strategy-history-table", DataTable).add_columns(
            "Version", "Actor", "Reason", "Created"
        )
        self.query_one("#scope-history-table", DataTable).add_columns("Version", "Created", "Actor",
            "Reason")
        self.query_one("#scope-decisions-table", DataTable).add_columns("Version", "Target",
            "Action", "Decision", "Reason")
        self.query_one("#asset-table", DataTable).add_columns("Type", "Asset", "Observations",
            "Last observed")
        self.query_one("#asset-evidence-table", DataTable).add_columns("Source", "Reference",
            "Confidence", "Observed", "Created by")
        self.query_one("#evidence-record-table", DataTable).add_columns(
            "Subject", "Kind", "Outcome", "Source", "Recorded", "Actor"
        )
        self.query_one("#asset-relationship-table", DataTable).add_columns(
            "From", "Relationship", "To", "Source", "Confidence"
        )
        self.query_one("#access-context-table", DataTable).add_columns(
            "Principal", "Method", "Privilege", "State", "Asset", "Updated"
        )
        self.query_one("#post-access-analysis-table", DataTable).add_columns(
            "Principal", "Asset", "Review", "Basis", "Status"
        )
        self.query_one("#post-access-operation-table", DataTable).add_columns(
            "Session", "Core operation", "Phase", "Status", "Missing prerequisites",
            "Verified evidence lineage",
        )
        self.query_one("#attack-path-table", DataTable).add_columns(
            "Path", "Source", "Terminal", "Impact objective", "State"
        )
        self.query_one("#attack-path-draft-table", DataTable).add_columns(
            "#", "From", "Relationship", "To"
        )
        self.query_one("#campaign-discovery-coverage-table", DataTable).add_columns(
            "Asset type", "Asset", "Domain", "Coverage", "Gap"
        )
        self.query_one("#campaign-discovery-actions-table", DataTable).add_columns(
            "Stage", "Operation", "Asset / Task", "Operation ID", "Task status"
        )
        self.query_one("#attack-graph-nodes-table", DataTable).add_columns(
            "Asset type", "Asset", "Observations"
        )
        self.query_one("#attack-graph-edges-table", DataTable).add_columns(
            "Source", "Relationship", "Target", "State", "Evidence"
        )
        self.query_one("#attack-graph-paths-table", DataTable).add_columns(
            "Source", "Terminal", "Impact objective", "State"
        )
        self.query_one("#attack-graph-evidence-table", DataTable).add_columns(
            "Subject", "Kind", "Outcome", "Source", "Recorded", "Actor",
            "Task", "Artifact", "SHA-256",
        )
        self.query_one("#attack-path-evidence-table", DataTable).add_columns(
            "Subject", "Kind", "Outcome", "Source", "Recorded", "Actor",
            "Task", "Artifact", "SHA-256",
        )
        self.query_one("#evidence-report-table", DataTable).add_columns("ID", "Imported", "Parser",
            "Findings", "Services", "CVEs")
        self.query_one("#finding-table", DataTable).add_columns("Severity", "Title", "Host",
            "Status", "Occurrences")
        self.query_one("#finding-events-table", DataTable).add_columns(
            "From", "To", "Actor", "Note", "Created"
        )
        self.query_one("#recommendation-table", DataTable).add_columns("Priority", "Objective",
            "Target", "Tool", "Status", "Seen")
        self.query_one("#k8s-history-table", DataTable).add_columns(
            "Cluster", "Created", "Capture window", "Analyzer", "Operator"
        )
        self.query_one("#planner-history-table", DataTable).add_columns(
            "Created", "Operation", "Entry point", "Status", "SHA-256"
        )
        self.query_one("#tools-table", DataTable).add_columns(
            "Tool", "Integration", "Execution", "Domains", "Platforms"
        )
        self.query_one("#reports-table", DataTable).add_columns(
            "ID", "Engagement", "Imported", "Parser", "Services", "Findings", "CVEs"
        )
        self.query_one("#timeline-table", DataTable).add_columns(
            "Occurred", "Type", "Entity", "Actor", "Summary"
        )
        self.query_one("#kb-table", DataTable).add_columns(
            "Title", "Status", "Category", "KB ID"
        )
        self.query_one("#adapters-table", DataTable).add_columns(
            "Tool", "Integration", "Execution", "Executable", "Actions", "Platforms"
        )
        self.query_one("#diagnostics-table", DataTable).add_columns(
            "Check", "Status", "Details"
        )
        self.query_one("#planner-evidence-category", Select).display = False
        self.query_one("#planner-evidence-source-label", Label).display = False
        self.query_one("#planner-evidence-source", Select).display = False
        self._refresh_planner_operation_options()
        self._refresh_assessment_stages()
        self._refresh_planner_tool_options()
        self._refresh_tools_catalog()
        self._restore_context()
        # _apply_language performs the initial localized render as well as
        # subsequent locale updates; avoid rebuilding the same tables twice.
        self._apply_language()
        self.set_interval(1.5, self._refresh_stage_activity_live)

    def _refresh_stage_activity_live(self) -> None:
        """Refresh Stage Hub activity while its workspace is visible."""
        try:
            stage_view = self.query_one("#stages-view", Vertical)
        except NoMatches:
            return
        if not stage_view.display:
            return
        self._render_assessment_stage()

    def _restore_context(self) -> None:
        try:
            restored = self.context_service.restore()
        except (OSError, ValueError) as exc:
            self._set_notice(f"Could not restore workspace context: {exc}")
            return
        self.active_project = restored.project
        self.active_engagement = restored.engagement
        restored_context = getattr(restored, "context", None)
        restored_stage = getattr(restored_context, "stage_id", None)
        self.selected_assessment_stage_id = (
            restored_stage
            if restored_stage in {item["stage_id"] for item in _ASSESSMENT_STAGES}
            else "external_reconnaissance"
        )
        self.selected_engagement_id = (
            str(restored.engagement.engagement_id)
            if restored.engagement is not None
            else None
        )
        if restored.notice:
            self._set_notice(restored.notice)
        self._update_context_label()

    def _set_notice(self, message: str) -> None:
        """Keep a testable, stable notice value and render it in the workspace."""
        translated = self._tr(message)
        if self.language == "ru" and translated == message:
            for english, russian in _RU.items():
                if english.endswith(": ") and message.startswith(english):
                    translated = russian + message[len(english):]
                    break
        self.notice = translated
        self.query_one("#workspace-notice", Static).update(translated)

    def _update_context_label(self) -> None:
        project = (
            getattr(self.active_project, "name", None)
            or self._tr("No project selected")
        )
        engagement = (
            getattr(self.active_engagement, "name", None)
            or self._tr("No engagement selected")
        )
        self.query_one("#context", Static).update(
            f"{self._tr('Active workspace')}  /  {project}  /  {engagement}"
        )

    def _refresh_dashboard(self) -> None:
        projects = self.project_loader()
        project_name = getattr(self.active_project, "name", self._tr("None"))
        engagement_name = getattr(self.active_engagement, "name", self._tr("None"))
        self.query_one("#dashboard-summary", Static).update(
            f"{self._tr('Projects')}: {len(projects)}\n"
            f"{self._tr('Active project')}: {project_name}\n"
            f"{self._tr('Active engagement')}: {engagement_name}\n\n"
            f"{self._tr('Choose a section to continue your assessment.')}"
        )

    def _refresh_projects(self) -> None:
        self.query_one("#project-edit", Button).disabled = (
            self.active_project is None or self.active_project.status != "active"
        )
        table = self.query_one("#project-table", DataTable)
        table.clear()
        if self.active_project is None:
            self.query_one("#project-details", Static).update(
                self._tr("Select a project row to make it the active workspace.")
            )
        active_row = None
        for row_index, project in enumerate(self.project_loader()):
            table.add_row(
                project.name,
                self._tr(str(project.status)),
                project.description or "—",
                key=str(project.project_id),
            )
            if (
                self.active_project is not None
                and str(project.project_id) == str(self.active_project.project_id)
            ):
                active_row = row_index
        if active_row is not None:
            table.move_cursor(row=active_row)
            self.call_after_refresh(
                lambda: table.move_cursor(row=active_row)
                if table.is_mounted and table.row_count > active_row
                else None
            )

    def _refresh_engagements(self) -> None:
        table = self.query_one("#engagement-table", DataTable)
        table.clear()
        self.query_one("#engagement-edit", Button).disabled = (
            self.active_engagement is None
            or self.active_engagement.status != "active"
        )
        self.query_one("#engagement-strategy-edit", Button).disabled = (
            self.active_engagement is None
            or self.active_engagement.status != "active"
        )
        if self.query_one("#engagements-view").display:
            self._refresh_stealth_history()
        if self.active_project is None:
            self.query_one("#engagement-details", Static).update(
                self._tr("Select a Project before managing its Engagements.")
            )
            return
        active_row = None
        for row_index, engagement in enumerate(
            self.engagement_loader(str(self.active_project.project_id))
        ):
            table.add_row(
                engagement.name,
                self._tr(str(engagement.status)),
                engagement.objective or "—",
                key=str(engagement.engagement_id),
            )
            if (
                self.active_engagement is not None
                and str(engagement.engagement_id)
                == str(self.active_engagement.engagement_id)
            ):
                active_row = row_index
        if active_row is not None:
            table.move_cursor(row=active_row)
            self.call_after_refresh(
                lambda: table.move_cursor(row=active_row)
                if table.is_mounted and table.row_count > active_row
                else None
            )
        if self.active_engagement is not None:
            self._render_engagement_details(
                self.active_project,
                self.active_engagement,
            )
        else:
            self.query_one("#engagement-details", Static).update(
                f"{self._tr('Project')}: {self.active_project.name}\n"
                f"{self._tr('Select an engagement row to view its configuration.')}"
            )

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        """Selecting a row changes the shared Project or Engagement context."""
        if event.data_table.id == "assessment-stages-table":
            self._select_assessment_stage(str(event.row_key.value))
        elif event.data_table.id == "project-table":
            self._select_project(str(event.row_key.value))
        elif event.data_table.id == "engagement-table":
            self._select_engagement(str(event.row_key.value))
        elif event.data_table.id == "asset-table":
            self._select_asset(str(event.row_key.value))
        elif event.data_table.id == "post-access-operation-table":
            candidate = self._post_access_operation_candidates_by_id.get(
                str(event.row_key.value)
            )
            if candidate is not None:
                operation_id = str(candidate["operation_id"])
                self.query_one("#planner-operation", Select).value = operation_id
                self._configure_planner_operation()
                operation = next(
                    (
                        item for item in self.operation_loader()
                        if item["operation_id"] == operation_id
                    ),
                    None,
                )
                entry_points = list((operation or {}).get("entry_points", []))
                if "*" in entry_points:
                    self.query_one("#planner-entry-point", Select).value = (
                        "post_access_context"
                    )
                requirements = [
                    item for item in (operation or {}).get("prerequisites", [])
                    if item.get("kind") == "input"
                ]
                for index, requirement in enumerate(requirements[:4]):
                    if requirement["key"] == "session_ref":
                        self.query_one(
                            f"#planner-input-{index}", Input
                        ).value = str(candidate["session_id"])
                self.action_show_planner()
                self._set_notice(
                    "Core Planner opened with the selected Access Context reference. "
                    "Review missing evidence before saving any plan."
                )
        elif event.data_table.id == "access-context-table":
            self.selected_access_context_id = str(event.row_key.value)
            self._show_access_context_history(self.selected_access_context_id)
        elif event.data_table.id == "attack-path-table":
            self._select_attack_path(str(event.row_key.value))
        elif event.data_table.id == "campaign-discovery-actions-table":
            self._select_campaign_discovery_action(str(event.row_key.value))
        elif event.data_table.id == "attack-graph-nodes-table":
            self._select_attack_graph_node(str(event.row_key.value))
        elif event.data_table.id == "attack-graph-edges-table":
            self._select_attack_graph_edge(str(event.row_key.value))
        elif event.data_table.id == "attack-graph-paths-table":
            self._select_attack_graph_path(str(event.row_key.value))
        elif event.data_table.id == "evidence-report-table":
            self._select_evidence_report(int(event.row_key.value))
        elif event.data_table.id == "finding-table":
            self._select_finding(str(event.row_key.value))
        elif event.data_table.id == "poc-table":
            self._select_poc(str(event.row_key.value))
        elif event.data_table.id == "poc-revision-table":
            self._select_poc_revision(int(event.row_key.value))
        elif event.data_table.id == "poc-execution-table":
            self._select_poc_execution_attempt(str(event.row_key.value))
        elif event.data_table.id == "recommendation-table":
            self._select_recommendation(str(event.row_key.value))
        elif event.data_table.id == "k8s-history-table":
            self._select_kubernetes_analysis(str(event.row_key.value))
        elif event.data_table.id == "planner-history-table":
            plan_id = str(event.row_key.value)
            self.query_one("#planner-plan-select", Select).value = plan_id
            self._select_operation_plan(plan_id)
        elif event.data_table.id == "tools-table":
            self._select_tool(str(event.row_key.value))
        elif event.data_table.id == "reports-table":
            self._show_report_details(int(event.row_key.value))
        elif event.data_table.id == "timeline-table":
            self._show_timeline_event(str(event.row_key.value))
        elif event.data_table.id == "kb-table":
            self._show_kb_article(str(event.row_key.value))
        elif event.data_table.id == "adapters-table":
            self._show_adapter_details(str(event.row_key.value))

    def _select_project(self, project_id: str) -> None:
        try:
            selected = self.context_service.select(project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be selected: {exc}")
            return
        self._attack_path_draft_relationships.clear()
        self.selected_attack_path_claim_id = None
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = None
        self.selected_assessment_stage_id = "external_reconnaissance"
        self._update_context_label()
        self._render_project_details(selected.project)
        self._refresh_dashboard()
        self._refresh_engagements()
        self._set_notice(f"{self._tr('Selected project')}: {selected.project.name}")
        if self._campaign_setup_pending:
            self.action_show_engagements()
            self._show_engagement_form()
            self._set_notice(
                f"Project selected: {selected.project.name}. Continue campaign setup."
            )

    def _select_engagement(self, engagement_id: str) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before selecting an Engagement.")
            return
        try:
            selected = self.context_service.select(
                str(self.active_project.project_id), engagement_id
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"Engagement could not be selected: {exc}")
            return
        self._attack_path_draft_relationships.clear()
        self.selected_attack_path_claim_id = None
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = str(selected.engagement.engagement_id)
        selected_context = getattr(selected, "context", None)
        selected_stage = getattr(selected_context, "stage_id", None)
        self.selected_assessment_stage_id = (
            selected_stage
            if selected_stage in {item["stage_id"] for item in _ASSESSMENT_STAGES}
            else "external_reconnaissance"
        )
        self._update_context_label()
        self._refresh_dashboard()
        self._render_engagement_details(selected.project, selected.engagement)
        if self.query_one("#engagements-view").display:
            self._refresh_stealth_history()
        self._set_notice(f"{self._tr('Selected engagement')}: {selected.engagement.name}")

    def _refresh_assessment_stages(self) -> None:
        table = self.query_one("#assessment-stages-table", DataTable)
        table.clear(columns=True)
        table.add_columns(
            self._tr("Stage"), self._tr("Status"), self._tr("Campaign progress"),
            self._tr("Available operations")
        )
        progress_by_stage = {}
        engagement_id = self._active_engagement_id()
        if engagement_id is not None:
            try:
                progress_by_stage = {
                    item.stage_id: item for item in self.stage_progress_loader(engagement_id)
                }
            except (OSError, RuntimeError, TypeError, ValueError):
                progress_by_stage = {}
        registered_operations = self.operation_loader()
        for index, stage in enumerate(_ASSESSMENT_STAGES, start=1):
            available = _stage_operation_records(stage, registered_operations)
            table.add_row(
                f"{index:02d} · {self._tr(stage['title'])}",
                self._tr(stage["status"]),
                self._tr(str(getattr(progress_by_stage.get(stage["stage_id"]), "status", "—"))),
                ", ".join(
                    self._tr(str(item["title"])) for item in available
                ) if available else "—",
                key=stage["stage_id"],
            )
        if not any(
            item["stage_id"] == self.selected_assessment_stage_id
            for item in _ASSESSMENT_STAGES
        ):
            self.selected_assessment_stage_id = "external_reconnaissance"
        selected_row = next(
            index for index, item in enumerate(_ASSESSMENT_STAGES)
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        self.call_after_refresh(
            lambda: table.move_cursor(row=selected_row)
            if table.is_mounted and table.row_count > selected_row
            else None
        )
        self._render_assessment_stage()

    def _select_assessment_stage(self, stage_id: str) -> None:
        if not any(item["stage_id"] == stage_id for item in _ASSESSMENT_STAGES):
            return
        if self.active_engagement is not None:
            try:
                self.context_service.select_stage(stage_id)
            except (OSError, ValueError) as exc:
                self._set_notice(f"Assessment stage could not be saved: {exc}")
                return
        self.selected_assessment_stage_id = stage_id
        table = self.query_one("#assessment-stages-table", DataTable)
        selected_row = next(
            index for index, item in enumerate(_ASSESSMENT_STAGES)
            if item["stage_id"] == stage_id
        )
        if table.is_mounted and table.row_count > selected_row:
            table.move_cursor(row=selected_row)
        self._render_assessment_stage()
        self._set_notice(
            f"{self._tr('Selected assessment stage')}: "
            f"{self._tr(next(item['title'] for item in _ASSESSMENT_STAGES
                              if item['stage_id'] == stage_id))}"
        )

    def _render_assessment_stage(self) -> None:
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        available = _stage_operation_records(stage, self.operation_loader())
        detail = (
            f"{self._tr(stage['title'])}\n"
            f"{self._tr(stage['summary'])}\n\n"
            f"{self._tr('Status')}: {self._tr(stage['status'])}\n"
            f"{self._tr(stage['note'])}"
        )
        from vre.application.operation_execution import (
            WORKER_TOOL_BY_OPERATION,
            describe_stealth_strategy,
            format_operation_execution_preview,
        )
        strategy_label = describe_stealth_strategy(
            getattr(self.active_engagement, "stealth_strategy", None)
        )
        if strategy_label:
            detail += (
                "\n\n"
                + self._tr("Stealth Strategy (assessment setting)")
                + f": {strategy_label}"
                + "\n"
                + self._tr(
                    "Effective argv below is adapter-generated; Stealth Strategy "
                    "is not itself a scanner flag preset."
                )
            )
        if available:
            operation_details = []
            for item in available:
                operation_details.append(
                    f"• {self._tr(str(item['title']))} — {item['operation_id']}"
                )
                summary = item.get("summary")
                if summary:
                    operation_details.append(f"  {self._tr(str(summary))}")
                entry_points = item.get("entry_points", ())
                if entry_points:
                    operation_details.append(
                        f"  {self._tr('Entry points')}: {', '.join(map(str, entry_points))}"
                    )
                required_inputs = [
                    prerequisite
                    for prerequisite in item.get("prerequisites", ())
                    if prerequisite.get("kind") == "input"
                ]
                if required_inputs:
                    operation_details.append(
                        f"  {self._tr('Required inputs')}: "
                        + ", ".join(
                            (
                                f"{prerequisite.get('key', '')} — "
                                f"{prerequisite.get('description', '')}"
                            ).rstrip(" —")
                            for prerequisite in required_inputs
                        )
                    )
                required_evidence = [
                    prerequisite
                    for prerequisite in item.get("prerequisites", ())
                    if prerequisite.get("kind") == "evidence"
                ]
                if required_evidence:
                    operation_details.append(
                        f"  {self._tr('Required evidence')}: "
                        + ", ".join(
                            (
                                f"{prerequisite.get('key', '')} — "
                                f"{prerequisite.get('description', '')}"
                            ).rstrip(" —")
                            for prerequisite in required_evidence
                        )
                    )
                profiles = item.get("assessment_profiles", ())
                if profiles:
                    operation_details.append(
                        f"  {self._tr('Assessment profiles')}: "
                        + ", ".join(self._tr(str(profile)) for profile in profiles)
                    )
                action_category = item.get("action_category")
                if action_category:
                    operation_details.append(
                        f"  {self._tr('Action category')}: "
                        f"{self._tr(str(action_category))}"
                    )
                expected_evidence = item.get("expected_evidence", ())
                if expected_evidence:
                    operation_details.append(
                        f"  {self._tr('Produces evidence')}: "
                        + ", ".join(map(str, expected_evidence))
                    )
                tool_id = WORKER_TOOL_BY_OPERATION.get(
                    str(item["operation_id"])
                )
                operation_details.extend(
                    "  " + self._tr(line)
                    for line in format_operation_execution_preview(tool_id)
                )
            detail += (
                "\n\n" + self._tr("Available operations") + ":\n"
                + "\n".join(operation_details)
            )
        else:
            detail += "\n\n" + self._tr(
                "No Core operation is registered for this stage yet; "
                "its dedicated workflow is not implemented."
            )
        self.query_one("#stage-details", Static).update(detail)
        self._render_stage_activity(stage, available)
        stage_operation = self.query_one("#stage-operation", Select)
        self._set_select_options_preserving_value(
            stage_operation,
            [
                (self._tr(str(item["title"])), str(item["operation_id"]))
                for item in available
            ],
        )
        # A newly selected stage must have an actionable default operation.
        # The generic preservation helper intentionally leaves an empty
        # selection untouched, which otherwise makes the planner action a no-op.
        if available and stage_operation.value in (None, Select.NULL):
            stage_operation.value = str(available[0]["operation_id"])
        self.query_one("#stage-open-planner", Button).disabled = not available
        progress = None
        engagement_id = self._active_engagement_id()
        if engagement_id is not None:
            try:
                progress = next(
                    (item for item in self.stage_progress_loader(engagement_id)
                     if item.stage_id == stage["stage_id"]),
                    None,
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                progress = None
        status = getattr(progress, "status", "not_started")
        self.query_one("#stage-progress-start", Button).disabled = (
            engagement_id is None or status == "in_progress"
        )
        self.query_one("#stage-progress-complete", Button).disabled = (
            engagement_id is None or status != "in_progress"
        )
        self.query_one("#stage-progress-skip", Button).disabled = (
            engagement_id is None or status not in {"not_started", "in_progress"}
        )

    def _render_stage_activity(
        self,
        stage: dict[str, Any],
        operations: Sequence[dict[str, Any]],
    ) -> None:
        """Summarize stage plans and shared Engagement records in the Stage Hub."""
        from vre.application.stage_hub import project_stage_activity

        panel = self.query_one("#stage-activity", Static)
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            panel.update(self._tr(
                "No active assessment context. Open this stage to prepare one; "
                "existing records will then appear here."
            ))
            return
        try:
            plans = self.operation_plan_history_loader(engagement_id, limit=100)
            all_tasks = self.task_loader(engagement_id, limit=200)
            all_findings = self.finding_loader(engagement_id)
            all_pocs = [
                item for item in self.poc_loader()
                if getattr(item, "engagement_id", engagement_id)
                in {None, engagement_id}
            ]
            projection = project_stage_activity(
                stage_id=str(stage["stage_id"]),
                operations=operations,
                plans=plans,
                tasks=all_tasks,
                findings=all_findings,
                pocs=all_pocs,
            )
            stage_plans = projection.plans
            tasks = projection.tasks
            findings = projection.findings
            pocs = projection.pocs
            evidence = self.evidence_record_loader(engagement_id)
        except Exception as exc:
            panel.update(f"{self._tr('Could not load stage activity')}: {exc}")
            return

        lines = [
            self._tr("Stage activity · shared Engagement context"),
            (
                f"{self._tr('Stage plans')}: {len(stage_plans)}  ·  "
                f"{self._tr('Tasks')}: {len(tasks)}  ·  "
                f"{self._tr('Findings')}: {len(findings)}  ·  "
                f"{self._tr('Evidence records')}: {len(evidence)}"
            ),
        ]
        if stage_plans:
            latest = stage_plans[0]
            plan = latest.get("plan", {})
            operation = next(
                (
                    item for item in operations
                    if str(item["operation_id"]) == str(latest.get("operation_id"))
                ),
                None,
            )
            title = str(operation["title"]) if operation else str(latest["operation_id"])
            lines.append(
                f"{self._tr('Latest plan')}: {self._tr(title)} · "
                f"{self._tr(str(plan.get('status', 'unknown')))}"
            )
            missing = plan.get("missing_prerequisites", ())
            if missing:
                lines.append(
                    f"{self._tr('Unresolved prerequisites')}: "
                    + ", ".join(str(item.get("key", "")) for item in missing)
                )
        if tasks:
            statuses: dict[str, int] = {}
            for task in tasks:
                status = str(getattr(task, "status", "unknown"))
                statuses[status] = statuses.get(status, 0) + 1
            lines.append(
                f"{self._tr('Task queue')}: "
                + ", ".join(
                    f"{self._tr(status)} {count}"
                    for status, count in sorted(statuses.items())
                )
            )
        lines.append(f"{self._tr('PoC records')}: {len(pocs)}")
        for poc in pocs[:5]:
            try:
                attempts = self.poc_execution_attempt_loader(str(poc.poc_id))
                latest_attempt = attempts[0] if attempts else None
                execution_status = (
                    str(getattr(latest_attempt, "status", "not_run"))
                    if latest_attempt is not None else "not_run"
                )
                execution_revision = (
                    f"r{latest_attempt.revision_number}"
                    if latest_attempt is not None else "—"
                )
            except (OSError, RuntimeError, TypeError, ValueError):
                execution_status = "history_unavailable"
                execution_revision = "—"
            lines.append(
                f"  {str(poc.title)[:64]} · {self._tr(str(poc.poc_type))} · "
                f"r{poc.current_revision} · {self._tr(execution_status)} "
                f"({execution_revision})"
            )
        if len(pocs) > 5:
            lines.append(f"  +{len(pocs) - 5} {self._tr('more PoCs')}")
        output_rows = 0
        for task in tasks:
            if getattr(task, "tool_id", None) != "poc_operator":
                continue
            try:
                task_events = self.task_events_loader(task.task_id, limit=200)
            except (OSError, RuntimeError, TypeError, ValueError):
                continue
            output_events = [
                event for event in task_events
                if getattr(event, "event_type", None) == "poc_output"
            ]
            if not output_events:
                continue
            if output_rows == 0:
                lines.append(self._tr("Recent PoC process output") + ":")
            for event in output_events[-3:]:
                payload = getattr(event, "payload", {})
                stream = str(payload.get("stream", "output"))
                chunk = str(payload.get("chunk", "")).replace("\\r", "")
                chunk_lines = chunk.splitlines() or ([chunk] if chunk else [])
                for output_line in chunk_lines[-2:]:
                    lines.append(f"  [{stream}] {output_line[-220:]}")
                    output_rows += 1
            if output_rows >= 12:
                break
        try:
            progress = next(
                (item for item in self.stage_progress_loader(engagement_id)
                 if item.stage_id == stage["stage_id"]),
                None,
            )
            if progress is not None:
                lines.append(
                    f"{self._tr('Campaign progress')}: {self._tr(str(progress.status))} · "
                    f"{self._tr('Visit count')}: {progress.visit_count}"
                )
            events = self.stage_progress_events_loader(
                engagement_id, str(stage["stage_id"])
            )
            if events:
                lines.append(self._tr("Stage transition history") + ":")
                for event in events[-5:]:
                    lines.append(
                        f"  {event.created_at.isoformat()} · {event.event_type} · "
                        f"{event.previous_status or '—'} → {event.new_status} · {event.actor}"
                        + (f" · {event.reason}" if event.reason else "")
                    )
        except (OSError, RuntimeError, TypeError, ValueError):
            lines.append(self._tr("Campaign progress") + ": unavailable")
        panel.update("\n".join(lines))

    def _transition_selected_stage(self, action: str) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            self._set_notice(self._tr("Select an active Engagement first."))
            return
        try:
            updated = self.stage_progress_transition(
                engagement_id, self.selected_assessment_stage_id, action,
                actor="operator",
                reason=self.query_one("#stage-progress-reason", Input).value.strip(),
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            self._set_notice(
                f"{self._tr('Stage progress could not be updated')}: {exc}"
            )
            return
        self.query_one("#stage-progress-reason", Input).value = ""
        self._refresh_assessment_stages()
        self._set_notice(
            f"{self._tr('Stage progress updated')}: "
            f"{self._tr(self.selected_assessment_stage_id)} · "
            f"{self._tr(str(updated.status))}"
        )

    def _prepare_standalone_stage_context(self, stage: dict[str, Any]) -> bool:
        """Prepare the shared internal context for direct entry into a stage."""
        try:
            prepared = prepare_standalone_assessment_context(
                str(stage["stage_id"]),
                context_service=self.context_service,
                active_project=self.active_project,
                active_engagement=self.active_engagement,
                project_loader=self.project_loader,
                project_creator=self.project_creator,
                engagement_loader=self.engagement_loader,
                engagement_creator=self.engagement_creator,
            )
        except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
            self._set_notice(
                f"{self._tr('Could not prepare standalone assessment context')}: {exc}"
            )
            return False

        try:
            selected_context = self.context_service.select_stage(str(stage["stage_id"]))
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(
                f"{self._tr('Could not persist selected assessment stage')}: {exc}"
            )
            return False

        self.active_project = selected_context.project or prepared.project
        self.active_engagement = selected_context.engagement or prepared.engagement
        self.selected_engagement_id = str(self.active_engagement.engagement_id)
        self.selected_assessment_stage_id = str(stage["stage_id"])
        self._update_context_label()
        self._refresh_dashboard()
        self._set_notice(
            f"{self._tr('Standalone assessment context prepared')}: "
            f"{self._tr(stage['title'])}. "
            f"{self._tr('Manual mode and low-impact profile are initial defaults; ')}"
            f"{self._tr('change them in Assessment Settings.')}"
            f" {self._tr('Unscoped mode has no target allowlist and is not authorization.')}"
        )
        self._render_stage_activity(
            stage, _stage_operation_records(stage, self.operation_loader())
        )
        return True

    def _open_selected_stage_workspace(self) -> None:
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        view = str(stage["workspace"])
        # Every independently entered stage, including Engagement Setup,
        # resolves the same persistent standalone/active context. Setup is a
        # first-class entry point, not a prerequisite wizard that requires the
        # operator to create a campaign manually before opening the workspace.
        if not self._prepare_standalone_stage_context(stage):
            return
        if view == "poc":
            self.action_show_poc()
            return
        action = getattr(self, f"action_show_{view}")
        action()
        self._set_notice(
            f"{self._tr(stage['title'])}: {self._tr(stage['note'])}"
        )

    def _open_selected_stage_operation(self) -> None:
        operation_id = self.query_one("#stage-operation", Select).value
        if operation_id in (None, Select.NULL):
            return
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        if not self._prepare_standalone_stage_context(stage):
            return
        self.query_one("#planner-operation", Select).value = str(operation_id)
        self._configure_planner_operation()
        self.action_show_planner()

    def _refresh_planner_operation_options(self) -> None:
        self._discovery_entry_points = {}
        operations = self.operation_loader()
        self._set_select_options_preserving_value(
            self.query_one("#planner-operation", Select),
            [(self._tr(str(item["title"])), str(item["operation_id"])) for item in operations],
            select_first=True,
        )
        self._configure_planner_operation()

    def _refresh_planner_tool_options(self) -> None:
        tools = self.tool_registry.list()
        self._set_select_options_preserving_value(
            self.query_one("#planner-tool-select", Select),
            [(f"{item.display_name} ({item.tool_id})", item.tool_id) for item in tools],
        )

    def _refresh_planner_evidence_sources(self, operation: dict[str, Any] | None = None) -> None:
        select = self.query_one("#planner-evidence-source", Select)
        engagement_id = self._active_engagement_id()
        if engagement_id is None or operation is None:
            select.set_options([])
            select.display = False
            self.query_one("#planner-evidence-source-label", Label).display = False
            return
        domain = str(operation.get("domain", ""))
        operation_id = str(operation.get("operation_id", ""))
        parser_sources: dict[str, str] = {}
        if domain == "network":
            parser_sources = {
                parser: "network_report_artifact"
                for parser in (
                    "nmap", "nmap_text", "nmap_xml", "nmap_grepable",
                    "masscan_json", "json",
                )
            }
        elif domain == "web_api":
            parser_sources = {
                parser: "web_report_artifact"
                for parser in ("zap_xml", "burp_xml", "nuclei_jsonl", "nuclei_json", "nuclei_text")
            }
        elif domain == "source" and operation_id == "source.dependency_review":
            parser_sources = {
                parser: "sbom_report_artifact"
                for parser in ("cyclonedx_json", "spdx_json")
            }
        elif domain == "source" and operation_id == "source.code_review":
            parser_sources = {
                parser: "source_code_report_artifact"
                for parser in ("source_code", "sarif")
            }
        options: list[tuple[str, str]] = []
        if domain == "kubernetes":
            try:
                analyses = self.kubernetes_history_loader(engagement_id, limit=100)
            except (OSError, RuntimeError, ValueError):
                analyses = []
            for analysis in analyses:
                analysis_id = str(analysis.get("analysis_id", ""))
                if not analysis_id:
                    continue
                options.append((
                    f"{analysis.get('cluster_id', 'Kubernetes')} · "
                    f"{analysis.get('created_at', '')}",
                    f"kubernetes_assessment_analysis:{analysis_id}",
                ))
        else:
            try:
                reports = self.report_loader(engagement_id=engagement_id)
            except (OSError, RuntimeError, ValueError):
                reports = []
            for report in reports:
                parser = str(report.get("parser", ""))
                source_type = parser_sources.get(parser)
                if source_type is None:
                    continue
                report_id = str(report.get("id", ""))
                if not report_id.isdecimal():
                    continue
                options.append((
                    f"#{report_id} · {self._tr(parser)} · {source_type}",
                    f"{source_type}:{report_id}",
                ))
        self._set_select_options_preserving_value(select, options)
        select.display = bool(options)
        self.query_one("#planner-evidence-source-label", Label).display = bool(options)

    def _configure_planner_operation(self) -> None:
        selected = self.query_one("#planner-operation", Select).value
        operation = next(
            (item for item in self.operation_loader()
             if item["operation_id"] == selected),
            None,
        )
        entry_points = (
            list(self._discovery_entry_points.get(str(selected), ()))
            if selected in self._discovery_entry_points
            else list(operation["entry_points"]) if operation else []
        )
        entry_select = self.query_one("#planner-entry-point", Select)
        entry_point_options = [
            (self._tr(str(value)), str(value)) for value in entry_points
        ]
        if "*" in entry_points:
            entry_point_options.append(
                (self._tr("Post-access context"), "post_access_context")
            )
        self._set_select_options_preserving_value(
            entry_select,
            entry_point_options,
        )
        if entry_points and entry_select.value not in entry_points:
            entry_select.value = str(entry_points[0])
        operation_changed = selected != self._configured_operation_id
        if operation_changed:
            for index in range(4):
                self.query_one(f"#planner-input-{index}", Input).value = ""
            self._configured_operation_id = str(selected) if selected else None
        requirements = [
            item for item in (operation or {}).get("prerequisites", [])
            if item.get("kind") == "input"
        ]
        for index in range(4):
            field = self.query_one(f"#planner-input-{index}", Input)
            if index < len(requirements):
                requirement = requirements[index]
                field.display = True
                field.placeholder = (
                    f"{self._tr(str(requirement['key']))}: "
                    f"{self._tr(str(requirement['description']))}"
                )
            else:
                field.value = ""
                field.display = False
        self._refresh_planner_evidence_sources(operation)
        if operation_changed:
            self.pending_operation_plan = None
            self.query_one("#planner-save", Button).disabled = True
            self._planner_preview_text = self._tr(
                "Complete the required inputs, then preview the plan."
            )
            self.query_one("#planner-preview-details", Static).update(
                self._planner_preview_text
            )

    def _discover_planner_operations(self) -> None:
        engagement_id = self._require_active_engagement()
        engagement = self.active_engagement
        if engagement_id is None or engagement is None:
            return
        from vre.core.discovery import build_assessment_discovery_plan

        entry_point_type = self.query_one("#planner-discovery-type", Select).value
        if entry_point_type in (None, Select.NULL):
            self._set_notice(self._tr("Select an entry-point type before discovery."))
            return
        try:
            discovery = build_assessment_discovery_plan(
                entry_point_type=str(entry_point_type),
                assessment_profile=str(engagement.assessment_profile),
                registry=tuple(self.operation_loader()),
            )
        except (TypeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Assessment discovery failed')}: {exc}")
            return
        compatible = [
            item for item in discovery["candidates"]
            if item["status"] == "candidate"
        ]
        self._discovery_entry_points = {
            str(item["operation_id"]): tuple(
                str(value) for value in item["matched_entry_points"]
            )
            for item in compatible
        }
        options = [
            (self._tr(str(item["title"])), str(item["operation_id"]))
            for item in compatible
        ]
        operation_select = self.query_one("#planner-operation", Select)
        self._set_select_options_preserving_value(operation_select, options)
        if not compatible:
            self.pending_operation_plan = None
            self.pending_operation_request = {}
            self.query_one("#planner-save", Button).disabled = True
            # Clear stale entry-point/input controls for the empty result, then
            # render the discovery explanation after selector reconfiguration.
            self._configure_planner_operation()
            status = str(discovery.get("status", "unsupported_entry_point"))
            domain = str(discovery.get("entry_point_domain") or "unknown")
            if domain == "manual":
                message = self._tr(
                    "Manual evidence is a valid starting point. Import "
                    "operator-provided output to continue."
                )
            elif status == "recognized_no_operations":
                message = (
                    f"{self._tr('Recognized domain')}: {domain}\n"
                    + self._tr(
                        "No domain-specific Core operation is registered yet. "
                        "Manual evidence import remains available."
                    )
                )
            elif status == "unknown_entry_point":
                message = self._tr(
                    "Unknown entry point. Identify the asset or import evidence "
                    "manually; no operations were selected."
                )
            else:
                message = self._tr(
                    "No compatible Core operations were found for this entry point "
                    "and assessment profile."
                )
            self._planner_preview_text = message
            self.query_one("#planner-preview-details", Static).update(
                self._planner_preview_text
            )
            self._set_notice(self._tr("No compatible discovery operations found."))
            return
        self.pending_operation_plan = None
        self.pending_operation_request = {}
        self.query_one("#planner-save", Button).disabled = True
        selected_operation_id = str(compatible[0]["operation_id"])
        operation_select.value = selected_operation_id
        self._configure_planner_operation()
        matched_entry_points = self._discovery_entry_points[selected_operation_id]
        if matched_entry_points:
            self.query_one("#planner-entry-point", Select).value = matched_entry_points[0]
        incompatible_count = len(discovery["candidates"]) - len(compatible)
        recognized_domain = str(discovery.get("entry_point_domain") or "unknown")
        self._planner_preview_text = "\n".join([
            f"{self._tr('Recognized domain')}: {recognized_domain}",
            f"{self._tr('Discovery candidates')}: {len(compatible)}",
            f"{self._tr('Profile-incompatible candidates')}: {incompatible_count}",
            self._tr(
                "Select an operation, provide its inputs, and preview the plan. "
                "Discovery does not create Tasks or execute tools."
            ),
        ])
        self.query_one("#planner-preview-details", Static).update(
            self._planner_preview_text
        )
        self._set_notice(self._tr("Assessment discovery candidates loaded into Core Planner."))

    def _refresh_planner(self) -> None:
        if self._require_active_engagement() is None:
            self._refresh_planner_evidence_sources()
            self.query_one("#planner-history-table", DataTable).clear()
            self.query_one("#planner-plan-select", Select).set_options([])
            self._planner_preview_text = self._tr(
                "Select an active Engagement before planning."
            )
            self.query_one("#planner-preview-details", Static).update(
                self._planner_preview_text
            )
            return
        self._refresh_planner_operation_options()
        self._refresh_planner_tool_options()
        self._refresh_planner_history()

    def _refresh_campaign_operation_candidates(self) -> None:
        """Re-evaluate registered operations against currently reviewed evidence."""
        engagement = self.active_engagement
        if engagement is None or engagement.status != "active":
            self._set_notice(
                self._tr("Select an active Engagement before refreshing the campaign.")
            )
            return
        try:
            engagement_id = str(engagement.engagement_id)
            operation_id = self.query_one("#planner-operation", Select).value
            operation = next(
                (item for item in self.operation_loader()
                 if item["operation_id"] == operation_id),
                None,
            )
            operation_inputs: dict[str, Any] = {}
            evidence_sources: list[dict[str, Any]] = []
            if operation is not None:
                for index, requirement in enumerate(
                    item for item in operation["prerequisites"]
                    if item.get("kind") == "input"
                ):
                    value = self.query_one(
                        f"#planner-input-{index}", Input
                    ).value.strip()
                    if value:
                        operation_inputs[str(requirement["key"])] = value
                selected_entry = self.query_one(
                    "#planner-entry-point", Select
                ).value
                if selected_entry is not Select.NULL:
                    operation_inputs["entry_point"] = str(selected_entry)
            selected_source = self.query_one(
                "#planner-evidence-source", Select
            ).value
            if selected_source is not Select.NULL:
                source_type, separator, source_id = str(selected_source).partition(":")
                source_id_valid = (
                    bool(source_id.strip())
                    if source_type == "kubernetes_assessment_analysis"
                    else source_id.isdecimal()
                )
                if not separator or not source_id_valid:
                    raise ValueError("Selected evidence source is invalid.")
                source_record: dict[str, Any] = {
                    "source_type": source_type,
                    "source_id": source_id,
                }
                if source_type == "network_report_artifact":
                    source_record["target"] = operation_inputs.get("target")
                    if not source_record["target"]:
                        raise ValueError("Enter the operation target before using this evidence.")
                elif source_type == "web_report_artifact":
                    source_record["base_url"] = operation_inputs.get("base_url")
                    if not source_record["base_url"]:
                        raise ValueError("Enter the base URL before using this evidence.")
                elif source_type in {"sbom_report_artifact", "source_code_report_artifact"}:
                    source_record["source_ref"] = operation_inputs.get(
                        "source_ref", f"report:{source_id}"
                    )
                    operation_inputs.setdefault("source_ref", f"report:{source_id}")
                evidence_sources.append(source_record)
            verified = self.operation_evidence_resolver(
                engagement_id,
                evidence_sources,
                load_kubernetes_analysis=self.kubernetes_analysis_loader,
                load_sbom_document=self.sbom_document_loader,
                load_network_report=self.report_source_loader,
                load_web_report=self.report_source_loader,
                load_source_code_report=self.report_source_loader,
            )
            reviewed = self.operation_reviewed_evidence_loader(engagement_id)
            for category, record in reviewed.items():
                current = verified.setdefault(
                    category, {"resolver": "combined_verified_sources", "sources": []}
                )
                current["sources"].extend(record["sources"])
            inputs_by_operation = {}
            if operation is not None:
                inputs_by_operation[str(operation_id)] = operation_inputs
            refreshed = self.campaign_operation_refresh_builder(
                engagement=engagement.model_dump(mode="json"),
                inputs_by_operation=inputs_by_operation,
                evidence=(),
                verified_evidence=verified,
            )
            summary = refreshed.get("summary", {})
            lines = [
                f"{self._tr('Campaign operation refresh')}: "
                f"{summary.get('operation_count', 0)}",
                f"{self._tr('Ready for analysis')}: {summary.get('ready_count', 0)}",
            ]
            for candidate in refreshed.get("candidates", [])[:18]:
                missing = candidate.get("missing_prerequisites", [])
                missing_summary = ", ".join(
                    str(item.get("key")) for item in missing[:3]
                )
                suffix = f" — {missing_summary}" if missing_summary else ""
                lines.append(
                    f"{candidate.get('phase')} · {candidate.get('operation_id')}: "
                    f"{self._tr(str(candidate.get('status', 'unknown')))}{suffix}"
                )
            lines.append(self._tr(
                "Refresh is advisory: it does not save plans, create Tasks, or execute tools."
            ))
            self._planner_preview_text = "\n".join(lines)
            self.query_one("#planner-preview-details", Static).update(
                self._planner_preview_text
            )
            self._set_notice(self._tr("Campaign operation candidates refreshed."))
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Campaign refresh failed')}: {exc}")

    def _preview_manual_command(self) -> None:
        request = self.pending_operation_request
        plan = self.pending_operation_plan
        if not request or plan is None:
            self._set_notice(
                self._tr("Preview an operation plan before preparing a manual command.")
            )
            return
        from vre.application.operation_execution import (
            WORKER_TOOL_BY_OPERATION,
            describe_stealth_strategy,
            operation_execution_preview,
        )

        operation_id = str(request.get("operation_id", ""))
        tool_id = WORKER_TOOL_BY_OPERATION.get(operation_id)
        if tool_id is None:
            self._set_notice(
                self._tr("This Core-only operation has no external command to execute.")
            )
            return
        inputs = request.get("inputs", {})
        target = next(
            (
                str(inputs[key])
                for key in ("target", "domain", "root_domain", "base_url", "url")
                if inputs.get(key)
            ),
            None,
        )
        if not target:
            self._set_notice(
                self._tr("Enter the operation target before preparing a manual command.")
            )
            return
        try:
            preview = operation_execution_preview(tool_id, target=target)
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Manual command preview failed')}: {exc}")
            return
        engagement = self.active_engagement
        stealth = describe_stealth_strategy(
            getattr(engagement, "stealth_strategy", None)
        )
        lines = [
            self._tr("READ-ONLY MANUAL COMMAND"),
            f"{self._tr('Operation')}: {operation_id}",
            f"{self._tr('Tool')}: {preview['tool_id']} · {preview['adapter']}",
            f"{self._tr('Profile')}: {preview['profile']}",
            f"{self._tr('Target')}: {preview['target']}",
            f"{self._tr('Scope mode')}: {getattr(engagement, 'scope_mode', 'unknown')}",
            f"{self._tr('Assessment profile')}: {plan.get('assessment_profile', 'unknown')}",
            f"{self._tr('Stealth Strategy')}: {stealth or self._tr('not configured')}",
            f"{self._tr('Exact argv')}: {preview['command']}",
            self._tr(
                "APTT will not launch this process. Run the command independently, "
                "then import its stdout and optional stderr."
            ),
        ]
        existing = self._planner_preview_text.strip()
        self._planner_preview_text = (
            "\n".join([existing, *lines]) if existing else "\n".join(lines)
        )
        self.query_one("#planner-preview-details", Static).update(
            self._planner_preview_text
        )
        self._manual_import_context = {
            "operation_id": operation_id,
            "tool_id": tool_id,
            "target": target,
            "engagement_id": str(engagement.engagement_id) if engagement else None,
            "command": preview["command"],
        }
        self.query_one("#planner-manual-import", Button).disabled = False
        self._set_notice(self._tr("Manual command preview is ready; no process was started."))

    def _open_manual_import(self) -> None:
        context = self._manual_import_context
        if context is None:
            self._set_notice(self._tr("Preview a manual command first."))
            return
        self._show_view("analyze")
        self.query_one("#analyze-format", Select).value = (
            "nmap_xml" if context["tool_id"] == "nmap" else "auto"
        )
        self.query_one("#analyze-description", Static).update(
            f"{self._tr('Manual operator import')} · {context['operation_id']} · "
            f"{context['target'] or '<target>'}. "
            f"{self._tr('Provide stdout or stderr; stdout may be pasted or selected from a file.')}"
        )
        self.query_one("#analyze-file", Input).value = ""
        self.query_one("#analyze-paste", TextArea).text = ""
        self.query_one("#analyze-stderr", TextArea).text = ""
        store_select = self.query_one("#analyze-store", Select)
        store_select.value = "true"
        store_select.disabled = True
        self._set_notice(
            self._tr("Ready to import operator-supplied output; no tool will be launched.")
        )

    def _refresh_planner_history(self) -> None:
        table = self.query_one("#planner-history-table", DataTable)
        table.clear()
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            self.query_one("#planner-plan-select", Select).set_options([])
            return
        plans = self.operation_plan_history_loader(engagement_id, limit=100)
        options: list[tuple[str, str]] = []
        for plan in plans:
            plan_id = str(plan["plan_id"])
            status = str(plan.get("plan", {}).get("status", "unknown"))
            operation_id = str(plan.get("operation_id", "unknown"))
            entry_point = str(plan.get("entry_point", "unknown"))
            created = str(plan.get("created_at", ""))
            digest = str(plan.get("plan_sha256", ""))
            table.add_row(
                created, self._tr(str(
                    next((item["title"] for item in self.operation_loader()
                          if item["operation_id"] == operation_id), operation_id)
                )), self._tr(entry_point), self._tr(status),
                digest[:12] if digest else "—",
                key=plan_id,
            )
            operation = next(
                (item for item in self.operation_loader()
                 if item["operation_id"] == operation_id),
                None,
            )
            operation_title = (
                self._tr(str(operation["title"]))
                if operation
                else self._tr(operation_id)
            )
            options.append(
                (f"{operation_title} · {created} · {self._tr(status)}", plan_id)
            )
        self._set_select_options_preserving_value(
            self.query_one("#planner-plan-select", Select), options
        )

    def _preview_operation_plan(self, *, save: bool = False) -> None:
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None or engagement.status != "active":
            self._set_notice(self._tr("Operations require an active Engagement."))
            return
        operation_id = self.query_one("#planner-operation", Select).value
        entry_point = self.query_one("#planner-entry-point", Select).value
        operation = next(
            (item for item in self.operation_loader()
             if item["operation_id"] == operation_id),
            None,
        )
        if operation is None or entry_point is Select.NULL:
            self._set_notice(self._tr("Choose an operation and a compatible entry point."))
            return
        inputs: dict[str, Any] = {}
        input_requirements = [
            item for item in operation["prerequisites"] if item.get("kind") == "input"
        ]
        for index, requirement in enumerate(input_requirements[:4]):
            value = self.query_one(f"#planner-input-{index}", Input).value.strip()
            if value:
                inputs[str(requirement["key"])] = value
        evidence_sources: list[dict[str, Any]] = []
        selected_source = self.query_one("#planner-evidence-source", Select).value
        if selected_source is not Select.NULL:
            source_type, separator, source_id = str(selected_source).partition(":")
            source_id_valid = (
                bool(source_id.strip())
                if source_type == "kubernetes_assessment_analysis"
                else source_id.isdecimal()
            )
            if not separator or not source_id_valid:
                self._set_notice(self._tr("Selected evidence source is invalid."))
                return
            source_record: dict[str, Any] = {
                "source_type": source_type,
                "source_id": source_id,
            }
            if source_type == "network_report_artifact":
                source_record["target"] = inputs.get("target")
                if not source_record["target"]:
                    self._set_notice(
                        self._tr("Enter the operation target before using this evidence.")
                    )
                    return
            elif source_type == "web_report_artifact":
                source_record["base_url"] = inputs.get("base_url")
                if not source_record["base_url"]:
                    self._set_notice(self._tr("Enter the base URL before using this evidence."))
                    return
            elif source_type in {"sbom_report_artifact", "source_code_report_artifact"}:
                source_record["source_ref"] = f"report:{source_id}"
                inputs.setdefault("source_ref", f"report:{source_id}")
            evidence_sources.append(source_record)
        try:
            engagement_id = str(engagement.engagement_id)
            verified = self.operation_evidence_resolver(
                engagement_id,
                evidence_sources,
                load_kubernetes_analysis=self.kubernetes_analysis_loader,
                load_sbom_document=self.sbom_document_loader,
                load_network_report=self.report_source_loader,
                load_web_report=self.report_source_loader,
                load_source_code_report=self.report_source_loader,
            )
            reviewed = self.operation_reviewed_evidence_loader(engagement_id)
            for category, record in reviewed.items():
                current = verified.setdefault(
                    category, {"resolver": "combined_verified_sources", "sources": []}
                )
                current["sources"].extend(record["sources"])
            if (
                str(operation_id) in {
                    "internal.environment_review",
                    "privilege_escalation.path_review",
                }
                and inputs.get("session_ref")
            ):
                from vre.core.planner import build_post_access_operation_candidates
                from vre.core.post_access import build_post_access_hypotheses

                access_contexts = self.access_context_loader(engagement_id)
                post_access_hypotheses = build_post_access_hypotheses(
                    access_contexts,
                    self.asset_loader(engagement_id),
                    self.relationship_loader(engagement_id),
                    selected_session_id=str(inputs["session_ref"]),
                )
                post_access_candidates = build_post_access_operation_candidates(
                    engagement=engagement.model_dump(mode="json"),
                    hypotheses=post_access_hypotheses,
                    access_contexts=access_contexts,
                    evidence_records=self.evidence_record_loader(engagement_id),
                )
                selected_candidate = next(
                    (
                        item for item in post_access_candidates
                        if item["operation_id"] == str(operation_id)
                        and item["session_id"] == str(inputs["session_ref"])
                    ),
                    None,
                )
                if selected_candidate is not None:
                    candidate_evidence = selected_candidate.get(
                        "verified_evidence", []
                    )
                    if isinstance(candidate_evidence, dict):
                        evidence_items = candidate_evidence.items()
                    else:
                        evidence_items = (
                            (str(item.get("key")), item)
                            for item in candidate_evidence
                            if isinstance(item, dict) and item.get("key")
                        )
                    for category, record in evidence_items:
                        current = verified.setdefault(
                            str(category),
                            {"resolver": "combined_verified_sources", "sources": []},
                        )
                        sources = current.setdefault("sources", [])
                        source_keys = {
                            (
                                item.get("record_id"),
                                item.get("artifact_id"),
                                item.get("artifact_sha256"),
                            )
                            for item in sources if isinstance(item, dict)
                        }
                        for source in record.get("sources", []):
                            if not isinstance(source, dict):
                                continue
                            source_key = (
                                source.get("record_id"),
                                source.get("artifact_id"),
                                source.get("artifact_sha256"),
                            )
                            if source_key not in source_keys:
                                sources.append(source)
                                source_keys.add(source_key)
            plan = self.operation_plan_builder(
                engagement=engagement.model_dump(mode="json"),
                operation_id=str(operation_id),
                entry_point=str(entry_point),
                inputs=inputs,
                evidence=(),
                verified_evidence=verified,
            )
            self.pending_operation_plan = plan
            self.pending_operation_request = {
                "operation_id": str(operation_id),
                "entry_point": str(entry_point),
                "inputs": inputs,
                "evidence": [],
                "evidence_sources": evidence_sources,
            }
            if self.pending_worker_feedback_source is not None:
                self.pending_operation_request["source_feedback"] = dict(
                    self.pending_worker_feedback_source
                )
            self._manual_import_context = None
            self.query_one("#planner-manual-import", Button).disabled = True
            missing = plan.get("missing_prerequisites", [])
            lines = [
                f"{self._tr('Status')}: {self._tr(str(plan.get('status', 'unknown')))}",
                f"{self._tr('Operation')}: {operation_id}",
                f"{self._tr('Phase')}: {plan.get('selected_phase')}",
                f"{self._tr('Entry point')}: {entry_point}",
                f"{self._tr('Assessment profile compatible')}: "
                f"{plan.get('assessment_profile_compatible')}",
                f"{self._tr('Impact profile allows action')}: "
                f"{plan.get('impact_profile_allows_action')}",
                f"{self._tr('Stealth Strategy version')}: "
                f"{plan.get('stealth_strategy_version')}",
                f"{self._tr('Verified evidence')}: "
                f"{len(plan.get('verified_evidence', []))}",
                f"{self._tr('Missing prerequisites')}:",
            ]
            lines.extend(
                f"  • {item.get('kind')}: {item.get('key')} — {item.get('description')}"
                for item in missing
            )
            if not missing:
                lines.append(f"  {self._tr('None')}")
            for item in plan.get("unverified_evidence_claims", []):
                lines.append(
                    f"{self._tr('Unverified claim (not accepted)')}: {item.get('key')}"
                )
            for branch in plan.get("suggested_branches", []):
                candidate = branch.get("operation", {})
                lines.append(
                    f"{self._tr('Prerequisite operation')}: "
                    f"{candidate.get('title')} [{candidate.get('operation_id')}]"
                )
            for candidate in plan.get("forward_candidates", []):
                lines.append(
                    f"{self._tr('Next possible operation')}: {candidate.get('title')} "
                    f"({candidate.get('status_after_selected_result')})"
                )
            self._planner_preview_text = "\n".join(lines)
            self.query_one("#planner-preview-details", Static).update(
                self._planner_preview_text
            )
            self.query_one("#planner-save", Button).disabled = False
            if save:
                if self.pending_worker_feedback_source is not None:
                    from vre.core.campaign_discovery import (
                        resolve_worker_feedback_candidate,
                    )

                    source_reference = self.pending_worker_feedback_source
                    self.pending_operation_request["source_feedback"] = (
                        resolve_worker_feedback_candidate(
                            engagement_id=engagement_id,
                            source_task_id=str(
                                source_reference.get("source_task_id") or ""
                            ),
                            source_attempt=source_reference.get("source_attempt"),
                            candidate_key=str(
                                source_reference.get("candidate_key") or ""
                            ),
                            operation_id=str(operation_id),
                            entry_point=str(entry_point),
                            events=self.operation_refresh_event_loader(engagement_id),
                        )
                    )
                stored = self.operation_plan_saver(
                    engagement_id,
                    request=self.pending_operation_request,
                    plan=plan,
                    created_by="operator",
                )
                self._set_notice(
                    f"{self._tr('Plan saved')}: {stored['plan_id']} · "
                    f"SHA-256 {str(stored['plan_sha256'])[:16]}"
                )
                self.pending_operation_plan = None
                self.pending_worker_feedback_source = None
                self.query_one("#planner-save", Button).disabled = True
                self._refresh_planner_history()
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Operation plan could not be built')}: {exc}")

    def _select_operation_plan(self, plan_id: str) -> None:
        self.selected_operation_plan_id = plan_id
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        try:
            stored = self.operation_plan_getter(engagement_id, plan_id)
            if stored is None:
                self._set_notice(self._tr("Selected plan could not be loaded."))
                return
            request = stored.get("request", {})
            inputs = request.get("inputs", {}) if isinstance(request, dict) else {}
            plan_data = stored.get("plan", {})
            operation = next(
                item for item in self.operation_loader()
                if item["operation_id"] == stored["operation_id"]
            )
            expected_evidence = ", ".join(
                self._tr(str(item))
                for item in plan_data.get("expected_evidence", [])
            ) or self._tr("None")
            plan_lines = [
                f"{self._tr('Operation')}: {self._tr(str(operation['title']))}",
                f"{self._tr('Entry point')}: {self._tr(str(stored.get('entry_point', 'unknown')))}",
                f"{self._tr('Status')}: {self._tr(str(plan_data.get('status', 'unknown')))}",
                f"{self._tr('Plan SHA-256')}: {stored.get('plan_sha256', 'unavailable')}",
                f"{self._tr('Expected evidence')}: {expected_evidence}",
            ]
            for prerequisite in plan_data.get("missing_prerequisites", []):
                plan_lines.append(
                    f"{self._tr('Missing')}: {self._tr(str(prerequisite.get('key', '')))} — "
                    f"{self._tr(str(prerequisite.get('description', '')))}"
                )
            for evidence in plan_data.get("verified_evidence", []):
                plan_lines.append(
                    f"{self._tr('Verified')}: {self._tr(str(evidence.get('key', '')))} "
                    f"({self._tr(str(evidence.get('resolver', 'trusted source')))})"
                )
            self.query_one("#planner-task-results", Static).update(
                "\n".join(plan_lines)
            )
            operation_id = str(stored["operation_id"])
            target_key = {
                "network.service_inventory": "target",
                "network.subdomain_enumeration": "domain",
                "network.dns_resolution": "domain",
                "web.endpoint_inventory": "base_url",
                "web.vulnerability_scan": "base_url",
            }.get(operation_id) or {
                "network": "target", "web_api": "base_url", "source": "source_ref",
                "kubernetes": "cluster_id",
            }.get(str(operation["domain"]), "")
            default_target = str(inputs.get(target_key, "")) if target_key else ""
            self.query_one("#planner-target", Input).value = default_target
            default_tool = {
                "network.service_inventory": "nmap",
                "network.subdomain_enumeration": "subfinder",
                "network.dns_resolution": "dnsx",
                "web.endpoint_inventory": "httpx",
                "web.vulnerability_scan": "nuclei",
            }.get(operation_id)
            if default_tool is not None:
                self.query_one("#planner-tool-select", Select).value = default_tool
            self.query_one("#planner-approval", Select).value = "false"
            results = self.operation_task_results_loader(engagement_id, plan_id)
            result_lines = list(plan_lines)
            result_lines.append(self._tr("Linked Task results and artifacts:"))
            artifacts: list[dict[str, Any]] = []
            for result in results:
                result_lines.append(
                    f"{self._tr('Task')} {result['task_id']} · "
                    f"{self._tr(str(result['status']))} · "
                    f"{result['target']} · {result['tool_id']} · "
                    f"{self._tr(str(result['result_provenance_status']))}"
                )
                for evidence in result.get("verified_evidence_lineage", []):
                    if not isinstance(evidence, dict):
                        continue
                    source_ids = [
                        str(source.get("record_id"))
                        for source in evidence.get("sources", [])
                        if isinstance(source, dict) and source.get("record_id")
                    ]
                    result_lines.append(
                        f"  {self._tr('Source evidence')}: "
                        f"{evidence.get('key', self._tr('Not declared'))} · "
                        f"{', '.join(source_ids) or self._tr('No linked source records')}"
                    )
                for artifact in result.get("artifacts", []):
                    if (
                        artifact.get("current_attempt") is True
                        and result.get("status") == "succeeded"
                    ):
                        artifacts.append(artifact)
                    attempt_label = (
                        f"{self._tr('Attempt')} {artifact.get('attempt')}"
                        if artifact.get("attempt") is not None
                        else self._tr("Attempt unknown")
                    )
                    if artifact.get("current_attempt") is not True:
                        eligibility_label = self._tr("prior attempt; not reviewable")
                    elif result.get("status") != "succeeded":
                        eligibility_label = self._tr("Task must succeed before review")
                    else:
                        eligibility_label = self._tr("current successful attempt")
                    result_lines.append(
                        f"  {self._tr('Artifact')}: {artifact['name']} · "
                        f"{attempt_label} · {eligibility_label} · "
                        f"{self._tr('SHA-256 verified')}"
                    )
            if not results:
                result_lines.append(self._tr("No Task results are linked to this plan."))
            self.query_one("#planner-task-results", Static).update("\n".join(result_lines))
            self._planner_artifacts = artifacts
            self._set_select_options_preserving_value(
                self.query_one("#planner-artifact-select", Select),
                [(f"{item['name']} · {item['artifact_id']}", str(item["artifact_id"]))
                 for item in artifacts],
            )
            self._refresh_artifact_review_history(plan_id)
        except (OSError, RuntimeError, ValueError, StopIteration) as exc:
            self._set_notice(f"{self._tr('Plan details could not be loaded')}: {exc}")

    def _refresh_artifact_review_history(self, plan_id: str) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        reviews = self.operation_review_history_loader(engagement_id, plan_id)
        if not reviews:
            rendered = self._tr("No artifact reviews have been recorded.")
        else:
            rendered = "\n".join(
                f"{item.get('decision')} · {item.get('artifact_id')} · "
                f"{self._tr('Attempt')} {item.get('artifact_attempt')}"
                f"{'' if item.get('current_attempt') else ' · ' + self._tr('prior attempt')}"
                f" · {item.get('actor')} · {item.get('rationale')}"
                for item in reviews
            )
        self.query_one("#planner-review-history", Static).update(rendered)

    def _handoff_operation_plan(self) -> None:
        from uuid import uuid4

        from vre.application.worker_handoff import (
            task_reference,
            worker_handoff_guide_lines,
        )

        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        plan_id = self.query_one("#planner-plan-select", Select).value
        if engagement is None or plan_id is Select.NULL:
            self._set_notice(self._tr("Select an active Engagement and saved plan."))
            return
        target = self.query_one("#planner-target", Input).value.strip()
        tool_id = self.query_one("#planner-tool-select", Select).value
        actor = self.query_one("#planner-actor", Input).value.strip()
        if not target or tool_id is Select.NULL or not actor:
            self._set_notice(self._tr("Task target, tool and actor are required."))
            return
        try:
            engagement_id = str(engagement.engagement_id)
            stored = self.operation_plan_getter(engagement_id, str(plan_id))
            if stored is None:
                raise ValueError("Selected plan is unavailable.")
            handoff_lineage: dict[str, Any] = {}
            if stored.get("entry_point") == "post_access_context":
                # Reload the complete append-only history at the handoff boundary;
                # a preview-time snapshot is not sufficient to authorize a Task.
                handoff_lineage = {
                    "access_contexts": self.access_context_loader(engagement_id),
                    "evidence_records": self.evidence_record_loader(engagement_id),
                }
            result = self.operation_handoff(
                engagement_id=engagement_id,
                engagement=engagement,
                stored_plan=stored,
                target=target,
                tool_id=str(tool_id),
                **handoff_lineage,
                idempotency_key=f"aptt-tui-{uuid4()}",
                created_by=actor,
                approval_required=(
                    self.query_one("#planner-approval", Select).value == "true"
                ),
                third_party={
                    "true": True, "false": False, "unknown": None
                }[str(self.query_one("#planner-third-party", Select).value)],
                priority=int(self.query_one("#planner-priority", Select).value),
            )
            lifecycle = result.get("lifecycle", {})
            handoff_ref = str(lifecycle.get("handoff_id") or "unrecorded")[:8]
            self._set_notice(
                f"{self._tr('Task handoff persisted; execution was not started')}: "
                f"{task_reference(str(result['task']['task_id']))} · "
                f"{self._tr(str(result['task']['status']))} · "
                f"handoff {handoff_ref}"
            )
            self._select_operation_plan(str(plan_id))
            operation = next(
                (
                    item for item in self.operation_loader()
                    if item["operation_id"] == stored["operation_id"]
                ),
                {},
            )
            stage_id = str(
                operation.get("phase") or stored.get("stage_id") or "unknown"
            )
            guide = worker_handoff_guide_lines(
                stage_id,
                engagement_id,
                str(result["task"]["task_id"]),
                str(tool_id),
                str(result["task"]["status"]),
                include_tui=True,
            )
            self.query_one("#planner-handoff-guide", Static).update("\n".join(guide))
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('Task handoff failed')}: {exc}")

    def _save_operation_artifact_review(self) -> None:
        engagement_id = self._active_engagement_id()
        plan_id = self.query_one("#planner-plan-select", Select).value
        artifact_id = self.query_one("#planner-artifact-select", Select).value
        decision = self.query_one("#planner-review-decision", Select).value
        actor = self.query_one("#planner-review-actor", Input).value.strip()
        rationale = self.query_one("#planner-review-rationale", Input).value.strip()
        if (
            not engagement_id
            or plan_id is Select.NULL
            or artifact_id is Select.NULL
        ):
            self._set_notice(self._tr("Select a saved plan and verified artifact first."))
            return
        if not actor or not rationale:
            self._set_notice(self._tr("Reviewer and rationale are required."))
            return
        try:
            stored = self.operation_plan_getter(engagement_id, str(plan_id))
            if stored is None:
                raise ValueError("Selected plan is unavailable.")
            operation = next(
                item for item in self.operation_loader()
                if item["operation_id"] == stored["operation_id"]
            )
            categories = list(operation["expected_evidence"])
            category = self.query_one("#planner-evidence-category", Select).value
            if decision == "accepted" and category not in categories:
                self._set_notice(self._tr("Choose an allowed evidence category."))
                return
            review = self.operation_artifact_reviewer(
                engagement_id, str(plan_id), str(artifact_id),
                decision=str(decision),
                evidence_category=str(category) if decision == "accepted" else None,
                allowed_categories=categories,
                actor=actor,
                rationale=rationale,
            )
            self._set_notice(f"{self._tr('Artifact review recorded')}: {review['review_id']}")
            self._select_operation_plan(str(plan_id))
            if decision == "accepted":
                self._refresh_campaign_operation_candidates()
                self._refresh_campaign_discovery()
                self._set_notice(
                    f"{self._tr('Artifact review recorded')}: {review['review_id']} · "
                    f"{self._tr('Campaign operation candidates refreshed.')}"
                )
        except (OSError, RuntimeError, ValueError, KeyError, StopIteration) as exc:
            self._set_notice(f"{self._tr('Artifact review failed')}: {exc}")

    def _refresh_tools_catalog(self, query: str = "") -> None:
        table = self.query_one("#tools-table", DataTable)
        table.clear()
        normalized = query.strip().casefold()
        matching_tools = []
        for item in self.tool_registry.list():
            searchable = " ".join((
                item.display_name, item.tool_id, *item.domains, *item.actions,
                *item.supported_platforms, *item.import_formats,
            )).casefold()
            if normalized and normalized not in searchable:
                continue
            matching_tools.append(item)
            table.add_row(
                item.display_name,
                self._tr(item.integration_level),
                self._tr("Yes") if item.execution_adapter else self._tr("No"),
                ", ".join(self._tr(value) for value in item.domains),
                ", ".join(self._tr(value) for value in item.supported_platforms),
                key=item.tool_id,
            )
        if self.selected_tool_id and not any(
            item.tool_id == self.selected_tool_id for item in matching_tools
        ):
            self.selected_tool_id = None
            self.query_one("#tools-details", Static).update(
                self._tr("Select a tool to inspect its integration and execution limits.")
            )
        self.query_one("#tools-nmap-prepare", Button).disabled = (
            self.selected_tool_id != "nmap"
            or not any(
                item.tool_id == "nmap" and item.execution_adapter
                for item in matching_tools
            )
        )
        self.query_one("#tools-subfinder-prepare", Button).disabled = (
            self.selected_tool_id != "subfinder"
            or not any(
                item.tool_id == "subfinder" and item.execution_adapter
                for item in matching_tools
            )
        )
        self.query_one("#tools-httpx-prepare", Button).disabled = (
            self.selected_tool_id != "httpx"
            or not any(
                item.tool_id == "httpx" and item.execution_adapter
                for item in matching_tools
            )
        )
        self.query_one("#tools-dnsx-prepare", Button).disabled = (
            self.selected_tool_id != "dnsx"
            or not any(
                item.tool_id == "dnsx" and item.execution_adapter
                for item in matching_tools
            )
        )
        self.query_one("#tools-nuclei-prepare", Button).disabled = (
            self.selected_tool_id != "nuclei"
            or not any(
                item.tool_id == "nuclei" and item.execution_adapter
                for item in matching_tools
            )
        )

    async def _probe_tool_adapter_status(self) -> None:
        """Probe installed versions only for adapters implemented by APTT."""
        status_widget = self.query_one("#tools-status", Static)
        status_widget.update(self._tr("Checking implemented adapters…"))
        try:
            statuses = await self.tool_adapter_registry.detect_all()
            if not statuses:
                status_widget.update(self._tr("No executable adapters are registered."))
                return
            lines = []
            for item in statuses:
                state = self._tr("available") if item.available else self._tr("unavailable")
                version = f" ({item.version})" if item.version else ""
                if item.version_supported is True:
                    compatibility = self._tr("version supported")
                elif item.version_supported is False:
                    compatibility = self._tr("version unsupported")
                else:
                    compatibility = self._tr("version compatibility unknown")
                executable = item.executable_path or self._tr("Not detected")
                details = item.reason or self._tr("No additional details.")
                lines.append(
                    f"{item.tool_id}: {state}{version} — {compatibility}\n"
                    f"  {self._tr('Executable')}: {executable}\n"
                    f"  {self._tr('Details')}: {details}"
                )
            status_widget.update("\n".join(lines))
        except (OSError, RuntimeError, ValueError) as exc:
            status_widget.update(f"{self._tr('Adapter status check failed')}: {exc}")

    def _open_selected_stage_tool(self) -> None:
        """Open the selected operation's actual adapter profile in the Tools view."""
        from vre.application.operation_execution import WORKER_TOOL_BY_OPERATION

        operation_id = str(self.query_one("#stage-operation", Select).value)
        tool_id = WORKER_TOOL_BY_OPERATION.get(operation_id)
        self.action_show_tools()
        if tool_id is None:
            self._set_notice(
                self._tr(
                    "The selected operation is Core-only; the complete tool catalog is open."
                )
            )
            return
        self._select_tool(tool_id)
        self._set_notice(
            f"{self._tr('Operation tool profile selected')}: {tool_id}"
        )

    def _select_tool(self, tool_id: str) -> None:
        item = next(
            (candidate for candidate in self.tool_registry.list()
             if candidate.tool_id == tool_id),
            None,
        )
        if item is None:
            return
        self.selected_tool_id = tool_id
        self.query_one("#tools-details", Static).update(
            f"{item.display_name} ({item.tool_id})\n"
            f"{self._tr('Integration')}: {self._tr(item.integration_level)}\n"
            f"{self._tr('Execution adapter')}: "
            f"{self._tr('available') if item.execution_adapter else self._tr('not available')}\n"
            f"{self._tr('Domains')}: {', '.join(item.domains)}\n"
            f"{self._tr('Actions')}: {', '.join(item.actions)}\n"
            f"{self._tr('Platforms')}: {', '.join(item.supported_platforms)}\n"
            f"{self._tr('Import formats')}: {', '.join(item.import_formats) or self._tr('None')}\n"
            f"{self._tr('Output formats')}: "
            f"{', '.join(item.output_formats) or self._tr('Not declared')}\\n"
            f"{self._tr('Limitations')}: {item.notes or self._tr('No additional notes.')}\n"
            f"{self._tr('Catalog presence does not imply execution support.')}"
            + (
                "\n\n" + self._tr("Documented native options") + ":\n"
                + "\n".join(
                    f"{option.flag} ({option.key}) — {option.description} "
                    f"[{option.value_type}; default={option.default!r}; "
                    f"{'required' if option.required else 'optional'}; "
                    f"range={option.minimum if option.minimum is not None else '−∞'}"
                    f"..{option.maximum if option.maximum is not None else '∞'}; "
                    f"impact={option.impact}; privilege={option.privilege}; "
                    f"scope={'required' if option.scope_required else 'not required'}; "
                    f"approval={'required' if option.approval_required else 'not required'}]"
                    + (
                        f"; {self._tr('choices')}: {', '.join(option.choices)}"
                        if option.choices else ""
                    )
                    + (
                        f"; {self._tr('conflicts')}: {', '.join(option.conflicts)}"
                        if option.conflicts else ""
                    )
                    for option in getattr(item, "options", ())
                )
                if getattr(item, "options", ()) else ""
            )
        )
        self._refresh_tool_profile_editor(item)
        if tool_id == "nmap":
            self._refresh_nmap_argv_preview()
        self.query_one("#tools-nmap-prepare", Button).disabled = (
            tool_id != "nmap" or not bool(item.execution_adapter)
        )
        self.query_one("#tools-subfinder-prepare", Button).disabled = (
            tool_id != "subfinder" or not bool(item.execution_adapter)
        )
        self.query_one("#tools-httpx-prepare", Button).disabled = (
            tool_id != "httpx" or not bool(item.execution_adapter)
        )
        self.query_one("#tools-dnsx-prepare", Button).disabled = (
            tool_id != "dnsx" or not bool(item.execution_adapter)
        )
        self.query_one("#tools-nuclei-prepare", Button).disabled = (
            tool_id != "nuclei" or not bool(item.execution_adapter)
        )

    def _refresh_tool_profile_editor(self, capability: Any) -> None:
        options = tuple(getattr(capability, "options", ()))
        editor = self.query_one("#tools-profile-editor")
        self._tool_profile_capability = capability if options else None
        if not options:
            editor.add_class("hidden")
            self._tool_profile_draft = {}
            self.query_one("#tools-option-select", Select).set_options([])
            self.query_one("#tools-option-description", Static).update("")
            self.query_one("#tools-profile-draft", Static).update("")
            return
        from vre.application.tool_profiles import ToolOptionProfileStore

        try:
            self._tool_profile_draft = ToolOptionProfileStore().get_profile(
                capability.tool_id
            )
        except (OSError, ValueError) as exc:
            self._tool_profile_draft = {}
            self._set_notice(
                f"{self._tr('Tool profile could not be loaded')}: {exc}"
            )
        editor.remove_class("hidden")
        option_select = self.query_one("#tools-option-select", Select)
        self._set_select_options_preserving_value(
            option_select,
            [(f"{item.flag} · {item.key}", item.key) for item in options],
        )
        if option_select.value in (None, Select.NULL):
            option_select.value = options[0].key
        self._load_tool_profile_option(str(option_select.value))
        self._render_tool_profile_draft()
        self._refresh_named_tool_presets()

    def _load_tool_profile_option(self, key: str) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        option = next(
            (item for item in capability.options if item.key == key),
            None,
        )
        if option is None:
            return
        saved = self._tool_profile_draft.get(key, option.default)
        details = (
            f"{option.flag} · {option.key}\n{self._tr(option.description)}\n"
            f"{self._tr('Default')}: {option.default!r} · "
            f"{self._tr('Required') if option.required else self._tr('Optional')} · "
            f"{self._tr('Impact')}: {option.impact} · "
            f"{self._tr('Privilege')}: {option.privilege} · "
            f"{self._tr('Scope')}: "
            f"{self._tr('required') if option.scope_required else self._tr('not required')} · "
            f"{self._tr('Approval')}: "
            f"{self._tr('required') if option.approval_required else self._tr('not required')}"
        )
        if option.choices:
            details += f"\n{self._tr('Choices')}: {', '.join(option.choices)}"
        if option.minimum is not None or option.maximum is not None:
            details += (
                f"\n{self._tr('Range')}: "
                f"{option.minimum if option.minimum is not None else '−∞'}.."
                f"{option.maximum if option.maximum is not None else '∞'}"
            )
        if option.conflicts:
            details += f"\n{self._tr('Conflicts')}: {', '.join(option.conflicts)}"
        self.query_one("#tools-option-description", Static).update(details)

        value_select = self.query_one("#tools-option-value-select", Select)
        value_input = self.query_one("#tools-option-value-input", Input)
        if option.value_type == "boolean":
            value_select.display = True
            value_input.display = False
            self._set_select_options_preserving_value(
                value_select,
                [
                    (self._tr("Enabled"), "true"),
                    (self._tr("Disabled"), "false"),
                ],
            )
            if saved is None:
                value_select.value = "false"
            else:
                value_select.value = "true" if saved else "false"
        elif option.value_type == "enum":
            value_select.display = True
            value_input.display = False
            self._set_select_options_preserving_value(
                value_select,
                [(value, value) for value in option.choices],
            )
            if saved is not None:
                value_select.value = str(saved)
            elif option.choices:
                value_select.value = option.choices[0]
        else:
            value_select.display = False
            value_input.display = True
            value_input.value = "" if saved is None else str(saved)
            value_input.placeholder = self._tr(
                "Enter a value or '-' to clear"
            )

    def _apply_tool_profile_option(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        key = self.query_one("#tools-option-select", Select).value
        option = next(
            (item for item in capability.options if item.key == key),
            None,
        )
        if option is None:
            return
        if option.value_type == "boolean":
            raw: Any = (
                self.query_one("#tools-option-value-select", Select).value == "true"
            )
        elif option.value_type == "enum":
            raw = self.query_one("#tools-option-value-select", Select).value
        else:
            entered = self.query_one("#tools-option-value-input", Input).value.strip()
            if not entered:
                return
            if entered == "-":
                candidate = dict(self._tool_profile_draft)
                candidate.pop(key, None)
                raw = None
            elif option.value_type == "integer":
                try:
                    raw = int(entered, 10)
                except ValueError:
                    self._set_notice(f"{key} must be an integer.")
                    return
            else:
                raw = entered
        candidate = dict(self._tool_profile_draft)
        if raw is None:
            candidate.pop(key, None)
        else:
            candidate[key] = raw
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            validated = ToolOptionProfileStore.validate(capability, candidate)
        except ValueError as exc:
            self._set_notice(f"{self._tr('Invalid tool profile option')}: {exc}")
            return
        self._tool_profile_draft = validated
        self._render_tool_profile_draft()
        self._load_tool_profile_option(str(key))
        self._set_notice(f"{self._tr('Updated profile draft')}: {key}")

    def _render_tool_profile_draft(self) -> None:
        self.query_one("#tools-profile-draft", Static).update(
            f"{self._tr('Profile draft')}\n"
            + (
                json.dumps(
                    self._tool_profile_draft,
                    ensure_ascii=False,
                    indent=2,
                    sort_keys=True,
                )
                if self._tool_profile_draft
                else self._tr("No saved options; adapter defaults apply.")
            )
        )

    def _save_tool_profile(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            saved = ToolOptionProfileStore().save_profile(
                capability, self._tool_profile_draft
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Tool profile could not be saved')}: {exc}")
            return
        self._tool_profile_draft = saved
        self._render_tool_profile_draft()
        if capability.tool_id == "nmap":
            self._refresh_nmap_argv_preview()
        self._set_notice(f"{self._tr('Saved tool profile')}: {capability.tool_id}")

    def _reset_tool_profile(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            ToolOptionProfileStore().reset_profile(capability.tool_id)
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Tool profile could not be reset')}: {exc}")
            return
        self._tool_profile_draft = {}
        self._render_tool_profile_draft()
        self._load_tool_profile_option(str(self.query_one("#tools-option-select", Select).value))
        if capability.tool_id == "nmap":
            self._refresh_nmap_argv_preview()
        self._set_notice(f"{self._tr('Reset saved tool profile')}: {capability.tool_id}")

    def _refresh_named_tool_presets(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        from vre.application.tool_profiles import ToolOptionProfileStore

        try:
            presets = ToolOptionProfileStore().list_named_presets(capability.tool_id)
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Named presets could not be loaded')}: {exc}")
            return
        selector = self.query_one("#tools-named-preset-select", Select)
        self._set_select_options_preserving_value(
            selector,
            [(name, name) for name in sorted(presets)],
        )

    def _save_named_tool_preset(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        name = self.query_one("#tools-named-preset-name", Input).value.strip()
        if not name:
            self._set_notice(self._tr("Enter a name for the preset."))
            return
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            ToolOptionProfileStore().save_named_preset(
                capability, name, self._tool_profile_draft
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Named preset could not be saved')}: {exc}")
            return
        self._refresh_named_tool_presets()
        selector = self.query_one("#tools-named-preset-select", Select)
        self.call_after_refresh(lambda: setattr(selector, "value", name))
        self._set_notice(f"{self._tr('Saved named preset')}: {name}")

    def _activate_named_tool_preset(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        name = self.query_one("#tools-named-preset-select", Select).value
        if name in (None, Select.NULL):
            self._set_notice(self._tr("Select a named preset to activate."))
            return
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            self._tool_profile_draft = ToolOptionProfileStore().activate_named_preset(
                capability, str(name)
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Named preset could not be activated')}: {exc}")
            return
        self._render_tool_profile_draft()
        self._load_tool_profile_option(str(self.query_one("#tools-option-select", Select).value))
        if capability.tool_id == "nmap":
            self._refresh_nmap_argv_preview()
        self._set_notice(f"{self._tr('Activated named preset')}: {name}")

    def _delete_named_tool_preset(self) -> None:
        capability = self._tool_profile_capability
        if capability is None:
            return
        name = self.query_one("#tools-named-preset-select", Select).value
        if name in (None, Select.NULL):
            self._set_notice(self._tr("Select a named preset to delete."))
            return
        try:
            from vre.application.tool_profiles import ToolOptionProfileStore

            deleted = ToolOptionProfileStore().delete_named_preset(
                capability.tool_id, str(name)
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Named preset could not be deleted')}: {exc}")
            return
        self._refresh_named_tool_presets()
        self._set_notice(
            f"{self._tr('Deleted named preset')}: {name}"
            if deleted else self._tr("Named preset was not found.")
        )

    def _refresh_nmap_argv_preview(self) -> None:
        """Render the exact Nmap argument vector from the same adapter used by execution."""
        preview = self.query_one("#tools-nmap-argv-preview", Static)
        target = self.query_one("#tools-target", Input).value.strip()
        if not target:
            preview.update(self._tr("Enter a target to preview the exact Nmap argv."))
            return
        profile = str(self.query_one("#tools-nmap-profile", Select).value)
        options: dict[str, str | bool] = {"profile": profile}
        timing = str(self.query_one("#tools-nmap-timing", Select).value)
        if timing != "auto":
            options["timing"] = timing
        service_version_mode = self.query_one(
            "#tools-nmap-service-version", Select
        ).value
        for key, selector_id in (
            ("service_version", "tools-nmap-service-version"),
            ("default_scripts", "tools-nmap-default-scripts"),
            ("os_detection", "tools-nmap-os-detection"),
        ):
            selected = self.query_one(f"#{selector_id}", Select).value
            if selected != "auto":
                options[key] = selected == "true"
        ports = self.query_one("#tools-nmap-ports", Input).value.strip()
        retries = self.query_one("#tools-nmap-retries", Input).value.strip()
        scripts = self.query_one("#tools-nmap-scripts", Input).value.strip()
        if ports:
            options["ports"] = ports
        if retries:
            options["retries"] = retries
        if scripts and (profile == "nse" or scripts != "default,safe"):
            options["scripts"] = scripts
        try:
            from vre.tools.nmap import NmapAdapter

            command = NmapAdapter().build_command(target=target, options=options)
            import json

            argv_text = json.dumps(
                [command.executable, *command.args],
                ensure_ascii=False,
                indent=2,
            )
            if service_version_mode == "auto":
                automatic_note = (
                    "Automatic mode preserves the profile's built-in -sV flag."
                    if profile in {"top_udp", "common_udp"}
                    else (
                        "Automatic mode keeps APTT's post-discovery "
                        "service-version enrichment."
                    )
                )
                argv_text += "\n\n" + self._tr(automatic_note)
            preview.update(
                f"{self._tr('Exact argv (JSON array; no shell expansion)')}\n"
                + argv_text
            )
        except (OSError, RuntimeError, ValueError) as exc:
            preview.update(f"{self._tr('Invalid Nmap options')}: {exc}")

    def _prepare_nmap_tool_task(self) -> None:
        if self.selected_tool_id != "nmap":
            self._set_notice(self._tr("Select the Nmap capability first."))
            return
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None:
            return
        target = self.query_one("#tools-target", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        profile = str(self.query_one("#tools-nmap-profile", Select).value)
        scripts = self.query_one("#tools-nmap-scripts", Input).value.strip()
        ports = self.query_one("#tools-nmap-ports", Input).value.strip()
        timing = str(self.query_one("#tools-nmap-timing", Select).value)
        retries = self.query_one("#tools-nmap-retries", Input).value.strip()
        if not target or not actor:
            self._set_notice(self._tr("Target IP and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.application.tool_profiles import ToolOptionProfileStore
            from vre.storage import create_task
            from vre.tools.nmap import NmapAdapter

            adapter = NmapAdapter()
            normalized_target = adapter.normalize_target(target)
            saved_profile = ToolOptionProfileStore().get_profile("nmap")
            task_input = {"profile": profile, **saved_profile}
            command_options = {"profile": profile, **saved_profile}
            if profile == "nse" and scripts == "default,safe" and "scripts" in saved_profile:
                scripts = str(saved_profile["scripts"])
            if profile == "nse" or (scripts and scripts != "default,safe"):
                scripts = scripts or "default,safe"
                task_input["scripts"] = scripts
                command_options["scripts"] = scripts
            for key, selector_id in (
                ("service_version", "tools-nmap-service-version"),
                ("default_scripts", "tools-nmap-default-scripts"),
                ("os_detection", "tools-nmap-os-detection"),
            ):
                selected = self.query_one(f"#{selector_id}", Select).value
                if selected == "auto":
                    continue
                enabled = selected == "true"
                task_input[key] = enabled
                command_options[key] = enabled
            if ports:
                task_input["ports"] = ports
                command_options["ports"] = ports
            if timing != "auto":
                task_input["timing"] = timing
                command_options["timing"] = timing
            if retries:
                task_input["retries"] = retries
                command_options["retries"] = retries
            adapter.build_command(
                target=normalized_target, options=command_options
            )
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="network_discovery",
                target=normalized_target,
                action=self._scope_action_type.ACTIVE_SCANNING,
                tool_id="nmap",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data=task_input,
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            status = task.status.value
            self._set_notice(
                f"{self._tr('Nmap Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Nmap Task could not be created')}: {exc}")

    def _prepare_subfinder_tool_task(self) -> None:
        if self.selected_tool_id != "subfinder":
            self._set_notice(self._tr("Select the Subfinder capability first."))
            return
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None:
            return
        target = self.query_one("#tools-subfinder-target", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        if not target or not actor:
            self._set_notice(self._tr("Domain and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.core.scope import ScopeAction
            from vre.storage import create_task
            from vre.tools.subfinder import SubfinderAdapter

            adapter = SubfinderAdapter()
            normalized_target = adapter.normalize_target(target)
            adapter.build_command(target=normalized_target)
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="external_reconnaissance",
                target=normalized_target,
                action=ScopeAction.PASSIVE_COLLECTION,
                tool_id="subfinder",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={},
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            self.query_one("#tools-subfinder-target", Input).value = ""
            status = task.status.value
            self._set_notice(
                f"{self._tr('Subfinder Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Subfinder Task could not be created')}: {exc}")

    def _prepare_httpx_tool_task(self) -> None:
        if self.selected_tool_id != "httpx":
            self._set_notice(self._tr("Select the HTTPX capability first."))
            return
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None:
            return
        target = self.query_one("#tools-httpx-target", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        if not target or not actor:
            self._set_notice(self._tr("Target IP and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.core.scope import ScopeAction
            from vre.storage import create_task
            from vre.tools.httpx import HttpxAdapter

            normalized_target, _, _ = HttpxAdapter().normalize_target(target)
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="external_reconnaissance",
                target=normalized_target,
                action=ScopeAction.LOW_IMPACT_DISCOVERY,
                tool_id="httpx",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={},
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            self.query_one("#tools-httpx-target", Input).value = ""
            status = task.status.value
            self._set_notice(
                f"{self._tr('HTTPX Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('HTTPX Task could not be created')}: {exc}")

    def _prepare_dnsx_tool_task(self) -> None:
        if self.selected_tool_id != "dnsx":
            self._set_notice(self._tr("Select the dnsx capability first."))
            return
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None:
            return
        target = self.query_one("#tools-dnsx-target", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        if not target or not actor:
            self._set_notice(self._tr("Domain and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.core.scope import ScopeAction
            from vre.storage import create_task
            from vre.tools.dnsx import DnsxAdapter

            normalized_target = DnsxAdapter.normalize_target(target)
            DnsxAdapter().build_command(target=normalized_target)
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="external_reconnaissance",
                target=normalized_target,
                action=ScopeAction.LOW_IMPACT_DISCOVERY,
                tool_id="dnsx",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={},
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            self.query_one("#tools-dnsx-target", Input).value = ""
            status = task.status.value
            self._set_notice(
                f"{self._tr('dnsx Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('dnsx Task could not be created')}: {exc}")

    def _prepare_nuclei_tool_task(self) -> None:
        if self.selected_tool_id != "nuclei":
            self._set_notice(self._tr("Select the Nuclei capability first."))
            return
        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        if engagement is None:
            return
        target = self.query_one("#tools-nuclei-target", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        if not target or not actor:
            self._set_notice(self._tr("Nuclei target and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.core.scope import ScopeAction
            from vre.storage import create_task
            from vre.tools.nuclei import NucleiAdapter

            normalized = NucleiAdapter.normalize_target(target)
            NucleiAdapter().build_command(target=normalized)
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="vulnerability_scanning",
                target=normalized,
                action=ScopeAction.ACTIVE_SCANNING,
                tool_id="nuclei",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={"profile": "bounded_default"},
                third_party={"unknown": None, "true": True, "false": False}[str(third_party)],
            )
            self.query_one("#tools-nuclei-target", Input).value = ""
            self._set_notice(
                f"{self._tr('Nuclei Task created')}: {task.task_id} · {task.status.value}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
            self._refresh_tasks()
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Nuclei Task could not be created')}: {exc}")

    def _prepare_external_reconnaissance_workflow(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        domain = self.query_one("#tools-recon-domain", Input).value.strip()
        actor = self.query_one("#tools-actor", Input).value.strip()
        third_party = self.query_one("#tools-third-party", Select).value
        include_httpx = self.query_one("#tools-recon-httpx", Select).value == "yes"
        if not domain or not actor:
            self._set_notice(self._tr("Domain and operator are required."))
            return
        try:
            from uuid import uuid4

            from vre.core.scope import ScopeAction
            from vre.storage import create_task
            from vre.tools.dnsx import DnsxAdapter
            from vre.tools.httpx import HttpxAdapter

            normalized_domain = DnsxAdapter.normalize_target(domain)
            if include_httpx:
                HttpxAdapter.normalize_target(f"https://{normalized_domain}")
            run_id = str(uuid4())
            ownership = {"unknown": None, "true": True, "false": False}[
                str(third_party)
            ]
            specifications = [
                {
                    "task_type": "external_reconnaissance",
                    "target": normalized_domain,
                    "action": ScopeAction.PASSIVE_COLLECTION,
                    "tool_id": "subfinder",
                    "idempotency_key": f"tui-recon:{run_id}:subfinder",
                },
                {
                    "task_type": "dns_inventory",
                    "target": normalized_domain,
                    "action": ScopeAction.LOW_IMPACT_DISCOVERY,
                    "tool_id": "dnsx",
                    "idempotency_key": f"tui-recon:{run_id}:dnsx",
                },
            ]
            if include_httpx:
                specifications.append({
                    "task_type": "web_service_discovery",
                    "target": f"https://{normalized_domain}",
                    "action": ScopeAction.LOW_IMPACT_DISCOVERY,
                    "tool_id": "httpx",
                    "idempotency_key": f"tui-recon:{run_id}:httpx",
                })
            tasks = [
                create_task(
                    engagement_id=engagement_id,
                    created_by=actor,
                    third_party=ownership,
                    input_data={"workflow": "external_reconnaissance", "run_id": run_id},
                    **specification,
                )
                for specification in specifications
            ]
            self.query_one("#tools-recon-domain", Input).value = ""
            states = ", ".join(
                f"{item.tool_id}: {item.status.value}" for item in tasks
            )
            self._set_notice(
                f"{self._tr('External reconnaissance Tasks queued')}: {states}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
            self._refresh_tasks()
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(
                f"{self._tr('External reconnaissance workflow could not be queued')}: {exc}"
            )

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id in {
            "tools-target", "tools-nmap-scripts", "tools-nmap-ports",
            "tools-nmap-retries",
        }:
            self._refresh_nmap_argv_preview()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "tasks-select" and event.value is not Select.NULL:
            self._show_task_details(str(event.value))
        elif event.select.id == "tasks-status-filter":
            self._refresh_tasks()
        elif event.select.id == "reports-filter":
            self._refresh_reports()
        elif event.select.id == "kb-category":
            self._refresh_kb()
        elif event.select.id == "timeline-type-filter":
            self._refresh_timeline()
        elif event.select.id == "evidence-record-subject-kind":
            self._refresh_evidence_record_subjects()
        elif event.select.id == "planner-operation" and event.value is not Select.NULL:
            self._configure_planner_operation()
        elif event.select.id == "tools-option-select" and event.value is not Select.NULL:
            self._load_tool_profile_option(str(event.value))
        elif event.select.id in {
            "tools-nmap-profile", "tools-nmap-timing",
            "tools-nmap-service-version", "tools-nmap-default-scripts",
            "tools-nmap-os-detection",
        }:
            self._refresh_nmap_argv_preview()
        elif (
            event.select.id == "planner-plan-select"
            and event.value is not Select.NULL
        ):
            self._select_operation_plan(str(event.value))
        elif event.select.id == "planner-review-decision":
            accepted = event.value == "accepted"
            self.query_one("#planner-evidence-category", Select).display = accepted
            if accepted:
                plan_id = self.query_one("#planner-plan-select", Select).value
                engagement_id = self._active_engagement_id()
                if plan_id and engagement_id:
                    stored = self.operation_plan_getter(engagement_id, str(plan_id))
                    if stored is not None:
                        operation = next(
                            item for item in self.operation_loader()
                            if item["operation_id"] == stored["operation_id"]
                        )
                        self._set_select_options_preserving_value(
                            self.query_one("#planner-evidence-category", Select),
                            [(value, value) for value in operation["expected_evidence"]],
                        )

    def _show_view(self, view: str) -> None:
        views = {
            "dashboard": "#dashboard-view",
            "stages": "#stages-view",
            "poc": "#poc-view",
            "analyze": "#analyze-view",
            "projects": "#projects-view",
            "engagements": "#engagements-view",
            "settings": "#settings-view",
            "scope": "#scope-view",
            "assets": "#assets-view",
            "attack-graph": "#attack-graph-view",
            "findings": "#findings-view",
            "recommendations": "#recommendations-view",
            "inventory": "#inventory-view",
            "planner": "#planner-view",
            "tasks": "#tasks-view",
            "tools": "#tools-view",
            "reports": "#reports-view",
            "timeline": "#timeline-view",
            "kb": "#kb-view",
            "adapters": "#adapters-view",
            "diagnostics": "#diagnostics-view",
            "help": "#help-view",
        }
        for view_name, selector in views.items():
            self.query_one(selector).set_class(view_name != view, "hidden")
        for button in self.query("#sidebar Button"):
            button.variant = (
                "primary" if button.id == f"nav-{view}" else "default"
            )

    def action_show_dashboard(self) -> None:
        self._show_view("dashboard")
        self._refresh_dashboard()

    def action_show_stages(self) -> None:
        self._show_view("stages")
        self._refresh_assessment_stages()


    def action_show_poc(self) -> None:
        self._show_view("poc")
        self._render_poc_workbench_context()
        self._refresh_pocs()

    def _render_poc_workbench_context(self) -> None:
        """Show the live Stage Hub and campaign context inside the PoC workbench."""
        stage = next(
            (
                item for item in _ASSESSMENT_STAGES
                if item["stage_id"] == self.selected_assessment_stage_id
            ),
            None,
        )
        engagement_id = self._active_engagement_id()
        if engagement_id:
            engagement_name = str(
                getattr(self.active_engagement, "name", "") or engagement_id
            )
            if engagement_name != engagement_id:
                engagement_name = f"{engagement_name} · {engagement_id}"
        else:
            engagement_name = self._tr("No active Engagement")
        finding_label = self._tr("No Finding selected")
        finding_id = self.selected_finding_id
        finding_record = None
        if finding_id and engagement_id:
            try:
                finding_record = next(
                    (
                        item for item in self.finding_loader(engagement_id)
                        if str(item.finding_id) == str(finding_id)
                    ),
                    None,
                )
            except (OSError, RuntimeError, ValueError):
                finding_record = None
            if finding_record is not None:
                finding = finding_record.finding
                finding_label = f"{finding.title} · {finding_id}"
            else:
                finding_id = None
        stage_title = self._tr(stage["title"]) if stage else self._tr("No stage selected")
        context_text = (
            f"{self._tr('Campaign')}: {engagement_name}\n"
            f"{self._tr('Stage')}: {stage_title}\n"
            f"{self._tr('Finding')}: {finding_label}\n"
            f"{self._tr('Workflow')}: "
            f"{self._tr('Edit source → save revision → validate → run → attach evidence')}"
        )
        self.query_one("#poc-workbench-context", Static).update(context_text)
        if finding_id:
            self.query_one("#poc-finding", Input).value = str(finding_id)
            if finding_record is not None:
                finding = finding_record.finding
                if not self.query_one("#poc-cves", Input).value.strip():
                    self.query_one("#poc-cves", Input).value = ", ".join(
                        getattr(finding, "cve_ids", []) or []
                    )
                if not self.query_one("#poc-cwes", Input).value.strip():
                    self.query_one("#poc-cwes", Input).value = ", ".join(
                        getattr(finding, "cwe_ids", []) or []
                    )

    def _open_stage_poc_workbench(self) -> None:
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        if not self._prepare_standalone_stage_context(stage):
            return
        self.action_show_poc()
        self._set_notice(
            f"{self._tr(stage['title'])}: {self._tr('PoC workbench opened with campaign context.')}"
        )

    def _apply_selected_finding_to_poc(self) -> None:
        if not self.selected_finding_id:
            self._set_notice(self._tr("Select a Finding in the Findings workspace first."))
            return
        self._render_poc_workbench_context()
        self._preview_poc_context()
        self._set_notice(
            f"{self._tr('Finding context applied to PoC workbench')}: "
            f"{self.selected_finding_id}"
        )

    def action_show_analyze(self) -> None:
        self._show_view("analyze")
        self.query_one("#analyze-result", Static).update("")

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def action_show_engagements(self) -> None:
        self._show_view("engagements")
        self._refresh_engagements()

    def _start_campaign_setup(self) -> None:
        """Start the guided TUI campaign flow without requiring manual IDs."""
        self._campaign_setup_pending = True
        if self.active_project is not None and self.active_project.status == "active":
            self.action_show_engagements()
            self._show_engagement_form()
            self._set_notice(
                "Create a campaign in the active Project. Safe defaults are preselected."
            )
            return

        active_projects = [
            item for item in self.project_loader() if item.status == "active"
        ]
        self.action_show_projects()
        if active_projects:
            self._set_notice(
                "Select a Project to continue campaign setup, or create a new Project."
            )
            return
        self._start_project_creation()
        self._set_notice(
            "Create a Project; the campaign form will open automatically afterward."
        )

    def action_show_settings(self) -> None:
        self._show_view("settings")
        self.query_one("#settings-theme", Select).value = self.workspace_theme
        self.query_one("#settings-output-style", Select).value = self.output_style

    def action_show_reports(self) -> None:
        self._show_view("reports")
        self._refresh_reports()

    def action_show_timeline(self) -> None:
        self._show_view("timeline")
        self._refresh_timeline()

    def action_show_kb(self) -> None:
        self._show_view("kb")
        self._refresh_kb()

    def action_show_adapters(self) -> None:
        self._show_view("adapters")
        self._refresh_adapters()

    def action_show_diagnostics(self) -> None:
        self._show_view("diagnostics")
        self._run_diagnostics()

    def action_show_help(self) -> None:
        self._show_view("help")
        self.query_one("#help-content", Static).update(self._tr(
            "Navigation: arrows and Enter activate controls; Tab moves focus; Escape closes "
            "an open selector. Shortcuts: D dashboard · G assessment stages · P projects · "
            "E engagements · K container/Kubernetes · S settings · O planner · T tools · "
            "R reports · L timeline · B knowledge base · A adapters · X diagnostics · "
            "H help · Q quit. Other workspaces (Scope, Assets & Evidence, Findings, Tasks, "
            "PoC, Analyze) are available from the sidebar. Press H to open this Help panel."
        ))

    def action_show_planner(self) -> None:
        self._show_view("planner")
        self._refresh_planner()

    def action_show_tasks(self) -> None:
        self._show_view("tasks")
        self._refresh_tasks()

    def _refresh_reports(self) -> None:
        table = self.query_one("#reports-table", DataTable)
        table.clear()
        engagement_id = self._active_engagement_id()
        filter_value = self.query_one("#reports-filter", Select).value
        if filter_value == "active" and engagement_id is None:
            self.query_one("#reports-overview", Static).update(
                self._tr("Select an active Engagement or switch the filter to all reports.")
            )
            self.query_one("#report-detail", Static).update("")
            self.query_one("#reports-before", Select).set_options([])
            self.query_one("#reports-after", Select).set_options([])
            return
        from sqlalchemy.exc import SQLAlchemyError
        try:
            records = self.report_loader(
                limit=100,
                engagement_id=engagement_id if filter_value == "active" else None,
            )
            options = []
            for item in records:
                report_id = int(item["id"])
                created = item["created_at"]
                table.add_row(
                    str(report_id), str(item.get("engagement_id") or "—"),
                    str(created), str(item["parser"]), str(item["service_count"]),
                    str(item["finding_count"]), str(item["vulnerability_count"]),
                    key=str(report_id),
                )
                options.append((f"#{report_id} · {item['parser']} · {created}", str(report_id)))
            self.query_one("#reports-before", Select).set_options(options)
            self.query_one("#reports-after", Select).set_options(options)
            filter_label = (
                self._tr("Active Engagement")
                if filter_value == "active" else self._tr("All reports")
            )
            self.query_one("#reports-overview", Static).update(
                f"{self._tr('Saved reports')}: {len(records)} · "
                f"{self._tr('Scope')}: {filter_label}"
            )
            if records:
                first_id = str(records[0]["id"])
                self.query_one("#reports-after", Select).value = first_id
                self._show_report_details(int(first_id))
            else:
                self.query_one("#report-detail", Static).update(
                    self._tr("No saved reports in this selection.")
                )
        except (OSError, RuntimeError, ValueError, KeyError, SQLAlchemyError) as exc:
            self._set_notice(f"{self._tr('Could not load reports')}: {exc}")

    def _show_report_details(self, report_id: int) -> None:
        from sqlalchemy.exc import SQLAlchemyError
        try:
            report = self.report_detail_loader(report_id)
        except (OSError, RuntimeError, ValueError, SQLAlchemyError) as exc:
            self._set_notice(f"{self._tr('Could not load report details')}: {exc}")
            return
        if report is None:
            self.query_one("#report-detail", Static).update(
                self._tr("The selected report is no longer available.")
            )
            return
        self.selected_report_id = report_id
        self.query_one("#report-export", Button).disabled = False
        summary = (
            f"{self._tr('Report')} #{report_id} · {self._tr(str(report.parser))}\n"
            f"{self._tr('Generated')}: {report.generated_at}\n"
            f"{self._tr('Engagement')}: {getattr(report, 'engagement_id', None) or '—'}\n"
            f"{self._tr('Hosts')}: {len(report.hosts)} · "
            f"{self._tr('Services')}: {len(report.services)} · "
            f"{self._tr('Findings')}: {len(report.findings)} · "
            f"{self._tr('CVE candidates')}: {len(report.vulnerabilities)} · "
            f"{self._tr('Components')}: {len(report.components)}\n"
            f"{self._tr('Source')}: {report.source_name or '—'}\n"
            f"{self._tr('Source SHA-256')}: {report.source_sha256 or '—'}"
        )
        if self.output_style == "detailed":
            import json
            summary += "\n\n" + json.dumps(
                report.model_dump(mode="json"), ensure_ascii=False, indent=2, default=str
            )
        self.query_one("#report-detail", Static).update(summary)

    def _build_engagement_report(self) -> None:
        engagement_id = self._active_engagement_id()
        details = self.query_one("#engagement-report-details", Static)
        export_button = self.query_one("#engagement-report-export", Button)
        if engagement_id is None:
            self._engagement_report_payload = None
            export_button.disabled = True
            details.update(self._tr("Select an active Engagement to build its report."))
            return
        from sqlalchemy.exc import SQLAlchemyError
        try:
            payload = self.engagement_report_loader(engagement_id, graph_limit=1000)
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, SQLAlchemyError) as exc:
            self._engagement_report_payload = None
            export_button.disabled = True
            details.update(f"{self._tr('Could not build engagement report')}: {exc}")
            self._set_notice(f"{self._tr('Could not build engagement report')}: {exc}")
            return
        self._engagement_report_payload = payload
        export_button.disabled = False
        summary = payload["summary"]
        path_counts = summary["path_counts"]
        edge_counts = summary["edge_counts"]
        completeness = payload.get("completeness") or {}
        completeness_sections = completeness.get("sections") or {}
        completeness_status = completeness.get("status", "not_assessed")
        lines = [
            f"{self._tr('Engagement report')} · {payload['engagement'].get('name', engagement_id)}",
            f"{self._tr('Generated')}: {payload['generated_at']}",
            f"{self._tr('Scan reports')}: {summary['scan_report_count']} · "
            f"{self._tr('Findings')}: {summary['finding_count']} · "
            f"{self._tr('Recommendations')}: {summary['recommendation_count']}",
            f"{self._tr('Assets')}: {summary['asset_count']} · "
            f"{self._tr('Relationships')}: {summary['relationship_count']}",
            f"{self._tr('Edges')}: " + " · ".join(
                f"{state}: {edge_counts.get(state, 0)}"
                for state in ("observed", "validated", "contradicted", "inconclusive")
            ),
            f"{self._tr('Paths')}: " + " · ".join(
                f"{state}: {path_counts.get(state, 0)}"
                for state in (
                    "confirmed", "partially_confirmed", "hypothesized",
                    "rejected", "inconclusive",
                )
            ),
            f"{self._tr('Finding evidence records')}: "
            f"{len(payload['attack_graph']['finding_evidence_records'])}",
            f"{self._tr('Report completeness')}: "
            f"{self._tr(str(completeness_status))}",
            payload["interpretation"],
        ]
        for section_key, section_label in (
            ("scan_reports", "Scan reports"),
            ("path_claims", "Path claims"),
        ):
            section = completeness_sections.get(section_key)
            if not isinstance(section, dict):
                continue
            total_count = section.get("total_count")
            total_display = (
                str(total_count) if total_count is not None
                else self._tr("Not assessed")
            )
            truncated = section.get("truncated")
            truncated_display = (
                self._tr("yes") if truncated is True
                else self._tr("no") if truncated is False
                else self._tr("Not assessed")
            )
            lines.append(
                f"{self._tr(section_label)}: "
                f"{self._tr('Included')} {section.get('included_count', 0)} / "
                f"{self._tr('Total')} {total_display} · "
                f"{self._tr('Limit')} {section.get('limit', '—')} · "
                f"{self._tr('Truncated')}: {truncated_display}"
            )
        if self.output_style == "detailed":
            import json
            lines.append(json.dumps(payload, ensure_ascii=False, indent=2, default=str))
        details.update("\n\n".join(lines))
        self._set_notice(self._tr("Engagement report built."))

    def _export_engagement_report(self) -> None:
        if self._engagement_report_payload is None:
            self._set_notice(self._tr("Build an engagement report before exporting."))
            return
        destination_text = self.query_one("#engagement-report-export-path", Input).value.strip()
        if not destination_text:
            self._set_notice(self._tr("Enter a destination path for the report export."))
            self.query_one("#engagement-report-export-path", Input).focus()
            return
        destination = Path(destination_text).expanduser()
        try:
            import json
            payload = json.dumps(
                self._engagement_report_payload,
                ensure_ascii=False,
                indent=2,
                default=str,
            )
            with destination.open("x", encoding="utf-8") as output:
                output.write(payload)
                output.write("\n")
        except FileExistsError:
            self._set_notice(self._tr("Export destination already exists; choose another path."))
            return
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Could not export engagement report')}: {exc}")
            return
        self._set_notice(f"{self._tr('Engagement report exported')}: {destination}")

    def _export_selected_report(self) -> None:
        if self.selected_report_id is None:
            self._set_notice(self._tr("Select a report before exporting."))
            return
        destination_text = self.query_one("#report-export-path", Input).value.strip()
        if not destination_text:
            self._set_notice(self._tr("Enter a destination path for the report export."))
            self.query_one("#report-export-path", Input).focus()
            return
        destination = Path(destination_text).expanduser()
        try:
            report = self.report_detail_loader(self.selected_report_id)
            if report is None:
                self._set_notice(self._tr("The selected report is no longer available."))
                return
            payload = json.dumps(
                report.model_dump(mode="json"),
                ensure_ascii=False,
                indent=2,
                default=str,
            )
            with destination.open("x", encoding="utf-8") as output:
                output.write(payload)
                output.write("\n")
        except FileExistsError:
            self._set_notice(self._tr("Export destination already exists; choose another path."))
            return
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Could not export report')}: {exc}")
            return
        self._set_notice(f"{self._tr('Report exported')}: {destination}")

    def _compare_selected_reports(self) -> None:
        before_id = self.query_one("#reports-before", Select).value
        after_id = self.query_one("#reports-after", Select).value
        if before_id is Select.NULL or after_id is Select.NULL or before_id == after_id:
            self._set_notice(self._tr("Choose two different reports to compare."))
            return
        from sqlalchemy.exc import SQLAlchemyError
        try:
            before = self.report_detail_loader(int(str(before_id)))
            after = self.report_detail_loader(int(str(after_id)))
        except (OSError, RuntimeError, ValueError, SQLAlchemyError) as exc:
            self._set_notice(f"{self._tr('Could not compare reports')}: {exc}")
            return
        if before is None or after is None:
            self._set_notice(self._tr("One of the selected reports is unavailable."))
            return
        from vre.comparison import compare_reports
        comparison = compare_reports(before, after)
        lines = [f"Report #{before_id} → #{after_id}"]
        for section in (
            "hosts", "services", "findings", "components",
            "component_research", "vulnerabilities",
        ):
            item = comparison[section]
            lines.append(
                f"{section}: +{len(item['added'])} / -{len(item['removed'])} / "
                f"~{len(item['changed'])} / ={item['unchanged']}"
            )
        self.query_one("#reports-compare-result", Static).update("\n".join(lines))

    def _refresh_timeline(self) -> None:
        table = self.query_one("#timeline-table", DataTable)
        table.clear()
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            self.query_one("#timeline-detail", Static).update(
                self._tr("Select an active Engagement to view its timeline.")
            )
            return
        raw_limit = self.query_one("#timeline-limit", Input).value.strip() or "200"
        from sqlalchemy.exc import SQLAlchemyError
        try:
            limit = int(raw_limit)
            if not 1 <= limit <= 500:
                raise ValueError("Timeline limit must be between 1 and 500.")
            events = self.timeline_loader(engagement_id, limit=limit)
            selected_type = self.query_one("#timeline-type-filter", Select).value
            query = self.query_one("#timeline-search", Input).value.strip().casefold()
            visible_events = [
                item for item in events
                if (selected_type in (None, Select.NULL, "all")
                    or str(item.event_type) == str(selected_type))
                and (
                    not query
                    or query in " ".join((
                        str(item.event_type), str(item.entity_type), str(item.entity_id),
                        str(item.actor), str(item.summary),
                    )).casefold()
                )
            ]
            for item in visible_events:
                table.add_row(
                    str(item.occurred_at), str(item.event_type), str(item.entity_type),
                    str(item.actor), str(item.summary), key=str(item.event_id),
                )
            self.query_one("#timeline-detail", Static).update(
                f"{self._tr('Showing')} {len(visible_events)} {self._tr('of')} "
                f"{len(events)} {self._tr('Timeline events')} · "
                f"{self._tr('Engagement')}: "
                f"{getattr(self.active_engagement, 'name', engagement_id)}"
            )
        except (OSError, RuntimeError, ValueError, SQLAlchemyError) as exc:
            self._set_notice(f"{self._tr('Could not load timeline')}: {exc}")

    def _show_timeline_event(self, event_id: str) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        from sqlalchemy.exc import SQLAlchemyError
        try:
            limit = int(self.query_one("#timeline-limit", Input).value or "200")
            events = self.timeline_loader(engagement_id, limit=max(1, min(limit, 500)))
            event = next((item for item in events if str(item.event_id) == event_id), None)
            if event is None:
                return
            self.selected_timeline_event_id = event_id
            import json
            self.query_one("#timeline-detail", Static).update(
                f"{event.summary}\n"
                f"ID: {event.event_id}\n"
                f"Type: {event.event_type} · Entity: {event.entity_type}/{event.entity_id}\n"
                f"Occurred: {event.occurred_at} · Actor: {event.actor}\n"
                f"{json.dumps(event.details, ensure_ascii=False, indent=2, default=str)}"
            )
        except (OSError, RuntimeError, ValueError, SQLAlchemyError) as exc:
            self._set_notice(f"{self._tr('Could not load timeline event')}: {exc}")

    def _refresh_kb(self) -> None:
        table = self.query_one("#kb-table", DataTable)
        table.clear()
        try:
            if self._knowledge_base is None:
                self._knowledge_base = self.knowledge_base_factory()
            categories = self._knowledge_base.categories()
            category_select = self.query_one("#kb-category", Select)
            options = [(self._tr("All categories"), "all")] + [
                (f"{item['name']} ({item['article_count']})", item["path"])
                for item in categories
            ]
            option_values = {value for _, value in options}
            normalized_options = tuple(options)
            if normalized_options != self._kb_category_options:
                self._kb_category_options = normalized_options
                self._set_select_options_preserving_value(
                    category_select, normalized_options
                )
            if category_select.value not in option_values:
                category_select.value = "all"
            selected_category = str(category_select.value)
            query = self.query_one("#kb-search", Input).value.strip()
            if query:
                results = self._knowledge_base.search(
                    query,
                    category=None if selected_category == "all" else selected_category,
                    limit=100,
                )
                entries = results
            else:
                entries = [
                    {
                        "kb_id": article.kb_id, "title": article.title,
                        "path": article.path, "category": article.category,
                        "status": article.status,
                    }
                    for article in self._knowledge_base.articles()
                    if selected_category == "all"
                    or article.path.startswith(selected_category.rstrip("/") + "/")
                ]
            for article in entries:
                identifier = article.get("kb_id") or article["path"]
                table.add_row(
                    str(article["title"]), str(article["status"]),
                    str(article["category"]), str(article.get("kb_id") or "—"),
                    key=str(identifier),
                )
            self.query_one("#kb-intro", Static).update(
                f"{self._tr('Offline articles')}: {len(entries)} · "
                f"{self._tr('Categories')}: {len(categories)}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#kb-intro", Static).update(
                f"{self._tr('Knowledge Base unavailable')}: {exc}"
            )

    def _show_kb_article(self, identifier: str) -> None:
        try:
            if self._knowledge_base is None:
                self._knowledge_base = self.knowledge_base_factory()
            article = self._knowledge_base.show(identifier)
            self.query_one("#kb-article", Static).update(
                f"{article.title}\n"
                f"KB ID: {article.kb_id or 'index'} · Category: {article.category}\n"
                f"Status: {article.status} · Path: {article.path}\n"
                f"Tags: {', '.join(article.tags) or '—'}\n\n"
                f"{article.content.rstrip()}"
            )
            sources = self._knowledge_base.sources(article.kb_id or article.path)
            self.query_one("#kb-sources", Static).update(
                self._tr("Source provenance") + "\n" + "\n".join(
                    f"{item.get('title', 'Untitled')} · {item.get('publisher', '—')} · "
                    f"{item.get('url', '—')} · {item.get('reliability', '—')}"
                    for item in sources
                ) if sources else self._tr("No source records are declared.")
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Could not open KB article')}: {exc}")

    def _validate_kb(self) -> None:
        try:
            if self._knowledge_base is None:
                self._knowledge_base = self.knowledge_base_factory()
            errors = self._knowledge_base.validate()
            count = len(self._knowledge_base.articles())
            self.query_one("#kb-validation", Static).update(
                f"{self._tr('Validation passed')}: {count} {self._tr('articles checked')}."
                if not errors else
                f"{self._tr('Validation issues')}: {len(errors)}\n" + "\n".join(
                    f"{item['path']}: {item['error']}" for item in errors[:30]
                )
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#kb-validation", Static).update(str(exc))

    def _refresh_adapters(self) -> None:
        table = self.query_one("#adapters-table", DataTable)
        table.clear()
        import shutil
        capabilities = self.tool_registry.list()
        for item in capabilities:
            executable = shutil.which(item.tool_id) if item.execution_adapter else None
            availability = (
                executable or self._tr("Not found on PATH")
                if item.execution_adapter else self._tr("No execution adapter")
            )
            table.add_row(
                item.display_name, item.integration_level,
                "Yes" if item.execution_adapter else "No",
                availability, ", ".join(item.actions), ", ".join(item.supported_platforms),
                key=item.tool_id,
            )
        self.query_one("#adapter-detail", Static).update(
            f"{self._tr('Registered capabilities')}: {len(capabilities)} · "
            f"{self._tr('Execution adapters')}: "
            f"{sum(1 for item in capabilities if item.execution_adapter)}"
        )

    def _show_adapter_details(self, tool_id: str) -> None:
        item = self.tool_registry.get(tool_id)
        if item is None:
            return
        import shutil
        executable = shutil.which(item.tool_id) if item.execution_adapter else None
        executable_label = executable or (
            "not found on PATH" if item.execution_adapter else "not implemented"
        )
        self.query_one("#adapter-detail", Static).update(
            f"{item.display_name} ({item.tool_id})\n"
            f"Executable: {executable_label}\n"
            f"Integration: {item.integration_level}\n"
            f"Execution adapter: {'implemented' if item.execution_adapter else 'not implemented'}\n"
            f"Domains: {', '.join(item.domains)}\n"
            f"Actions: {', '.join(item.actions)}\n"
            f"Platforms: {', '.join(item.supported_platforms)}\n"
            f"Import formats: {', '.join(item.import_formats) or '—'}\n"
            f"Output formats: {', '.join(item.output_formats) or '—'}\n"
            f"Limitations: {item.notes or '—'}"
        )

    def _run_diagnostics(self) -> None:
        import importlib.metadata
        import os
        import platform
        import shutil
        import sys

        from sqlalchemy.exc import SQLAlchemyError

        table = self.query_one("#diagnostics-table", DataTable)
        table.clear()
        try:
            textual_version = importlib.metadata.version("textual")
        except importlib.metadata.PackageNotFoundError:
            textual_version = "not installed"
        checks: list[tuple[str, str, str]] = [
            ("Python", "OK", platform.python_version()),
            ("Platform", "INFO", f"{platform.system()} {platform.release()}"),
            ("Textual", "OK" if textual_version != "not installed" else "ERROR",
             textual_version),
            (
                "Terminal", "INFO",
                f"TTY={sys.stdout.isatty()} · TERM={os.environ.get('TERM', 'unset')}",
            ),
            (
                "Color mode", "INFO",
                "NO_COLOR set" if os.environ.get("NO_COLOR") else "ANSI allowed",
            ),
            ("Database configuration", "OK" if self.database_url else "MISSING",
             "Configured" if self.database_url else "APTT_DATABASE_URL is not set"),
            ("pg_dump", "OK" if shutil.which("pg_dump") else "MISSING",
             shutil.which("pg_dump") or "PostgreSQL client tools are not installed"),
        ]
        try:
            projects = self.project_loader()
            checks.append(("Database connectivity", "OK", f"Accessible · {len(projects)} projects"))
        except (OSError, RuntimeError, ValueError, SQLAlchemyError) as exc:
            checks.append(("Database connectivity", "ERROR", str(exc)))
        try:
            if self._knowledge_base is None:
                self._knowledge_base = self.knowledge_base_factory()
            checks.append((
                "Knowledge Base", "OK",
                f"{len(self._knowledge_base.articles())} articles",
            ))
        except (OSError, RuntimeError, ValueError) as exc:
            checks.append(("Knowledge Base", "ERROR", str(exc)))
        capabilities = self.tool_registry.list()
        checks.append((
            "Tool registry", "OK",
            f"{len(capabilities)} capabilities · "
            f"{sum(1 for item in capabilities if item.execution_adapter)} execution adapters",
        ))
        for name, status, detail in checks:
            table.add_row(name, status, detail)
        self.query_one("#diagnostics-summary", Static).update(
            f"{self._tr('Environment checks')}: {len(checks)} · "
            f"{self._tr('Errors')}: {sum(1 for _, status, _ in checks if status == 'ERROR')} · "
            f"{self._tr('Warnings')}: {sum(1 for _, status, _ in checks if status == 'MISSING')}"
        )

    def _create_backup(self) -> None:
        destination = self.query_one("#backup-path", Input).value.strip()
        confirmation = self.query_one("#backup-confirm", Input).value.strip()
        if confirmation != "BACKUP":
            self._set_notice(self._tr("Type BACKUP to confirm database backup creation."))
            return
        if not destination:
            self._set_notice(self._tr("Choose a destination path for the backup."))
            return
        try:
            result = self.backup_creator(destination, self.database_url)
            self.query_one("#backup-summary", Static).update(
                f"{self._tr('Backup created')}: {result}"
            )
            self.query_one("#backup-confirm", Input).value = ""
            self._set_notice(self._tr("Database backup completed."))
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#backup-summary", Static).update(
                f"{self._tr('Backup failed')}: {exc}"
            )
            self._set_notice(f"{self._tr('Backup failed')}: {exc}")

    def _verify_backup(self) -> None:
        source = self.query_one("#backup-path", Input).value.strip()
        if not source:
            self._set_notice(self._tr("Choose a backup file to verify."))
            return
        try:
            verified = self.backup_verifier(source)
            self.query_one("#backup-summary", Static).update(
                f"{self._tr('Backup archive verified')}: {verified}"
            )
            self._set_notice(self._tr("Backup archive verification completed."))
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#backup-summary", Static).update(
                f"{self._tr('Backup verification failed')}: {exc}"
            )
            self._set_notice(f"{self._tr('Backup verification failed')}: {exc}")

    def _save_workspace_settings(self) -> None:
        theme = str(self.query_one("#settings-theme", Select).value)
        output_style = str(self.query_one("#settings-output-style", Select).value)
        try:
            self.preferences_store.save_preferences(
                language=self.language, theme=theme, output_style=output_style
            )
        except (AttributeError, OSError, ValueError) as exc:
            self._set_notice(f"{self._tr('Settings could not be saved')}: {exc}")
            return
        self.workspace_theme = theme
        self.output_style = output_style
        self.theme = "aptt-light" if theme == "light" else "aptt-dark"
        self.workspace_preferences.update({"theme": theme, "output_style": output_style})
        self._set_notice(self._tr("Workspace settings saved."))

    def _refresh_tasks(self) -> None:
        engagement_id = self._active_engagement_id()
        select = self.query_one("#tasks-select", Select)
        if engagement_id is None:
            select.set_options([])
            self.selected_task_id = None
            self.query_one("#tasks-overview", Static).update("")
            self.query_one("#tasks-graph", Static).update("")
            self.query_one("#tasks-dependencies", Static).update("")
            self.query_one("#tasks-detail", Static).update(
                self._tr("Select an active Engagement to view its Tasks.")
            )
            self.query_one("#tasks-result", Static).update("")
            self.query_one("#tasks-events", Static).update("")
            self.query_one("#tasks-artifacts", Static).update("")
            self.query_one("#tasks-artifact-select", Select).set_options([])
            self.query_one("#tasks-artifact-export-button", Button).disabled = True
            self.query_one("#tasks-apply", Button).disabled = True
            self.query_one("#tasks-dependencies-add", Button).disabled = True
            self.query_one("#tasks-worker-run-once", Button).disabled = True
            return
        try:
            from vre.core.tasks import TaskStatus

            self.query_one("#tasks-worker-run-once", Button).disabled = self._worker_run_active
            tasks = self.task_loader(engagement_id, limit=200)
            task_statuses = [
                (task, str(getattr(task.status, "value", task.status)))
                for task in tasks
            ]
            counts = {status.value: 0 for status in TaskStatus}
            for _task, status_value in task_statuses:
                counts[status_value] = counts.get(status_value, 0) + 1
            try:
                queue_overview = self.task_queue_overview_loader(engagement_id)
            except (OSError, RuntimeError, ValueError):
                queue_overview = None
            if queue_overview:
                exact_counts = queue_overview.get("counts", {})
                queue_lines = [
                    f"{self._tr(status)}: {count}"
                    for status, count in exact_counts.items() if count
                ]
                queue_lines.extend([
                    f"Queue depth: {queue_overview.get('queue_depth', 0)}",
                    f"Running: {queue_overview.get('running', 0)}",
                    f"Expired Worker leases: {queue_overview.get('expired_leases', 0)}",
                    f"Total Tasks: {queue_overview.get('total_tasks', 0)}",
                ])
                self.query_one("#tasks-overview", Static).update(
                    f"{self._tr('Queue overview')}\\n" + "\\n".join(queue_lines)
                )
            else:
                self.query_one("#tasks-overview", Static).update(
                    f"{self._tr('Queue overview')} · {len(tasks)}\\n"
                    + "  ".join(
                        f"{self._tr(status)}: {count}"
                        for status, count in counts.items() if count
                    )
                )
            try:
                dependency_graph = self.task_dependency_graph_loader(engagement_id)
                summary = dependency_graph.get("summary", {})
                graph_lines = [
                    f"{self._tr('Task dependency graph')}: "
                    f"{summary.get('task_count', 0)} Tasks · "
                    f"{summary.get('dependency_count', 0)} dependencies",
                    f"{self._tr('Ready to dispatch')}: {summary.get('ready_queued', 0)}",
                    f"{self._tr('Waiting for prerequisites')}: "
                    f"{summary.get('waiting_queued', 0)}",
                    f"{self._tr('Blocked by failed prerequisites')}: "
                    f"{summary.get('failed_prerequisite_queued', 0)}",
                ]
                node_labels = {
                    str(node.get("task_id")): (
                        f"{node.get('task_type')} · {node.get('target')} "
                        f"[{node.get('status')}]"
                    )
                    for node in dependency_graph.get("nodes", [])
                }
                edge_lines = [
                    f"{node_labels.get(str(edge.get('task_id')), edge.get('task_id'))} "
                    f"← {node_labels.get(str(edge.get('depends_on_task_id')),
                                          edge.get('depends_on_task_id'))}"
                    for edge in dependency_graph.get("edges", [])
                ]
                graph_lines.extend(
                    ["", *edge_lines] if edge_lines
                    else ["", self._tr("No dependency edges in this Engagement.")]
                )
                self.query_one("#tasks-graph", Static).update("\\n".join(graph_lines))
            except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
                self.query_one("#tasks-graph", Static).update(
                    f"{self._tr('Dependency graph unavailable')}: {exc}"
                )
            filter_value = self.query_one("#tasks-status-filter", Select).value
            visible_tasks = [
                (task, status_value)
                for task, status_value in task_statuses
                if filter_value in (Select.NULL, "all")
                or status_value == str(filter_value)
            ]
            options = [
                (f"P{getattr(task, 'priority', 50)} · {task.task_type} · {task.target} · "
                 f"{self._tr(status_value)} · #{task.attempt}", task.task_id)
                for task, status_value in visible_tasks
            ]
            self._set_select_options_preserving_value(select, options)
            if options:
                available_ids = {option[1] for option in options}
                selected = (
                    str(select.value)
                    if (
                        select.value is not Select.NULL
                        and str(select.value) in available_ids
                    )
                    else options[0][1]
                )
                self._show_task_details(selected)
            else:
                self.selected_task_id = None
                self.query_one("#tasks-detail", Static).update(
                    self._tr("No Tasks match the selected status filter.")
                    if tasks else self._tr("No Tasks exist in this Engagement.")
                )
                self.query_one("#tasks-result", Static).update("")
                self.query_one("#tasks-events", Static).update("")
                self.query_one("#tasks-artifacts", Static).update("")
                self.query_one("#tasks-artifact-select", Select).set_options([])
                self.query_one("#tasks-artifact-export-button", Button).disabled = True
                self.query_one("#tasks-apply", Button).disabled = True
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Could not load Tasks')}: {exc}")

    def _show_task_details(self, task_id: str) -> None:
        task = self.task_getter(task_id)
        if task is None or task.engagement_id != self._active_engagement_id():
            self._set_notice(self._tr("Task is unavailable in the active Engagement."))
            return
        self.selected_task_id = task_id
        try:
            dependencies = self.task_dependencies_loader(task_id)
            if dependencies:
                dependency_lines = [
                    f"{item.get('task_id')} · {self._tr(str(item.get('status')))}"
                    + (" · satisfied" if item.get("satisfied") else "")
                    + (" · terminal failure" if item.get("terminal_failure") else "")
                    for item in dependencies
                ]
                dependency_text = (
                    f"{self._tr('Task prerequisites')} · {len(dependencies)}\\n"
                    + "\\n".join(dependency_lines)
                )
            else:
                dependency_text = self._tr("No prerequisites")
            self.query_one("#tasks-dependencies", Static).update(dependency_text)
            self.query_one("#tasks-dependencies-add", Button).disabled = (
                str(getattr(task.status, "value", task.status))
                not in {"awaiting_operator", "awaiting_approval", "queued"}
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#tasks-dependencies", Static).update(
                f"{self._tr('Dependency graph unavailable')}: {exc}"
            )
            self.query_one("#tasks-dependencies-add", Button).disabled = True
        status = task.status.value
        action = task.action.value if hasattr(task.action, "value") else task.action
        lease_health = None
        if task.status.value in {"running", "cancellation_requested"}:
            if task.lease_expires_at is None:
                lease_health = self._tr("Worker lease is missing; recovery may be required.")
            else:
                lease_expiry = task.lease_expires_at
                if isinstance(lease_expiry, str):
                    try:
                        lease_expiry = datetime.fromisoformat(
                            lease_expiry.replace("Z", "+00:00")
                        )
                    except ValueError:
                        lease_expiry = None
                if isinstance(lease_expiry, datetime):
                    if lease_expiry.tzinfo is None:
                        lease_expiry = lease_expiry.replace(tzinfo=UTC)
                    if lease_expiry <= datetime.now(UTC):
                        lease_health = self._tr(
                            "Worker lease expired; inspect events before recovery."
                        )
                    else:
                        lease_health = self._tr("Worker lease is active.")
        detail_lines = [
            f"{task.task_type} · {self._tr(status)}",
            f"ID: {task.task_id}",
            f"Target: {task.target}",
            f"Tool: {task.tool_id}",
            f"{self._tr('Priority')}: {getattr(task, 'priority', 50)}/100",
            f"Action: {action}",
            f"Attempt: {task.attempt}",
            f"Created by: {task.created_by}",
            f"{self._tr('Worker')}: {task.worker_id or '—'}",
            f"{self._tr('Lease expires')}: {task.lease_expires_at or '—'}",
            f"{self._tr('Heartbeat')}: {task.heartbeat_at or '—'}",
        ]
        if lease_health:
            detail_lines.append(f"{self._tr('Lease health')}: {lease_health}")
        artifacts = self.task_artifacts_loader(task_id)
        stderr_parts = []
        for artifact in artifacts:
            if not str(artifact.get("name", "")).endswith(".stderr.txt"):
                continue
            stored = self.task_artifact_getter(
                task_id, str(artifact.get("artifact_id", ""))
            )
            content = stored.get("content") if stored else None
            if isinstance(content, bytes):
                stderr_parts.append(content.decode("utf-8", errors="replace"))
        stderr_text = "\n".join(stderr_parts)
        if task.error:
            detail_lines.append(f"{self._tr('Error')}: {task.error}")
        if task.error or stderr_text:
            from vre.application.worker_handoff import diagnose_task_error

            detail_lines.extend(
                diagnose_task_error(task.tool_id, task.error, stderr=stderr_text)
            )
        detail_lines.extend([
            f"{self._tr('Started')}: {task.started_at or '—'}",
            f"{self._tr('Finished')}: {task.finished_at or '—'}",
            f"{self._tr('Updated')}: {task.updated_at}",
            f"{self._tr('Input')}: {task.input}",
        ])
        core_handoff = task.input.get("aptt_core_operation")
        if isinstance(core_handoff, dict):
            detail_lines.extend([
                "",
                "Core operation handoff",
                f"Plan ID: {core_handoff.get('plan_id') or '—'}",
                f"Plan SHA-256: {core_handoff.get('plan_sha256') or '—'}",
                f"Operation: {core_handoff.get('operation_id') or '—'}",
                f"Entry point: {core_handoff.get('entry_point') or '—'}",
                "Verified evidence lineage:",
            ])
            verified_evidence = task.input.get("verified_evidence", [])
            if isinstance(verified_evidence, list):
                for evidence in verified_evidence:
                    if not isinstance(evidence, dict):
                        continue
                    category = evidence.get("key") or "unknown"
                    sources = evidence.get("sources", [])
                    if not isinstance(sources, list) or not sources:
                        detail_lines.append(f"  {category}: no source records")
                        continue
                    for source in sources:
                        if not isinstance(source, dict):
                            continue
                        detail_lines.append(
                            f"  {category}: record={source.get('record_id') or '—'} "
                            f"artifact={source.get('artifact_id') or '—'} "
                            f"sha256={source.get('artifact_sha256') or '—'} "
                            f"session={source.get('session_ref') or '—'}"
                        )
            expected_evidence = task.input.get("expected_evidence", [])
            if isinstance(expected_evidence, list) and expected_evidence:
                detail_lines.append(
                    "Expected evidence: " + ", ".join(str(item) for item in expected_evidence)
                )
            detail_lines.append("Task handoff does not start the Worker.")
        self.query_one("#tasks-detail", Static).update("\n".join(detail_lines))
        result_text = task.result if task.result is not None else "—"
        self.query_one("#tasks-result", Static).update(
            f"{self._tr('Task result')}\n{result_text}"
        )
        events = self.task_events_loader(task_id, limit=200)
        from vre.core.task_attempts import build_task_attempt_history

        attempt_history = build_task_attempt_history(
            task=task, events=events, artifacts=artifacts, max_events=200
        )
        attempt_lines = [
            f"Attempt #{item['attempt']} · {item['status']} · "
            f"{len(item['artifacts'])} artifacts"
            + (" · outcome uncertain" if item["uncertain"] else "")
            for item in attempt_history["attempts"]
        ]
        event_lines = [
            f"#{event.event_id} · {event.created_at} · {event.event_type}\\n"
            f"{event.from_status or '—'} → {event.to_status} · {event.actor}\\n"
            f"{self._tr('Payload')}: {event.payload}"
            for event in events
        ]
        self.query_one("#tasks-events", Static).update(
            "Attempt history\\n"
            + ("\\n".join(attempt_lines) if attempt_lines else self._tr("No Worker attempts."))
            + "\\n\\nLifecycle events\\n"
            + ("\\n".join(event_lines) if event_lines else self._tr("No task events."))
        )
        from vre.core.tasks import TaskAction, TaskStatus

        allowed_actions = {
            TaskStatus.AWAITING_OPERATOR: [
                TaskAction.OPERATOR_START,
                TaskAction.CANCEL,
            ],
            TaskStatus.AWAITING_APPROVAL: [
                TaskAction.APPROVE,
                TaskAction.CANCEL,
            ],
            TaskStatus.QUEUED: [TaskAction.CANCEL],
            TaskStatus.RUNNING: [TaskAction.CANCEL],
            TaskStatus.FAILED: [TaskAction.RETRY, TaskAction.CANCEL],
            TaskStatus.BLOCKED: [TaskAction.RETRY, TaskAction.CANCEL],
        }.get(task.status, [])
        action_select = self.query_one("#tasks-action", Select)
        self._set_select_options_preserving_value(
            action_select,
            [(self._tr(action.value), action.value) for action in allowed_actions],
        )
        self.query_one("#tasks-apply", Button).disabled = not allowed_actions
        self.query_one("#tasks-artifacts", Static).update("\n".join(
            f"{item.get('name') or item.get('artifact_id')} · "
            f"{item.get('media_type') or '—'} · "
            f"{self._tr('Size')}: {item.get('size_bytes', '—')} bytes · "
            f"SHA-256 {item.get('sha256')} · "
            f"{item.get('created_at') or '—'} · {item.get('created_by') or '—'}"
            for item in artifacts
        ) or self._tr("No task artifacts."))
        artifact_options = [
            (
                f"{item.get('name') or item.get('artifact_id')} · "
                f"{item.get('size_bytes', '—')} bytes · "
                f"{str(item.get('sha256') or '')[:12]}",
                str(item.get("artifact_id")),
            )
            for item in artifacts if item.get("artifact_id")
        ]
        artifact_select = self.query_one("#tasks-artifact-select", Select)
        self._set_select_options_preserving_value(artifact_select, artifact_options)
        if artifact_options and artifact_select.value is Select.NULL:
            artifact_select.value = artifact_options[0][1]
        self.query_one("#tasks-artifact-export-button", Button).disabled = (
            not artifact_options
        )
        self.query_one("#tasks-artifact-export-status", Static).update("")

    def _attach_task_dependencies(self) -> None:
        task_id = self.selected_task_id
        actor = self.query_one("#tasks-actor", Input).value.strip()
        raw_ids = self.query_one("#tasks-dependency-ids", Input).value.strip()
        if not task_id or not raw_ids:
            self._set_notice(self._tr("Select a Task and enter prerequisite IDs."))
            return
        if not actor:
            self._set_notice(self._tr("Task actor is required."))
            return
        import re

        prerequisite_ids = [item for item in re.split(r"[,\s]+", raw_ids) if item]
        if not 1 <= len(prerequisite_ids) <= 100:
            self._set_notice(self._tr("Specify between 1 and 100 prerequisite Task IDs."))
            return
        try:
            task = self.task_getter(task_id)
            if task is None or task.engagement_id != self._active_engagement_id():
                raise ValueError("Task is not part of the active Engagement.")
            self.task_dependencies_adder(task_id, prerequisite_ids, actor=actor)
            self.query_one("#tasks-dependency-ids", Input).value = ""
            self._set_notice(self._tr("Task prerequisites recorded."))
            self._refresh_tasks()
            self._show_task_details(task_id)
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Task prerequisites rejected')}: {exc}")

    def _export_selected_task_artifact(self) -> None:
        task_id = self.selected_task_id
        artifact_id = self.query_one("#tasks-artifact-select", Select).value
        destination_text = self.query_one("#tasks-artifact-path", Input).value.strip()
        if not task_id or artifact_id is Select.NULL:
            self._set_notice(self._tr("Select a Task artifact first."))
            return
        if not destination_text:
            self._set_notice(self._tr("Destination path is required."))
            return
        try:
            task = self.task_getter(task_id)
            engagement_id = self._active_engagement_id()
            if (
                task is None
                or engagement_id is None
                or task.engagement_id != engagement_id
            ):
                raise ValueError(self._tr("Artifact is unavailable in the active Engagement."))
            artifact = self.task_artifact_getter(task_id, str(artifact_id))
            if (
                artifact is None
                or artifact.get("task_id") != task_id
                or artifact.get("engagement_id") != engagement_id
            ):
                raise ValueError(self._tr("Artifact is unavailable in the active Engagement."))
            raw_content = artifact.get("content")
            if not isinstance(raw_content, (bytes, bytearray, memoryview)):
                raise ValueError(self._tr("Artifact content failed integrity validation."))
            content = bytes(raw_content)
            digest = hashlib.sha256(content).hexdigest()
            if (
                digest != artifact.get("sha256")
                or len(content) != int(artifact.get("size_bytes", -1))
            ):
                raise ValueError(self._tr("Artifact content failed integrity validation."))
            destination = Path(destination_text).expanduser()
            if destination.exists() and destination.is_dir():
                raise ValueError("Destination path must be a file, not a directory.")
            if not destination.parent.is_dir():
                raise ValueError("Destination directory does not exist.")
            temporary = destination.with_name(
                f".{destination.name}.{uuid4().hex}.tmp"
            )
            try:
                temporary.write_bytes(content)
                temporary.replace(destination)
            finally:
                if temporary.exists():
                    temporary.unlink()
            message = (
                f"{self._tr('Artifact exported and SHA-256 verified.')}\n"
                f"{destination} · SHA-256 {digest}"
            )
            self.query_one("#tasks-artifact-export-status", Static).update(message)
            self._set_notice(self._tr("Artifact exported and SHA-256 verified."))
        except (OSError, RuntimeError, ValueError, KeyError, TypeError) as exc:
            message = f"{self._tr('Artifact export failed')}: {exc}"
            self.query_one("#tasks-artifact-export-status", Static).update(message)
            self._set_notice(message)

    async def _execute_worker_once(self, engagement_id: str) -> bool:
        """Run one bounded Worker cycle scoped to the selected Engagement."""
        from vre.worker import TaskWorker, WorkerConfig

        worker = TaskWorker(WorkerConfig(worker_id=f"aptt-tui-{uuid4().hex[:16]}"))
        return await worker.run_once(engagement_id=engagement_id)

    async def _run_worker_once(self) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            self._set_notice(self._tr("Select an active Engagement to view its Tasks."))
            return
        self._worker_run_active = True
        button = self.query_one("#tasks-worker-run-once", Button)
        button.disabled = True
        self.query_one("#tasks-worker-status", Static).update(
            self._tr("Worker is processing one eligible Task…")
        )
        try:
            processed = await self.worker_once_runner(engagement_id)
            message = (
                self._tr("Worker processed one Task.")
                if processed else self._tr("Worker found no eligible queued Tasks.")
            )
            self.query_one("#tasks-worker-status", Static).update(message)
            self._set_notice(message)
            self._refresh_tasks()
            if processed:
                # A completed Worker cycle may have produced new assets,
                # reviewed-operation feedback, or artifacts. Rebuild the
                # campaign projection from persisted state immediately.
                self._refresh_campaign_discovery()
        except Exception as exc:
            message = f"{self._tr('Worker execution failed')}: {exc}"
            self.query_one("#tasks-worker-status", Static).update(message)
            self._set_notice(message)
        finally:
            self._worker_run_active = False
            button.disabled = self._active_engagement_id() is None

    def _apply_task_action(self) -> None:
        task_id = self.selected_task_id
        action_value = self.query_one("#tasks-action", Select).value
        actor = self.query_one("#tasks-actor", Input).value.strip()
        if not task_id or action_value is Select.NULL:
            self._set_notice(self._tr("Select a Task and an action."))
            return
        if not actor:
            self._set_notice(self._tr("Task actor is required."))
            return
        try:
            from vre.core.tasks import TaskAction

            task = self.task_getter(task_id)
            if task is None or task.engagement_id != self._active_engagement_id():
                raise ValueError("Task is not part of the active Engagement.")
            retry_acknowledged = False
            retry_reason = None
            if str(action_value) == "retry":
                retry_acknowledged = self.query_one(
                    "#tasks-retry-acknowledge", Checkbox
                ).value
                retry_reason = self.query_one("#tasks-retry-reason", Input).value.strip()
                if not retry_acknowledged or not retry_reason:
                    raise ValueError(
                        self._tr(
                            "Retry requires acknowledgement and an operator reason."
                        )
                    )
            self.task_transition(
                task_id,
                TaskAction(str(action_value)),
                actor=actor,
                retry_acknowledged=retry_acknowledged,
                retry_reason=retry_reason,
            )
            self._set_notice(self._tr("Task action recorded."))
            self._refresh_tasks()
            self._show_task_details(task_id)
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Task action rejected')}: {exc}")

    def action_show_tools(self) -> None:
        self._show_view("tools")
        self._refresh_tools_catalog()
        self.call_after_refresh(
            lambda: self.query_one("#tools-search").scroll_visible(animate=False)
        )

    def action_show_scope(self) -> None:
        self._show_view("scope")
        self._refresh_scope()

    def action_show_assets(self) -> None:
        self._show_view("assets")
        self._refresh_assets()

    def action_show_attack_graph(self) -> None:
        self._show_view("attack-graph")
        self._refresh_attack_graph()

    def action_show_inventory(self) -> None:
        self._show_view("inventory")
        self._refresh_kubernetes_history()

    def action_show_findings(self) -> None:
        self._show_view("findings")
        self._refresh_findings()

    def action_show_recommendations(self) -> None:
        self._show_view("recommendations")
        self._refresh_recommendations()

    @staticmethod
    def _set_select_options_preserving_value(
        select: Select,
        options: Sequence[tuple[str, str]],
        *,
        select_first: bool = False,
    ) -> None:
        """Relabel a selector while preserving selection and optional defaults."""
        selected = select.value
        normalized_options = list(options)
        values = {value for _, value in normalized_options}
        select.set_options(normalized_options)
        if selected in values:
            select.value = selected
        elif select_first and normalized_options:
            # Select(allow_blank=True) deliberately starts empty. Planner
            # operation lists, however, need a usable default after mount or
            # locale refresh; otherwise every Planner action sees Select.NULL.
            select.value = normalized_options[0][1]

    def _refresh_engagement_select_options(self) -> None:
        """Localize engagement selectors without mutating hidden Select widgets."""
        self._set_select_options_preserving_value(
            self.query_one("#engagement-profile", Select),
            [(self._tr(label), value) for label, value in (
                ("Black box", "black_box"), ("Gray box", "gray_box"),
                ("White box", "white_box"), ("Hybrid", "hybrid"),
            )],
        )
        self._set_select_options_preserving_value(
            self.query_one("#engagement-mode", Select),
            [(self._tr(label), value) for label, value in (
                ("Manual", "manual"), ("Assisted", "assisted"),
                ("Automated", "automated"),
            )],
        )
        self._set_select_options_preserving_value(
            self.query_one("#engagement-scope-mode", Select),
            [(self._tr(label), value) for label, value in (
                ("Scoped", "scoped"), ("Unscoped", "unscoped"),
            )],
        )
        self._set_select_options_preserving_value(
            self.query_one("#engagement-impact", Select),
            [(self._tr(label), value) for label, value in (
                ("Passive", "passive"), ("Low impact", "low_impact"),
                ("Active", "active"), ("Intrusive", "intrusive"),
            )],
        )

    def _change_language(self, language: str) -> None:
        if not self.is_mounted or language == self.language:
            return
        try:
            self.preferences_store.save_language(language)
        except (OSError, ValueError) as exc:
            self._apply_language()
            self._set_notice(f"Language preference could not be saved: {exc}")
            return
        self.language = language
        self._apply_language()
        message = "Язык интерфейса изменён." if language == "ru" else "Workspace language updated."
        self._set_notice(message)

    def _apply_language(self) -> None:
        # Ignore late preference notifications after the active Textual Screen
        # has been unmounted; all widget updates below require a live DOM.
        if not self.is_mounted:
            return
        try:
            active_screen = self.screen
        except ScreenStackError:
            return
        if not active_screen.is_mounted:
            return
        # Textual's Select owns the expanded state that controls its
        # temporary CommandPalette. Popping that screen directly leaves the
        # Select expanded, allowing it to reopen during the next refresh.
        # Collapse the owning widgets first, then discard only a leftover
        # transient Select palette.
        for selector in self.query(Select):
            if selector.expanded:
                # Collapse synchronously before relabeling options. Posting
                # SelectOverlay.Dismiss queues a message, so set_options()
                # can otherwise rebuild a still-focused overlay; the queued
                # dismissal then races with the rebuilt option list.
                selector.expanded = False
                selector.focus()
        try:
            active_screen = self.screen
        except ScreenStackError:
            return
        while type(active_screen).__name__ == "CommandPalette":
            self.pop_screen()
            try:
                active_screen = self.screen
            except ScreenStackError:
                return
            if not active_screen.is_mounted:
                return
        self.title = TUI_WORDMARK
        self.sub_title = self._tr("Assessment operations")
        labels = {
            "nav-dashboard": "Dashboard", "nav-stages": "Assessment stages",
            "nav-projects": "Projects",
            "nav-engagements": "Engagements", "nav-scope": "Scope",
            "nav-assets": "Assets & Evidence", "nav-findings": "Findings",
            "nav-planner": "Core Planner", "nav-tasks": "Tasks",
            "nav-tools": "Tools", "nav-reports": "Reports & History",
            "nav-settings": "Workspace preferences", "nav-recommendations": "Recommendations",
            "nav-inventory": "Container & Kubernetes", "nav-timeline": "Timeline",
            "nav-kb": "Knowledge Base", "nav-adapters": "Adapters",
            "nav-diagnostics": "Diagnostics", "nav-help": "Help & shortcuts",
            "planner-preview": "Preview plan", "planner-save": "Save plan",
            "planner-history-refresh": "Refresh history",
            "planner-handoff": "Create Task from saved plan",
            "planner-review-save": "Record artifact review",
            "tools-search-button": "Search",
            "tools-option-apply": "Apply option to profile draft",
            "tools-profile-save": "Save tool profile",
            "tools-profile-reset": "Reset saved profile",
            "tools-nmap-prepare": "Create Nmap Task",
            "docker-container-import": "Import containers",
            "docker-image-import": "Import images", "k8s-rbac-review": "Review RBAC",
            "k8s-inventory-import": "Import Kubernetes",
            "k8s-workload-diff": "Compare workloads",
            "k8s-assess-preview": "Preview full assessment",
            "k8s-assess-save": "Analyze and save",
            "k8s-history-refresh": "Refresh history",
            "scope-save": "Save scope policy", "scope-evaluate": "Evaluate target",
            "asset-new": "Add asset observation", "asset-save": "Add asset observation",
            "asset-cancel": "Cancel", "asset-relationship-new": "Add asset relationship",
            "asset-relationship-save": "Save relationship", "asset-relationship-cancel": "Cancel",
            "attack-path-add-edge": "Add transition",
            "attack-path-undo-edge": "Undo last transition",
            "attack-path-clear": "Clear draft",
            "attack-path-create": "Create path claim",
            "attack-path-evaluate": "Evaluate selected path",
            "attack-path-evidence-new": "Add evidence record",
            "evidence-record-new": "Add evidence record to selected subject",
            "evidence-record-save": "Append evidence record",
            "evidence-record-cancel": "Cancel",
            "attack-path-evidence-save": "Append evidence record",
            "attack-path-evidence-cancel": "Cancel",
            "finding-update": "Update finding",
            "recommendation-update": "Update recommendation",
            "dashboard-stages": "1 · Assessment stages",
            "stage-open": "Open stage workspace",
            "stage-open-planner": "Open selected operation in Core Planner",
            "stage-open-tasks": "Tasks",
            "stage-open-findings": "Findings",
            "stage-open-assets": "Assets & Evidence",
            "stage-open-tools": "Tools",
            "stage-open-reports": "Reports",
            "stage-open-scope": "Scope",
            "stage-open-attack-graph": "Attack Graph",
            "stage-open-recommendations": "Recommendations",
            "stage-open-timeline": "Timeline",
            "stage-open-poc": "PoC Engine",
            "stage-open-kb": "Knowledge Base",
            "project-new": "＋ New project",
            "project-archive": "Archive active project",
            "project-edit": "Edit active project",
            "project-save": "Save project" if self.editing_project_id else "Create project",
            "project-cancel": "Cancel", "engagement-new": "＋ New engagement",
            "engagement-edit": "Edit active engagement",
            "engagement-close": "Close active engagement",
            "engagement-save": (
                "Save engagement" if self.editing_engagement_id else "Create engagement"
            ),
            "engagement-cancel": "Cancel", "engagement-strategy-edit": "Edit Stealth Strategy",
            "strategy-save": "Save Stealth Strategy", "strategy-cancel": "Cancel",
            "reports-refresh": "Refresh reports", "reports-compare": "Compare",
            "timeline-refresh": "Refresh timeline", "kb-search-button": "Search",
            "kb-validate": "Validate Knowledge Base", "adapters-refresh": "Refresh adapters",
            "diagnostics-run": "Run diagnostics", "backup-create": "Create PostgreSQL backup",
            "backup-verify": "Verify backup", "settings-save": "Save workspace settings",
        }
        for widget_id, label in labels.items():
            self.query_one(f"#{widget_id}", Button).label = self._tr(label)
        for language, widget_id, label in (
            ("en", "language-en", "English"),
            ("ru", "language-ru", "Russian"),
        ):
            button = self.query_one(f"#{widget_id}", Button)
            button.label = self._tr(label)
            button.variant = "primary" if self.language == language else "default"
        self.query_one("#dashboard-title", Label).update(self._tr("Operator Dashboard"))
        self.query_one("#stages-title", Label).update(self._tr("Assessment lifecycle"))
        self.query_one("#stages-intro", Static).update(self._tr(
            "Choose one of the twelve assessment areas. Entry is independent: "
            "start wherever the required context and evidence exist."
        ))
        self.query_one("#stage-operation-label", Label).update(self._tr("Available operations"))
        self.query_one("#projects-title", Label).update(self._tr("Projects"))
        self.query_one("#engagements-title", Label).update(self._tr("Engagements"))
        self.query_one("#settings-title", Label).update(self._tr("Workspace preferences"))
        self.query_one("#reports-title", Label).update(self._tr("Reports & History"))
        self.query_one("#timeline-title", Label).update(self._tr("Engagement Timeline"))
        self.query_one("#kb-title", Label).update(self._tr("Knowledge Base"))
        self.query_one("#adapters-title", Label).update(self._tr("Adapter management"))
        self.query_one("#attack-paths-title", Label).update(self._tr("Attack Paths"))
        self.query_one("#attack-path-draft-label", Label).update(
            self._tr("Draft path transitions")
        )
        self.query_one("#attack-path-evidence-label", Label).update(
            self._tr("Path evidence history")
        )
        self.query_one("#attack-path-relationship", Select).prompt = self._tr(
            "Select relationship"
        )
        self.query_one("#attack-path-evidence-subject", Select).prompt = self._tr(
            "Select evidence subject"
        )
        self.query_one("#attack-path-evidence-note", Static).update(self._tr(
            "Validated evidence requires a succeeded in-scope Task and "
            "an immutable Task Artifact whose SHA-256 is verified."
        ))
        self._refresh_attack_path_relationship_options(
            list(self._attack_path_relationships_by_id.values())
        )
        self._set_select_options_preserving_value(
            self.query_one("#attack-path-evidence-kind", Select),
            [
                (self._tr("Observation"), "observation"),
                (self._tr("Validation"), "validation"),
                (self._tr("Contradiction"), "contradiction"),
                (self._tr("Review"), "review"),
            ],
        )
        self._set_select_options_preserving_value(
            self.query_one("#attack-path-evidence-outcome", Select),
            [
                (self._tr("Observed"), "observed"),
                (self._tr("Validated"), "validated"),
                (self._tr("Contradicted"), "contradicted"),
                (self._tr("Inconclusive"), "inconclusive"),
            ],
        )
        self.query_one("#attack-path-intro", Static).update(self._tr(
            "Build an ordered path from existing engagement relationships. "
            "Only validated evidence with immutable task artifacts can confirm transitions."
        ))
        self.query_one("#diagnostics-title", Label).update(self._tr("Diagnostics & Backups"))
        self.query_one("#help-title", Label).update(self._tr("Help & keyboard shortcuts"))
        self.query_one("#planner-title", Label).update(self._tr("Core Planner"))
        self.query_one("#tools-title", Label).update(self._tr("Tools"))
        for widget_id, label in {
            "evidence-records-title": "Evidence Records",
            "evidence-record-subject-kind-label": "Evidence subject type",
            "planner-inputs-label": "Required operator inputs",
            "planner-evidence-source-label": "Trusted evidence artifact (optional)",
            "planner-history-title": "Saved plan history",
            "planner-handoff-title": "Task handoff",
            "planner-review-title": "Artifact review",
            "tools-nmap-form-title": "Prepare supported Nmap task",
            "inventory-paste-label": (
                "Paste Docker/Kubernetes inventory JSON when the corresponding "
                "file path is empty."
            ),
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        for widget_id, label in {
            "engagement-profile-label": "Assessment profile",
            "engagement-mode-label": "Operating mode",
            "engagement-scope-mode-label": "Scope mode",
            "engagement-impact-label": "Execution impact",
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        for widget_id, placeholder in {
            "evidence-record-source": "Evidence source",
            "evidence-record-actor": "Evidence actor",
            "evidence-record-version": "Source version (optional)",
            "evidence-record-task": "Task ID (required for validation)",
            "evidence-record-ref": "Source reference (optional)",
            "evidence-record-artifact": "Immutable Task Artifact ID",
            "evidence-record-sha256": "Artifact SHA-256",
            "evidence-record-observed-at": "Observed at (ISO-8601, optional)",
            "evidence-record-context": "Evidence context JSON",
            "evidence-record-supersedes": "Supersedes evidence record ID (optional)",
            "planner-target": "Task target",
            "docker-container-source-name": "Source name (optional)",
            "docker-image-source-name": "Source name (optional)",
            "k8s-source-name": "Source name (optional)",
            "docker-container-created-by": "Created by",
            "docker-image-created-by": "Created by",
            "k8s-created-by": "Created by",
            "k8s-assessment-created-by": "Created by",
            "k8s-history-cluster-filter": "Filter history by cluster ID",
            "k8s-history-limit": "History limit",
            "scope-policy-json-file": "Optional scope policy JSON file",
            "scope-created-by": "Created by",
            "planner-actor": "Created by",
            "planner-review-actor": "Reviewer",
            "planner-review-rationale": "Review rationale",
            "tools-search": "Search tool, ID, domain, action or platform",
            "tools-target": "Target IP, CIDR or DNS hostname",
            "tools-nmap-scripts": "NSE script selector (comma-separated)",
            "tools-nmap-ports": (
                "Port selection (optional, e.g. 22,80,443 or 1-1024)"
            ),
            "tools-nmap-retries": "Max retries (optional, 0–10)",
            "tools-actor": "Operator",
            "attack-path-impact": "Declared terminal impact objective",
            "attack-path-evidence-source": "Evidence source",
            "attack-path-evidence-version": "Source version (optional)",
            "attack-path-evidence-actor": "Actor",
            "attack-path-evidence-task": "Task ID (optional)",
            "attack-path-evidence-artifact": "Immutable Task Artifact ID",
            "attack-path-evidence-sha256": "Artifact SHA-256",
            "attack-path-evidence-ref": "Source reference (optional)",
            "attack-path-evidence-observed-at": "Observed at (ISO-8601, optional)",
            "attack-path-evidence-context": "Additional context JSON",
            "attack-path-evidence-supersedes": "Supersedes evidence record ID (optional)",
        }.items():
            self.query_one(f"#{widget_id}", Input).placeholder = self._tr(placeholder)
        self.query_one("#planner-evidence-source", Select).prompt = self._tr(
            "Select a persisted evidence artifact"
        )
        self.query_one("#planner-tool-select", Select).prompt = self._tr(
            "Select a tool for Task handoff"
        )
        self.query_one("#planner-intro", Static).update(self._tr(
            "Choose any supported operation and lifecycle entry point. "
            "Planning is analysis-only; it never executes a tool."
        ))
        self.query_one("#tools-intro", Static).update(self._tr(
            "The catalog describes declared capabilities. Presence in the catalog "
            "does not imply execution support."
        ))
        self.query_one("#tools-profile-editor-title", Label).update(
            self._tr("Tool option profile")
        )
        self.query_one("#tools-option-select", Select).prompt = self._tr(
            "Select a native option"
        )
        self.query_one("#tools-option-value-input", Input).placeholder = self._tr(
            "Enter a value or '-' to clear"
        )
        self.query_one("#language-label", Label).update(self._tr("Workspace language"))
        self.query_one("#settings-theme-label", Label).update(self._tr("Color theme"))
        self.query_one("#settings-output-label", Label).update(self._tr("Result density"))
        self._set_select_options_preserving_value(
            self.query_one("#tools-nmap-timing", Select),
            [(self._tr("Automatic / profile default"), "auto")]
            + [
                (f"T{i} · {self._tr(label)}", f"T{i}")
                for i, label in enumerate(
                    ("Paranoid", "Sneaky", "Polite", "Normal", "Aggressive", "Insane")
                )
            ],
        )
        self._set_select_options_preserving_value(
            self.query_one("#tools-nmap-profile", Select),
            [
                (self._tr("Quick TCP · 100 common ports"), "quick_tcp"),
                (self._tr("Top TCP · 1,000 common ports"), "top_tcp"),
                (self._tr("SYN TCP · 1,000 common ports"), "syn_tcp"),
                (self._tr("Full TCP · all 65,535 ports"), "full_tcp"),
                (self._tr("OS detection · TCP fingerprint"), "os_detection"),
                (self._tr("NSE · default and safe scripts"), "nse"),
                (self._tr("Top UDP · 100 common ports"), "top_udp"),
                (self._tr("Common UDP · selected service ports"), "common_udp"),
                (self._tr("Combined TCP + UDP · top 100 each"), "tcp_udp"),
            ],
        )
        self._set_select_options_preserving_value(
            self.query_one("#settings-theme", Select),
            [(self._tr("Default"), "auto"), (self._tr("Dark"), "dark"),
             (self._tr("Light"), "light")],
        )
        self._set_select_options_preserving_value(
            self.query_one("#settings-output-style", Select),
            [(self._tr("Detailed"), "detailed"), (self._tr("Compact"), "compact")],
        )
        self._set_select_options_preserving_value(
            self.query_one("#reports-filter", Select),
            [(self._tr("Active Engagement"), "active"),
             (self._tr("All reports"), "all")],
        )
        for widget_id, label in {
            "backup-title": "Database backup",
            "reports-compare-title": "Compare two reports",
            "settings-theme-label": "Color theme",
            "settings-output-label": "Result density",
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        for widget_id, message in {
            "settings-note": (
                "Preferences are local to this workstation; secrets are not stored here."
            ),
            "kb-intro": (
                "Offline reference library. Reading articles does not change assessment state."
            ),
            "adapters-intro": (
                "This inventory reports registered capabilities; it does not enable "
                "or execute tools. Only explicitly implemented adapters are executable."
            ),
            "diagnostics-summary": (
                "Read-only environment checks. Credential values are never displayed."
            ),
            "timeline-detail": "Select an event to inspect its provenance.",
            "report-detail": "Select a report to inspect its saved results.",
        }.items():
            self.query_one(f"#{widget_id}", Static).update(self._tr(message))
        for widget_id, placeholder in {
            "kb-search": "Search articles",
            "timeline-limit": "Event limit (1–500)",
            "backup-path": "Destination .dump file path",
            "backup-confirm": "Type BACKUP to confirm",
        }.items():
            self.query_one(f"#{widget_id}", Input).placeholder = self._tr(placeholder)
        self.query_one("#language-description", Static).update(
            self._tr("Choose the language used by the interactive workspace.")
        )
        self.query_one("#project-name", Input).placeholder = self._tr("Project name")
        self.query_one("#project-description", Input).placeholder = self._tr(
            "Description (optional)"
        )
        self.query_one("#engagement-name", Input).placeholder = self._tr("Engagement name")
        self.query_one("#engagement-objective", Input).placeholder = self._tr(
            "Objective (optional)"
        )
        self.query_one("#strategy-reason",
            Input).placeholder = self._tr("Reason for strategy change")
        for widget_id, label in {
            "strategy-history-title": "Stealth Strategy history",
            "strategy-profile-label": "Stealth Strategy profile",
            "strategy-execution-label": "Execution approach",
            "strategy-rate-label": "Request rate per second",
            "strategy-concurrency-label": "Maximum concurrency",
            "strategy-depth-label": "Collection depth",
            "strategy-retries-label": "Retry budget",
            "strategy-windows-label": "Scheduling windows (comma-separated)",
            "strategy-defenders-label": "Are defenders informed?",
            "strategy-telemetry-label": "Expected telemetry (comma-separated)",
            "strategy-objectives-label": "Detection objectives (comma-separated)",
            "strategy-stop-conditions-label": "Stop conditions (comma-separated)",
            "strategy-recovery-label": "Recovery plan",
            "strategy-phase-pause-label": "Pause between phases",
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        for widget_id, label in {
            "scope-title": "Scope", "assets-title": "Assets & Evidence",
            "findings-title": "Findings", "recommendations-title": "Recommendations",
            "inventory-title": "Container & Kubernetes",
            "docker-container-title": "Docker container inventory",
            "docker-image-title": "Docker image inventory",
            "k8s-inventory-title": "Kubernetes inventory and RBAC",
            "k8s-assessment-title": "Temporal assessment and workload comparison",
            "k8s-history-title": "Kubernetes assessment history",
            "scope-kind-label": "Inclusion kind", "scope-history-title": "Scope policy history",
            "scope-evaluate-title": "Evaluate target",
                "evidence-observations-title": "Evidence observations",
            "evidence-artifacts-title": "Scanner evidence artifacts",
            "asset-relationships-title": "Asset relationships",
            "asset-relationship-target-label": "Target asset",
            "asset-relationship-type-label": "Relationship type",
            "asset-relationship-source-label": "Relationship source",
            "asset-relationship-ref-label": "Relationship evidence reference",
            "asset-relationship-confidence-label": "Confidence",
            "asset-type-label": "Asset type", "asset-confidence-label": "Confidence",
            "finding-events-title": "Finding events",
        }.items():
            self.query_one(f"#{widget_id}", Label).update(self._tr(label))
        self.query_one("#scope-inclusion",
            Input).placeholder = self._tr("Inclusion rules separated by ;")
        self.query_one("#scope-exclusion",
            Input).placeholder = self._tr("Exclusion rules separated by ; (optional)")
        self.query_one("#scope-ports",
            Input).placeholder = self._tr("Ports applied to every rule (optional, comma-separated)")
        self.query_one("#scope-protocols", Input).placeholder = self._tr(
            "Protocols applied to every rule (optional, comma-separated)"
        )
        self.query_one("#scope-reason", Input).placeholder = self._tr("Change reason")
        self.query_one("#scope-valid-from", Input).placeholder = self._tr("Valid from (ISO-8601)")
        self.query_one("#scope-valid-until", Input).placeholder = self._tr("Valid until (ISO-8601)")
        self.query_one("#scope-target", Input).placeholder = self._tr("Target")
        self.query_one("#asset-value", Input).placeholder = self._tr("Asset value")
        self.query_one("#asset-display-name",
            Input).placeholder = self._tr("Display name (optional)")
        self.query_one("#asset-source", Input).placeholder = self._tr("Evidence source")
        self.query_one("#asset-source-ref",
            Input).placeholder = self._tr("Evidence source reference (optional)")
        self.query_one("#asset-relationship-source", Input).placeholder = self._tr(
            "Relationship source"
        )
        self.query_one("#asset-relationship-ref",
            Input).placeholder = self._tr("Relationship evidence reference")
        self.query_one("#evidence-file",
            Input).placeholder = self._tr("Path to scanner output file")
        self.query_one("#finding-note", Input).placeholder = self._tr("Audit note (optional)")
        for widget_id, placeholder in {
            "docker-container-file": "Path to Docker container inspect JSON",
            "docker-image-file": "Path to Docker image inspect JSON",
            "k8s-cluster-id": "Explicit cluster ID",
            "k8s-cluster-name": "Cluster display name (optional)",
            "k8s-inventory-file": "Path to Kubernetes inventory JSON",
            "k8s-previous-file": "Previous snapshot JSON",
            "k8s-current-file": "Current snapshot JSON",
            "k8s-audit-file": "Kubernetes Audit Events JSON",
            "k8s-previous-time": "Previous capture time (ISO-8601)",
            "k8s-current-time": "Current capture time (ISO-8601)",
            "k8s-save-confirm": "Type SAVE to persist immutable analysis",
        }.items():
            self.query_one(f"#{widget_id}", Input).placeholder = self._tr(placeholder)
        self.query_one("#k8s-history-table", DataTable).clear(columns=True)
        self.query_one("#k8s-history-table", DataTable).add_columns(*(
            self._tr(label)
            for label in ("Cluster", "Created", "Capture window", "Analyzer", "Operator")
        ))
        for table_id, columns in {
            "planner-history-table": ("Created", "Operation", "Entry point", "Status", "SHA-256"),
            "tools-table": ("Tool", "Integration", "Execution", "Domains", "Platforms"),
            "reports-table": (
                "ID", "Engagement", "Imported", "Parser", "Services", "Findings", "CVEs"
            ),
            "timeline-table": ("Occurred", "Type", "Entity", "Actor", "Summary"),
            "kb-table": ("Title", "Status", "Category", "KB ID"),
            "diagnostics-table": ("Check", "Status", "Details"),
            "adapters-table": (
                "Tool", "Integration", "Execution", "Executable", "Actions", "Platforms"
            ),
        }.items():
            table = self.query_one(f"#{table_id}", DataTable)
            table.clear(columns=True)
            table.add_columns(*(self._tr(label) for label in columns))
        self._set_select_options_preserving_value(
            self.query_one("#planner-operation", Select),
            [(self._tr(str(item["title"])), str(item["operation_id"]))
             for item in self.operation_loader()],
            select_first=True,
        )
        selected_operation_id = self.query_one("#planner-operation", Select).value
        selected_operation = next(
            (item for item in self.operation_loader()
             if item["operation_id"] == selected_operation_id),
            None,
        )
        self._set_select_options_preserving_value(
            self.query_one("#planner-entry-point", Select),
            [(self._tr(str(value)), str(value))
             for value in (selected_operation or {}).get("entry_points", [])],
        )
        self._set_select_options_preserving_value(
            self.query_one("#planner-tool-select", Select),
            [(f"{self._tr(item.display_name)} ({item.tool_id})", item.tool_id)
             for item in self.tool_registry.list()],
        )
        self._configure_planner_operation()
        self._set_select_options_preserving_value(
            self.query_one("#planner-approval", Select),
            [(self._tr("Approval required"), "true"),
             (self._tr("No additional approval"), "false")],
        )
        self._set_select_options_preserving_value(
            self.query_one("#planner-third-party", Select),
            [(self._tr("Third-party unknown"), "unknown"),
             (self._tr("Third-party: yes"), "true"),
             (self._tr("Third-party: no"), "false")],
        )
        self._set_select_options_preserving_value(
            self.query_one("#planner-review-decision", Select),
            [(self._tr("Accept as evidence"), "accepted"),
             (self._tr("Reject"), "rejected")],
        )
        self._set_select_options_preserving_value(
            self.query_one("#tools-third-party", Select),
            [(self._tr("Third-party unknown"), "unknown"),
             (self._tr("Third-party: yes"), "true"),
             (self._tr("Third-party: no"), "false")],
        )
        # Keep the language selector's option model stable while handling its
        # own Changed event. Replacing its options here emits another Changed
        # notification and can re-enter language persistence with a stale value.
        # Language names are intentionally self-identifying in both locales.
        # Engagement selectors are refreshed only while their editor is
        # visible. Updating Select options in a hidden view can leave Textual's
        # internal SelectOverlay geometry stale when the view is shown later.
        if self.query_one("#engagement-form").display:
            self._refresh_engagement_select_options()
        self._set_select_options_preserving_value(
            self.query_one("#asset-relationship-type", Select), 
            [
                (self._tr(label.replace("_", " ").title()), label)
                for label in (
                    "contains_component", "runs_component", "serves_application",
                    "hosts_service", "depends_on", "runs_image", "runs_on_host",
                    "has_manifest", "describes_image", "contains_node",
                    "contains_namespace", "contains_resource", "owns_workload",
                    "manages_pod", "schedules_pod", "selects_pod", "routes_to_pod",
                )
            ]
        )
        self._set_select_options_preserving_value(
            self.query_one("#asset-relationship-confidence", Select), 
            [(self._tr(label.title()), label) for label in ("high", "medium", "low", "unverified")]
        )
        self._set_select_options_preserving_value(self.query_one("#asset-type", Select), 
            [
                (self._tr(label.replace("_", " ").title()), label)
                for label in (
                    "ip_address", "hostname", "domain", "network", "url", "application",
                    "cloud_resource", "device", "software_component", "host",
                    "container_instance", "container_image", "oci_image", "sbom_document",
                    "k8s_cluster", "k8s_node", "k8s_namespace", "k8s_workload",
                    "k8s_pod", "k8s_service",
                )
            ]
        )
        self._set_select_options_preserving_value(self.query_one("#asset-confidence", Select), 
            [(self._tr(label.title()), label) for label in ("high", "medium", "low", "unverified")]
        )
        self._set_select_options_preserving_value(self.query_one("#finding-status", Select), 
            [(self._tr(label.replace("_", " ").title()), label)
             for label in ("new", "confirmed", "false_positive", "accepted", "fixed")]
        )
        self._set_select_options_preserving_value(self.query_one("#recommendation-status", Select), 
            [(self._tr(label.title()), label)
             for label in ("suggested", "executed", "inconclusive", "completed")]
        )
        self._set_select_options_preserving_value(self.query_one("#scope-eval-action", Select), 
            [
                (self._tr(action.value.replace("_", " ").title()), action.value)
                for action in self._scope_action_type
            ]
        )
        projects = self.query_one("#project-table", DataTable)
        engagements = self.query_one("#engagement-table", DataTable)
        projects.clear(columns=True)
        engagements.clear(columns=True)
        projects.add_columns(*(self._tr(x) for x in ("Project", "Status", "Description")))
        engagements.add_columns(*(self._tr(x) for x in ("Engagement", "Status", "Objective")))
        strategy_history_table = self.query_one("#strategy-history-table", DataTable)
        strategy_history_table.clear(columns=True)
        strategy_history_table.add_columns(*(self._tr(x) for x in ("Version", "Actor", "Reason",
            "Created")))
        table_columns = {
            "scope-history-table": ("Version", "Created", "Actor", "Reason"),
            "scope-decisions-table": ("Version", "Target", "Action", "Decision", "Reason"),
            "asset-table": ("Type", "Asset", "Observations", "Last observed"),
            "asset-evidence-table": ("Source", "Reference", "Confidence", "Observed", "Created by"),
            "evidence-record-table": ("Subject", "Kind", "Outcome", "Source", "Recorded", "Actor"),
            "asset-relationship-table": ("From", "Relationship", "To", "Source", "Confidence"),
            "access-context-table": (
                "Principal", "Method", "Privilege", "State", "Asset", "Updated"
            ),
            "post-access-analysis-table": ("Principal", "Asset", "Review", "Basis", "Status"),
            "post-access-operation-table": (
                "Session", "Core operation", "Phase", "Status", "Missing prerequisites",
                "Verified evidence lineage",
            ),
            "evidence-report-table": ("ID", "Imported", "Parser", "Findings", "Services", "CVEs"),
            "finding-table": ("Severity", "Title", "Host", "Status", "Occurrences"),
            "finding-events-table": ("From", "To", "Actor", "Note", "Created"),
            "recommendation-table": ("Priority", "Objective", "Target", "Tool", "Status", "Seen"),
        }
        for widget_id, columns in table_columns.items():
            table = self.query_one(f"#{widget_id}", DataTable)
            table.clear(columns=True)
            table.add_columns(*(self._tr(column) for column in columns))
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._refresh_assessment_stages()
        if self.query_one("#reports-view").display:
            self._refresh_reports()
        if self.query_one("#timeline-view").display:
            self._refresh_timeline()
        if self.query_one("#kb-view").display:
            self._refresh_kb()
        if self.query_one("#adapters-view").display:
            self._refresh_adapters()
        if self.query_one("#diagnostics-view").display:
            self._run_diagnostics()
        if self.active_engagement is not None:
            if self.query_one("#scope-view").display:
                self._refresh_scope()
            if self.query_one("#assets-view").display:
                self._refresh_assets()
            if self.query_one("#findings-view").display:
                self._refresh_findings()
            if self.query_one("#recommendations-view").display:
                self._refresh_recommendations()
        self._update_context_label()
        if self.query_one("#inventory-view").display:
            self._refresh_kubernetes_history()
        if self.active_project is not None:
            self._render_project_details(self.active_project)
        if self.active_engagement is not None and self.active_project is not None:
            self._render_engagement_details(self.active_project, self.active_engagement)
        # Workspace refreshes may update Select options while a menu is open.
        # Collapse transient overlays before returning to the event loop.
        for selector in self.query(Select):
            if selector.expanded:
                selector.expanded = False
        try:
            refreshed_screen = self.screen
        except ScreenStackError:
            return
        if type(refreshed_screen).__name__ == "CommandPalette":
            self.pop_screen()

    def _render_project_details(self, project: Any) -> None:
        self.query_one("#project-details", Static).update(
            f"{project.name}  ·  {self._tr(str(project.status))}\n"
            f"{project.description or self._tr('No description')}"
        )
        self.query_one("#project-edit", Button).disabled = project.status != "active"

    def _render_engagement_details(self, project: Any, engagement: Any) -> None:
        self.query_one("#engagement-edit", Button).disabled = (
            engagement.status != "active"
        )
        self.query_one("#engagement-strategy-edit", Button).disabled = (
            engagement.status != "active"
        )
        strategy = getattr(engagement, "stealth_strategy", None)
        strategy_profile = (
            strategy.get("profile", "standard")
            if isinstance(strategy, dict)
            else getattr(strategy, "profile", "standard")
        )
        lifecycle_entry_point = getattr(
            engagement, "lifecycle_entry_point", "external_reconnaissance"
        )
        self.query_one("#engagement-details", Static).update(
            f"{self._tr('Project')}: {project.name}\n"
            f"{self._tr('Engagement')}: {engagement.name}\n"
            f"{self._tr('Status')}: {self._tr(str(engagement.status))}\n"
            f"{self._tr('Objective')}: {engagement.objective or '—'}\n"
            f"{self._tr('Assessment profile')}: "
            f"{self._tr(str(engagement.assessment_profile))}\n"
            f"{self._tr('Operating mode')}: "
            f"{self._tr(str(engagement.operating_mode))}\n"
            f"{self._tr('Scope mode')}: {self._tr(str(engagement.scope_mode))}\n"
            f"{self._tr('Execution impact')}: "
            f"{self._tr(str(engagement.execution_impact_profile))}\n"
            f"{self._tr('Stealth Strategy')}: "
            f"{strategy_profile} "
            f"(v{getattr(engagement, 'stealth_strategy_version', 1)})\n"
            f"{self._tr('Lifecycle entry point')}: "
            f"{self._tr(str(lifecycle_entry_point))}"
        )

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id
        if button_id == "language-en":
            self._change_language("en")
        elif button_id == "language-ru":
            self._change_language("ru")
        elif button_id == "dashboard-stages":
            self.action_show_stages()
        elif button_id == "dashboard-campaign-start":
            self._start_campaign_setup()
        elif button_id == "nav-stages":
            self.action_show_stages()
        elif button_id == "stage-open":
            self._open_selected_stage_workspace()
        elif button_id == "stage-open-planner":
            self._open_selected_stage_operation()
        elif button_id == "stage-progress-start":
            self._transition_selected_stage("start")
        elif button_id == "stage-progress-complete":
            self._transition_selected_stage("complete")
        elif button_id == "stage-progress-skip":
            self._transition_selected_stage("skip")
        elif button_id == "stage-open-tasks":
            self.action_show_tasks()
        elif button_id == "stage-open-findings":
            self.action_show_findings()
        elif button_id == "stage-open-assets":
            self.action_show_assets()
        elif button_id == "stage-open-tools":
            self._open_selected_stage_tool()
        elif button_id == "stage-open-reports":
            self.action_show_reports()
        elif button_id == "stage-open-scope":
            self.action_show_scope()
        elif button_id == "stage-open-attack-graph":
            self.action_show_attack_graph()
        elif button_id == "stage-open-recommendations":
            self.action_show_recommendations()
        elif button_id == "stage-open-timeline":
            self.action_show_timeline()
        elif button_id == "stage-open-poc":
            self._open_stage_poc_workbench()
        elif button_id == "poc-back-to-stage":
            self.action_show_stages()
        elif button_id == "poc-use-selected-finding":
            self._apply_selected_finding_to_poc()
        elif button_id == "stage-open-kb":
            self.action_show_kb()
        elif button_id == "nav-poc":
            self.action_show_poc()
        elif button_id == "poc-source-search":
            self._search_public_poc_sources_from_form()
        elif button_id == "poc-source-inspect":
            self._inspect_public_poc_source_from_form()
        elif button_id == "poc-source-applicability":
            self._assess_poc_source_applicability_from_form()
        elif button_id == "poc-context-preview":
            self._preview_poc_context()
        elif button_id == "poc-generate-diagnostic":
            self._generate_diagnostic_poc_from_form()
        elif button_id == "poc-generate-from-finding":
            self._generate_diagnostics_from_finding()
        elif button_id == "poc-generate-exploit-from-finding":
            self._generate_exploit_scaffold_from_finding()
        elif button_id == "poc-generate-vulnerability-templates":
            self._generate_vulnerability_templates_from_finding()
        elif button_id == "poc-create":
            self._create_poc_from_form()
        elif button_id == "poc-revise":
            self._save_poc_revision()
        elif button_id == "poc-validate":
            self._validate_selected_poc()
        elif button_id == "poc-execution-run":
            self._run_selected_poc_revision()
        elif button_id == "poc-execution-start":
            self._start_selected_poc_execution()
        elif button_id == "poc-execution-result":
            self._record_selected_poc_execution_result()
        elif button_id == "dashboard-projects":
            self.action_show_projects()
        elif button_id == "dashboard-engagements":
            if self.active_project is not None:
                self._show_engagement_form()
            self.action_show_engagements()

        elif button_id == "dashboard-planner":
            if self._active_engagement_id() is None:
                self._set_notice("Create or select an active Engagement before planning.")
                self.action_show_engagements()
            else:
                self.action_show_planner()
        elif button_id == "dashboard-tasks":
            if self._active_engagement_id() is None:
                self._set_notice("Create or select an active Engagement before managing Tasks.")
                self.action_show_engagements()
            else:
                self.action_show_tasks()
        elif button_id == "nav-dashboard":
            self.action_show_dashboard()
        elif button_id == "nav-projects":
            self.action_show_projects()
        elif button_id == "nav-analyze":
            self.action_show_analyze()
        elif button_id == "analyze-run":
            self._run_analysis()
        elif button_id == "nav-engagements":
            self.action_show_engagements()
        elif button_id == "nav-settings":
            self.action_show_settings()
        elif button_id == "nav-reports":
            self.action_show_reports()
        elif button_id == "nav-timeline":
            self.action_show_timeline()
        elif button_id == "nav-kb":
            self.action_show_kb()
        elif button_id == "nav-adapters":
            self.action_show_adapters()
        elif button_id == "nav-diagnostics":
            self.action_show_diagnostics()
        elif button_id == "nav-help":
            self.action_show_help()
        elif button_id == "reports-refresh":
            self._refresh_reports()
        elif button_id == "report-export":
            self._export_selected_report()
        elif button_id == "reports-compare":
            self._compare_selected_reports()
        elif button_id == "engagement-report-build":
            self._build_engagement_report()
        elif button_id == "engagement-report-export":
            self._export_engagement_report()
        elif button_id == "timeline-refresh":
            self._refresh_timeline()
        elif button_id == "kb-search-button":
            self._refresh_kb()
        elif button_id == "kb-validate":
            self._validate_kb()
        elif button_id == "adapters-refresh":
            self._refresh_adapters()
        elif button_id == "diagnostics-run":
            self._run_diagnostics()
        elif button_id == "backup-create":
            self._create_backup()
        elif button_id == "backup-verify":
            self._verify_backup()
        elif button_id == "settings-save":
            self._save_workspace_settings()
        elif button_id == "nav-scope":
            self.action_show_scope()
        elif button_id == "nav-assets":
            self.action_show_assets()
        elif button_id == "nav-attack-graph":
            self.action_show_attack_graph()
        elif button_id == "attack-graph-refresh":
            self._refresh_attack_graph()
        elif button_id == "campaign-discovery-refresh":
            self._refresh_campaign_discovery()
        elif button_id == "campaign-discovery-compare":
            self._compare_campaign_discovery_revisions()
        elif button_id == "campaign-discovery-open":
            self._open_selected_campaign_discovery_action()
        elif button_id == "attack-graph-apply-filters":
            self._apply_attack_graph_filters()
        elif button_id == "nav-findings":
            self.action_show_findings()
        elif button_id == "nav-recommendations":
            self.action_show_recommendations()
        elif button_id == "nav-inventory":
            self.action_show_inventory()
        elif button_id == "nav-planner":
            self.action_show_planner()
        elif button_id == "nav-tools":
            self.action_show_tools()
        elif button_id == "nav-tasks":
            self.action_show_tasks()
        elif button_id == "tasks-refresh":
            self._refresh_tasks()
        elif button_id == "tasks-dependencies-add":
            self._attach_task_dependencies()
        elif button_id == "tasks-worker-run-once":
            if not self._worker_run_active:
                asyncio.create_task(self._run_worker_once())
        elif button_id == "tasks-artifact-export-button":
            self._export_selected_task_artifact()
        elif button_id == "tasks-apply":
            self._apply_task_action()
        elif button_id == "planner-discover":
            self._discover_planner_operations()
        elif button_id == "planner-campaign-refresh":
            self._refresh_campaign_operation_candidates()
            self._refresh_campaign_discovery()
        elif button_id == "planner-discovery-return":
            self.action_show_attack_graph()
        elif button_id == "planner-preview":
            self._preview_operation_plan()
        elif button_id == "planner-save":
            self._preview_operation_plan(save=True)
        elif button_id == "planner-manual-preview":
            self._preview_manual_command()
        elif button_id == "planner-manual-import":
            self._open_manual_import()
        elif button_id == "planner-history-refresh":
            self._refresh_planner_history()
        elif button_id == "planner-handoff":
            self._handoff_operation_plan()
        elif button_id == "planner-review-save":
            self._save_operation_artifact_review()
        elif button_id == "tools-search-button":
            self._refresh_tools_catalog(self.query_one("#tools-search", Input).value)
        elif button_id == "tools-status-check":
            asyncio.create_task(self._probe_tool_adapter_status())
        elif button_id == "tools-option-apply":
            self._apply_tool_profile_option()
        elif button_id == "tools-profile-save":
            self._save_tool_profile()
        elif button_id == "tools-profile-reset":
            self._reset_tool_profile()
        elif button_id == "tools-named-preset-save":
            self._save_named_tool_preset()
        elif button_id == "tools-named-preset-use":
            self._activate_named_tool_preset()
        elif button_id == "tools-named-preset-delete":
            self._delete_named_tool_preset()
        elif button_id == "tools-nmap-prepare":
            self._prepare_nmap_tool_task()
        elif button_id == "tools-subfinder-prepare":
            self._prepare_subfinder_tool_task()
        elif button_id == "tools-httpx-prepare":
            self._prepare_httpx_tool_task()
        elif button_id == "tools-dnsx-prepare":
            self._prepare_dnsx_tool_task()
        elif button_id == "tools-nuclei-prepare":
            self._prepare_nuclei_tool_task()
        elif button_id == "tools-recon-start":
            self._prepare_external_reconnaissance_workflow()
        elif button_id == "docker-container-import":
            self._import_docker_inventory(image=False)
        elif button_id == "docker-image-import":
            self._import_docker_inventory(image=True)
        elif button_id == "k8s-rbac-review":
            self._review_kubernetes_rbac()
        elif button_id == "k8s-inventory-import":
            self._import_kubernetes_inventory()
        elif button_id == "k8s-workload-diff":
            self._compare_kubernetes_workloads()
        elif button_id == "k8s-assess-preview":
            self._preview_kubernetes_assessment()
        elif button_id == "k8s-assess-save":
            self._save_kubernetes_assessment()
        elif button_id == "k8s-history-refresh":
            self._refresh_kubernetes_history()
        elif button_id == "scope-save":
            self._save_scope_policy()
        elif button_id == "scope-evaluate":
            self._evaluate_scope_target()
        elif button_id == "asset-new":
            if self.active_engagement is None:
                self._set_notice("Select an active Engagement to manage campaign data.")
            else:
                self.query_one("#asset-form").remove_class("hidden")
                self.query_one("#asset-value", Input).focus()
        elif button_id == "asset-save":
            self._add_asset_observation()
        elif button_id == "evidence-record-new":
            self._show_evidence_record_form()
        elif button_id == "evidence-record-save":
            self._add_evidence_record()
        elif button_id == "evidence-record-cancel":
            self.query_one("#evidence-record-form").add_class("hidden")
        elif button_id == "access-context-new":
            if self._require_active_engagement() is not None:
                self.query_one("#access-context-form").remove_class("hidden")
                self.query_one("#access-context-principal", Input).focus()
        elif button_id == "access-context-save":
            self._create_access_context()
        elif button_id == "access-context-transition":
            self._transition_selected_access_context()
        elif button_id == "access-context-analyze":
            self._analyze_selected_access_context()
        elif button_id == "access-context-cancel":
            self.query_one("#access-context-form").add_class("hidden")
        elif button_id == "asset-relationship-new":
            if self._require_active_engagement() is None:
                return
            if self.selected_asset_id is None:
                self._set_notice(self._tr("Select an asset before adding a relationship."))
            else:
                self._refresh_asset_relationship_options()
                target = self.query_one("#asset-relationship-target", Select)
                if target.value is None:
                    self._set_notice(self._tr("Select a different target asset."))
                else:
                    self.query_one("#asset-relationship-form").remove_class("hidden")
                    target.focus()
        elif button_id == "asset-relationship-save":
            self._add_asset_relationship()
        elif button_id == "asset-relationship-cancel":
            self.query_one("#asset-relationship-form").add_class("hidden")
        elif button_id == "attack-path-add-edge":
            self._add_attack_path_edge()
        elif button_id == "attack-path-undo-edge":
            self._undo_attack_path_edge()
        elif button_id == "attack-path-clear":
            self._clear_attack_path_draft()
        elif button_id == "attack-path-create":
            self._create_attack_path_claim()
        elif button_id == "attack-path-evaluate":
            self._evaluate_selected_attack_path()
        elif button_id == "attack-path-evidence-new":
            self._show_attack_path_evidence_form()
        elif button_id == "attack-path-evidence-save":
            self._add_attack_path_evidence()
        elif button_id == "attack-path-evidence-cancel":
            self.query_one("#attack-path-evidence-form").add_class("hidden")
        elif button_id == "evidence-import":
            self._import_evidence_report()
        elif button_id == "asset-cancel":
            self.query_one("#asset-form").add_class("hidden")
        elif button_id == "finding-update":
            self._update_selected_finding()
        elif button_id == "recommendation-update":
            self._update_selected_recommendation()
        elif button_id == "project-new":
            self._start_project_creation()
        elif button_id == "project-edit":
            self._start_project_edit()
        elif button_id == "project-cancel":
            self.editing_project_id = None
            self._campaign_setup_pending = False
            self.query_one("#project-form").add_class("hidden")
            self.query_one("#project-save", Button).label = self._tr("Create project")
        elif button_id == "project-save":
            self._create_project()
        elif button_id == "project-archive":
            self._archive_active_project()
        elif button_id == "engagement-new":
            self._show_engagement_form()
        elif button_id == "engagement-edit":
            self._start_engagement_edit()
        elif button_id == "engagement-cancel":
            self.editing_engagement_id = None
            self._campaign_setup_pending = False
            self.query_one("#engagement-form").add_class("hidden")
            self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        elif button_id == "engagement-save":
            self._create_engagement()
        elif button_id == "engagement-close":
            self._close_active_engagement()
        elif button_id == "engagement-strategy-edit":
            self._show_stealth_strategy_form()
        elif button_id == "strategy-save":
            self._save_stealth_strategy()
        elif button_id == "strategy-cancel":
            self.query_one("#engagement-strategy-form").add_class("hidden")
        elif button_id and button_id.startswith("nav-"):
            sections = {
                "nav-tasks": "Tasks",
                "nav-reports": "Reports & History",
            }
            section = self._tr(sections.get(button_id, "Workspace"))
            if self.language == "ru":
                self._set_notice(
                    f"Раздел «{section}» переносится в рабочее пространство Textual."
                )
            else:
                self._set_notice(
                    f"{section} is being migrated to the native Textual workspace."
                )

    def _start_project_creation(self) -> None:
        self.editing_project_id = None
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-save", Button).label = self._tr("Create project")
        self.query_one("#project-form").remove_class("hidden")
        self.query_one("#project-name", Input).focus()

    def _start_project_edit(self) -> None:
        if self.active_project is None or self.active_project.status != "active":
            self._set_notice("Select an active Project before editing it.")
            return
        self.editing_project_id = str(self.active_project.project_id)
        self.query_one("#project-name", Input).value = self.active_project.name
        self.query_one("#project-description", Input).value = (
            self.active_project.description or ""
        )
        self.query_one("#project-save", Button).label = self._tr("Save project")
        self.query_one("#project-form").remove_class("hidden")
        self.query_one("#project-name", Input).focus()

    def _create_project(self) -> None:
        name = self.query_one("#project-name", Input).value.strip()
        description = self.query_one("#project-description", Input).value.strip()
        if not name:
            self._set_notice(self._tr("Project name is required."))
            self.query_one("#project-name", Input).focus()
            return
        editing_id = self.editing_project_id
        try:
            if editing_id:
                project = self.project_updater(editing_id, name, description or None)
                selected_project = project
                selected_engagement = self.active_engagement
            else:
                project = self.project_creator(name, description or None)
                selected = self.context_service.select(project.project_id, None)
                selected_project = selected.project
                selected_engagement = selected.engagement
        except (OSError, ValueError) as exc:
            action = "updated" if editing_id else "created or selected"
            self._set_notice(f"Project could not be {action}: {exc}")
            return
        self.active_project = selected_project
        self.active_engagement = selected_engagement
        self.selected_engagement_id = (
            str(selected_engagement.engagement_id)
            if selected_engagement is not None
            else None
        )
        self.editing_project_id = None
        self._update_context_label()
        self.query_one("#project-name", Input).value = ""
        self.query_one("#project-description", Input).value = ""
        self.query_one("#project-form").add_class("hidden")
        self.query_one("#project-save", Button).label = self._tr("Create project")
        notice = "Project updated" if editing_id else "Created and selected project"
        self._set_notice(f"{self._tr(notice)}: {project.name}")
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._render_project_details(selected_project)
        if selected_engagement is not None:
            self._render_engagement_details(selected_project, selected_engagement)
        if self._campaign_setup_pending and not editing_id:
            self.action_show_engagements()
            self._show_engagement_form()
            self._set_notice(
                f"Project selected: {selected_project.name}. Continue campaign setup."
            )

    def _archive_active_project(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before archiving it.")
            return
        project_id = str(self.active_project.project_id)
        try:
            self.project_status_setter(project_id, "archived")
        except (OSError, ValueError) as exc:
            self._set_notice(f"Project could not be archived: {exc}")
            return
        try:
            self.context_service.clear()
        except (OSError, ValueError) as exc:
            self._set_notice(
                f"Project archived, but the saved workspace context could not "
                f"be cleared: {exc}"
            )
            return
        project_name = self.active_project.name
        self.active_project = None
        self.active_engagement = None
        self.selected_engagement_id = None
        self._update_context_label()
        self._refresh_projects()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._set_notice(f"Archived project: {project_name}")

    def _focus_engagement_editor(self) -> None:
        """Reveal the editor before restoring focus to its first text field."""
        if not self.is_mounted:
            return
        # The editor is appended below the engagement history and may be
        # outside the viewport when it is first shown. Scroll its container
        # into view before focusing a child; otherwise Textual can dispatch
        # simulated/real pointer input against a clipped Select region.
        self.query_one("#engagement-form").scroll_visible(animate=False)
        self.query_one("#engagement-name", Input).focus()
        for selector in self.query(Select):
            if selector.expanded:
                # Avoid queuing dismissal while revealing the form: it could
                # run after the user's next click and close the newly opened menu.
                selector.expanded = False
        try:
            active_screen = self.screen
        except ScreenStackError:
            return
        if type(active_screen).__name__ == "CommandPalette":
            self.pop_screen()

    def _show_engagement_form(self) -> None:
        self.editing_engagement_id = None
        self.query_one("#engagement-name", Input).value = ""
        self.query_one("#engagement-objective", Input).value = ""
        self.query_one("#engagement-entry-point", Select).value = "external_reconnaissance"
        self.query_one("#engagement-entry-point", Select).disabled = False
        self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        if str(self.active_project.status) != "active":
            self._set_notice("An Engagement can only be created in an active Project.")
            return
        self.query_one("#engagement-form").remove_class("hidden")
        self._refresh_engagement_select_options()
        # Revealing the editor can auto-focus a Select and open its
        # transient CommandPalette. Restore the intended input focus and
        # collapse that widget-owned overlay after the layout has settled.
        self.call_after_refresh(self._focus_engagement_editor)

    def _start_engagement_edit(self) -> None:
        if self.active_project is None or self.active_engagement is None:
            self._set_notice("Select an active Engagement before editing it.")
            return
        if self.active_engagement.status != "active":
            self._set_notice("Only active engagements can be edited.")
            return
        engagement = self.active_engagement
        self.editing_engagement_id = str(engagement.engagement_id)
        self.query_one("#engagement-name", Input).value = engagement.name
        self.query_one("#engagement-objective", Input).value = engagement.objective
        self.query_one("#engagement-entry-point", Select).value = str(
            getattr(engagement, "lifecycle_entry_point", "external_reconnaissance")
        )
        self.query_one("#engagement-entry-point", Select).disabled = True
        for widget_id, value in (
            ("engagement-profile", engagement.assessment_profile),
            ("engagement-mode", engagement.operating_mode),
            ("engagement-scope-mode", engagement.scope_mode),
            ("engagement-impact", engagement.execution_impact_profile),
        ):
            self.query_one(f"#{widget_id}", Select).value = value
        self.query_one("#engagement-save", Button).label = self._tr("Save engagement")
        self.query_one("#engagement-form").remove_class("hidden")
        self.query_one("#engagement-entry-point", Select).disabled = False
        self._refresh_engagement_select_options()
        self.call_after_refresh(self._focus_engagement_editor)

    def _create_engagement(self) -> None:
        if self.active_project is None:
            self._set_notice("Select a Project before creating an Engagement.")
            return
        name = self.query_one("#engagement-name", Input).value.strip()
        objective = self.query_one("#engagement-objective", Input).value.strip()
        if not name:
            self._set_notice(self._tr("Engagement name is required."))
            self.query_one("#engagement-name", Input).focus()
            return
        editing_id = self.editing_engagement_id
        configuration = {
            "assessment_profile": str(
                self.query_one("#engagement-profile", Select).value
            ),
            "operating_mode": str(self.query_one("#engagement-mode", Select).value),
            "scope_mode": str(self.query_one("#engagement-scope-mode", Select).value),
            "execution_impact_profile": str(
                self.query_one("#engagement-impact", Select).value
            ),
        }
        if not editing_id:
            configuration["lifecycle_entry_point"] = str(
                self.query_one("#engagement-entry-point", Select).value
            )
        try:
            if editing_id:
                engagement = self.engagement_updater(
                    editing_id, name, objective, **configuration
                )
                selected_project = self.active_project
                selected_engagement = engagement
            else:
                engagement = self.engagement_creator(
                    str(self.active_project.project_id),
                    name,
                    objective,
                    **configuration,
                )
                selected = self.context_service.select(
                    str(self.active_project.project_id),
                    str(engagement.engagement_id),
                )
                selected_project = selected.project
                selected_engagement = selected.engagement
        except (OSError, ValueError) as exc:
            action = "updated" if editing_id else "created or selected"
            self._set_notice(f"Engagement could not be {action}: {exc}")
            return
        self.active_project = selected_project
        self.active_engagement = selected_engagement
        self.selected_engagement_id = str(selected_engagement.engagement_id)
        self.editing_engagement_id = None
        self.query_one("#engagement-name", Input).value = ""
        self.query_one("#engagement-objective", Input).value = ""
        self.query_one("#engagement-form").add_class("hidden")
        self.query_one("#engagement-entry-point", Select).disabled = False
        self.query_one("#engagement-save", Button).label = self._tr("Create engagement")
        self._update_context_label()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._render_engagement_details(selected_project, selected_engagement)
        notice = "Engagement updated" if editing_id else "Created and selected engagement"
        self._set_notice(f"{self._tr(notice)}: {engagement.name}")
        if not editing_id:
            self._campaign_setup_pending = False

    def _close_active_engagement(self) -> None:
        if self.active_project is None or self.active_engagement is None:
            self._set_notice("Select an active Engagement before closing it.")
            return
        engagement_id = str(self.active_engagement.engagement_id)
        project_id = str(self.active_project.project_id)
        engagement_name = self.active_engagement.name
        try:
            self.engagement_status_setter(engagement_id, "closed")
            selected = self.context_service.select(project_id, None)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Engagement could not be closed: {exc}")
            return
        self.active_project = selected.project
        self.active_engagement = None
        self.selected_engagement_id = None
        self._update_context_label()
        self._refresh_engagements()
        self._refresh_dashboard()
        self._set_notice(f"{self._tr('Closed engagement')}: {engagement_name}")

    def _active_engagement_id(self) -> str | None:
        # Textual navigation can rebuild views before the in-memory workspace
        # snapshot is populated (for example after a language/view refresh).
        # Rehydrate from the authoritative context service rather than making
        # campaign workflows appear unavailable until the operator reselects it.
        if self.active_engagement is None:
            try:
                restored = self.context_service.restore()
            except (OSError, ValueError):
                restored = None
            if restored is not None:
                self.active_project = restored.project
                self.active_engagement = restored.engagement
                self.selected_engagement_id = (
                    str(restored.engagement.engagement_id)
                    if restored.engagement is not None
                    else None
                )
        if self.active_engagement is None or self.active_engagement.status != "active":
            return None
        return str(self.active_engagement.engagement_id)

    def _require_active_engagement(self) -> str | None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            self._set_notice("Select an active Engagement to manage campaign data.")
        return engagement_id

    def _refresh_stealth_history(self) -> None:
        table = self.query_one("#strategy-history-table", DataTable)
        table.clear()
        if self.active_engagement is None:
            return
        for event in self.stealth_history_loader(str(self.active_engagement.engagement_id)):
            table.add_row(
                str(event.version), event.actor, event.change_reason[:100],
                str(event.created_at), key=str(event.event_id),
            )

    def _show_stealth_strategy_form(self) -> None:
        engagement = self.active_engagement
        if engagement is None or engagement.status != "active":
            self._set_notice("Select an active Engagement before editing its strategy.")
            return
        strategy = engagement.stealth_strategy
        self.query_one("#strategy-profile", Select).value = strategy.profile
        self.query_one("#strategy-execution", Select).value = strategy.execution_mode
        self.query_one("#strategy-rate", Input).value = str(strategy.request_rate_per_second)
        self.query_one("#strategy-concurrency", Input).value = str(strategy.max_concurrency)
        self.query_one("#strategy-depth", Select).value = strategy.collection_depth
        self.query_one("#strategy-retries", Input).value = str(strategy.retry_budget)
        self.query_one("#strategy-windows", Input).value = ", ".join(strategy.scheduling_windows)
        defenders = (
            "unknown"
            if strategy.defenders_informed is None
            else str(strategy.defenders_informed).lower()
        )
        self.query_one("#strategy-defenders", Select).value = defenders
        self.query_one("#strategy-telemetry", Input).value = ", ".join(strategy.expected_telemetry)
        self.query_one("#strategy-objectives",
            Input).value = ", ".join(strategy.detection_objectives)
        self.query_one("#strategy-stop-conditions",
            Input).value = ", ".join(strategy.stop_conditions)
        self.query_one("#strategy-recovery", Input).value = strategy.recovery_plan
        self.query_one("#strategy-phase-pause",
            Select).value = str(strategy.operator_pause_between_phases).lower()
        self.query_one("#strategy-reason", Input).value = ""
        self.query_one("#engagement-strategy-form").remove_class("hidden")
        self.query_one("#strategy-reason", Input).focus()

    def _save_stealth_strategy(self) -> None:
        engagement = self.active_engagement
        if engagement is None or engagement.status != "active":
            self._set_notice("Select an active Engagement before editing its strategy.")
            return
        reason = self.query_one("#strategy-reason", Input).value.strip()
        if not reason:
            self._set_notice("Strategy changes require a reason.")
            self.query_one("#strategy-reason", Input).focus()
            return
        try:
            defenders_value = str(self.query_one("#strategy-defenders", Select).value)
            strategy = self._stealth_strategy_type(
                profile=str(self.query_one("#strategy-profile", Select).value),
                execution_mode=str(self.query_one("#strategy-execution", Select).value),
                request_rate_per_second=int(self.query_one("#strategy-rate", Input).value),
                max_concurrency=int(self.query_one("#strategy-concurrency", Input).value),
                collection_depth=str(self.query_one("#strategy-depth", Select).value),
                retry_budget=int(self.query_one("#strategy-retries", Input).value),
                scheduling_windows=[x.strip() for x in self.query_one("#strategy-windows",
                    Input).value.split(",") if x.strip()],
                defenders_informed=(
                    None if defenders_value == "unknown" else defenders_value == "true"
                ),

                expected_telemetry=[x.strip() for x in self.query_one("#strategy-telemetry",
                    Input).value.split(",") if x.strip()],
                detection_objectives=[x.strip() for x in self.query_one("#strategy-objectives",
                    Input).value.split(",") if x.strip()],
                stop_conditions=[x.strip() for x in self.query_one("#strategy-stop-conditions",
                    Input).value.split(",") if x.strip()],
                recovery_plan=self.query_one("#strategy-recovery", Input).value,
                operator_pause_between_phases=str(self.query_one("#strategy-phase-pause",
                    Select).value) == "true",
            )
            updated = self.stealth_strategy_updater(
                str(engagement.engagement_id),
                strategy,
                expected_version=int(engagement.stealth_strategy_version),
                actor="operator",
                change_reason=reason,
            )
        except (ValueError, TypeError, OSError) as exc:
            self._set_notice(f"Stealth Strategy could not be updated: {exc}")
            return
        self.active_engagement = updated
        self.query_one("#engagement-strategy-form").add_class("hidden")
        self._render_engagement_details(self.active_project, updated)
        self._refresh_stealth_history()
        self._set_notice(f"Stealth Strategy updated to version {updated.stealth_strategy_version}.")

    def _refresh_scope(self) -> None:
        engagement_id = self._require_active_engagement()
        history_table = self.query_one("#scope-history-table", DataTable)
        decisions_table = self.query_one("#scope-decisions-table", DataTable)
        history_table.clear()
        decisions_table.clear()
        if engagement_id is None:
            self.query_one("#scope-summary", Static).update(self._tr("No active Engagement"))
            return
        if not self.query_one("#scope-valid-from", Input).value:
            self.query_one("#scope-valid-from", Input).value = datetime.now(UTC).isoformat()
        if not self.query_one("#scope-valid-until", Input).value:
            self.query_one("#scope-valid-until", Input).value = (
                datetime.now(UTC) + timedelta(days=30)
            ).isoformat()
        policy = self.scope_policy_loader(engagement_id)
        if policy is None:
            summary = (
                "No Scope policy saved. Scope decisions remain advisory; execution is not blocked. "
                "until a policy is configured."
            )
        else:
            def describe_rule(rule: Any) -> str:
                constraints = []
                if rule.ports:
                    constraints.append("ports=" + ",".join(str(port) for port in rule.ports))
                if rule.protocols:
                    constraints.append("protocols=" + ",".join(rule.protocols))
                suffix = " [" + "; ".join(constraints) + "]" if constraints else ""
                return f"{rule.kind}:{rule.value}{suffix}"

            inclusions = ", ".join(describe_rule(rule) for rule in policy.inclusions) or "—"
            exclusions = ", ".join(describe_rule(rule) for rule in policy.exclusions) or "—"
            actions = ", ".join(a.value for a in policy.permitted_actions)
            summary = (
                f"{self._tr('Policy version')}: {policy.version} · "
                f"{self._tr('Mode')}: {self._tr(policy.mode.value)}\n"
                f"{self._tr('Inclusions')}: {inclusions}\n"
                f"{self._tr('Exclusions')}: {exclusions}\n"
                f"{self._tr('Permitted actions')}: {actions}\n"
                f"{self._tr('Validity')}: {policy.valid_from.isoformat()} — "
                f"{policy.valid_until.isoformat()}"
            )
        if self.active_engagement.scope_mode == "unscoped":
            summary += "\n" + self._tr(
                "Unscoped mode does not establish legal authorization or override action controls."
            )
        self.query_one("#scope-summary", Static).update(summary)
        for item in self.scope_history_loader(engagement_id):
            history_table.add_row(
                str(item["version"]), str(item["created_at"]), str(item["created_by"]),
                str(item["change_reason"])[:100], key=str(item["version"]),
            )
        for item in self.scope_decision_loader(engagement_id, limit=100):
            decision = item["decision"]
            decisions_table.add_row(
                str(item["policy_version"] or "—"), decision.target, decision.action.value,
                self._tr("Allowed") if decision.allowed else self._tr("Denied"),
                decision.reason[:120], key=decision.decision_id,
            )

    def _save_scope_policy(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        from datetime import datetime

        reason = self.query_one("#scope-reason", Input).value.strip()
        if not reason:
            self._set_notice("Scope policy change reason is required.")
            self.query_one("#scope-reason", Input).focus()
            return
        policy_json_path = self.query_one("#scope-policy-json-file", Input).value.strip()
        created_by = self.query_one("#scope-created-by", Input).value.strip() or "operator"
        try:
            history = self.scope_history_loader(engagement_id)
            version = int(history[-1]["version"]) + 1 if history else 1
            if policy_json_path:
                raw_policy = Path(policy_json_path).expanduser().read_text(encoding="utf-8")
                if len(raw_policy.encode("utf-8")) > 2_000_000:
                    raise ValueError("Scope policy JSON exceeds the 2,000,000-byte limit.")
                payload = json.loads(raw_policy)
                if not isinstance(payload, dict):
                    raise ValueError("Scope policy JSON must contain an object.")
                policy = self._scope_policy_type.model_validate(
                    {
                        **payload,
                        "engagement_id": engagement_id,
                        "version": version,
                    }
                )
            else:
                kind = str(self.query_one("#scope-rule-kind", Select).value)
                inclusion = self.query_one("#scope-inclusion", Input).value.strip()
                exclusion = self.query_one("#scope-exclusion", Input).value.strip()
                inclusion_values = [
                    value.strip() for value in inclusion.split(";") if value.strip()
                ]
                exclusion_values = [
                    value.strip() for value in exclusion.split(";") if value.strip()
                ]
                if not inclusion_values:
                    self._set_notice("At least one Scope inclusion rule is required.")
                    self.query_one("#scope-inclusion", Input).focus()
                    return
                actions_raw = self.query_one("#scope-actions", Input).value
                valid_from_raw = self.query_one("#scope-valid-from", Input).value.strip()
                valid_until_raw = self.query_one("#scope-valid-until", Input).value.strip()
                actions = tuple(
                    self._scope_action_type(value.strip())
                    for value in actions_raw.split(",")
                    if value.strip()
                )
                valid_from = datetime.fromisoformat(valid_from_raw.replace("Z", "+00:00"))
                valid_until = datetime.fromisoformat(valid_until_raw.replace("Z", "+00:00"))
                ports = tuple(
                    int(value.strip())
                    for value in self.query_one("#scope-ports", Input).value.split(",")
                    if value.strip()
                )
                protocols = tuple(
                    value.strip()
                    for value in self.query_one("#scope-protocols", Input).value.split(",")
                    if value.strip()
                )
                inclusions = tuple(
                    self._scope_rule_type(
                        kind=kind, value=value, ports=ports, protocols=protocols
                    )
                    for value in inclusion_values
                )
                exclusions = tuple(
                    self._scope_rule_type(
                        kind=kind, value=value, ports=ports, protocols=protocols
                    )
                    for value in exclusion_values
                )
                mode = (
                    self._scope_mode_type.UNRESTRICTED_TARGETS
                    if self.active_engagement.scope_mode == "unscoped"
                    else self._scope_mode_type.EXPLICIT
                )
                policy = self._scope_policy_type(
                    engagement_id=engagement_id,
                    version=version,
                    mode=mode,
                    inclusions=inclusions,
                    exclusions=exclusions,
                    permitted_actions=actions,
                    valid_from=valid_from,
                    valid_until=valid_until,
                    unrestricted_reason=(
                        reason if mode == self._scope_mode_type.UNRESTRICTED_TARGETS else None
                    ),
                )
            self.scope_policy_saver(
                policy, created_by=created_by, change_reason=reason
            )
        except (OSError, UnicodeError, ValueError, TypeError) as exc:
            self._set_notice(f"Scope policy could not be saved: {exc}")
            return
        self._set_notice(f"Scope policy saved (version {policy.version}).")
        self._refresh_scope()

    def _evaluate_scope_target(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        target = self.query_one("#scope-target", Input).value.strip()
        if not target:
            self._set_notice("Scope target is required.")
            self.query_one("#scope-target", Input).focus()
            return
        try:
            request = self._scope_request_type(
                engagement_id=engagement_id, target=target,
                action=self._scope_action_type(str(self.query_one("#scope-eval-action",
                    Select).value)),
                requested_at=datetime.now(UTC), third_party=None,
            )
            decision = self.scope_decision_recorder(request, created_by="operator")
        except (ValueError, TypeError, OSError) as exc:
            self._set_notice(f"Scope evaluation failed: {exc}")
            return
        decision_label = self._tr("Allowed") if decision.allowed else self._tr("Denied")
        self._set_notice(
            f"Scope decision recorded: {decision_label} — {decision.reason}"
        )
        self._refresh_scope()


    @staticmethod
    def _read_inventory_file(path_value: str, limit: int) -> tuple[str, str]:
        from pathlib import Path

        raw_path = path_value.strip()
        if not raw_path:
            raise ValueError("An input file path is required.")
        path = Path(raw_path).expanduser()
        with path.open("rb") as stream:
            raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise ValueError(f"Input file exceeds the {limit:,}-byte limit.")
        try:
            return raw.decode("utf-8-sig"), str(path)
        except UnicodeDecodeError as exc:
            raise ValueError("Inventory files must use UTF-8 encoding.") from exc

    def _import_docker_inventory(self, *, image: bool) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        widget_id = "#docker-image-file" if image else "#docker-container-file"
        try:
            raw, source_name = self._read_inventory_source(widget_id, 2_000_000)
            inventory = (
                self.parse_docker_image_inspect_json(raw)
                if image else self.parse_docker_inspect_json(raw)
            )
            importer = self.docker_image_importer if image else self.docker_container_importer
            prefix = "docker-image" if image else "docker-container"
            source_override = self.query_one(f"#{prefix}-source-name", Input).value.strip()
            created_by = (
                self.query_one(f"#{prefix}-created-by", Input).value.strip() or "operator"
            )
            result = importer(
                engagement_id,
                inventory,
                source_name=source_override or source_name,
                created_by=created_by,
            )
        except (OSError, UnicodeError, ValueError, ScanParseError) as exc:
            self._set_notice(f"Docker inventory import failed: {exc}")
            return
        self.query_one(widget_id, Input).value = ""
        self.query_one("#inventory-paste", TextArea).text = ""
        self._refresh_assets()
        count = result.get("image_count", 0) if image else result.get("container_count", 0)
        self._set_notice(
            f"Docker {'images' if image else 'containers'} imported: {count} records; "
            f"{result.get('asset_observations', 0)} observations; "
            f"{result.get('relationships_created', 0)} relationships; "
            f"SHA-256 {result.get('source_sha256', '')}"
        )

    def _kubernetes_cluster_id(self) -> str:
        value = self.query_one("#k8s-cluster-id", Input).value.strip()
        if not value:
            raise ValueError("An explicit Kubernetes cluster ID is required.")
        return value

    def _read_inventory_source(self, widget_id: str, limit: int) -> tuple[str, str]:
        path_value = self.query_one(widget_id, Input).value.strip()
        pasted = self.query_one("#inventory-paste", TextArea).text
        if bool(path_value) == bool(pasted.strip()):
            raise ValueError("Provide exactly one inventory source: a file path or pasted JSON.")
        if path_value:
            return self._read_inventory_file(path_value, limit)
        raw_bytes = pasted.encode("utf-8")
        if len(raw_bytes) > limit:
            raise ValueError(f"Inventory input exceeds the {limit:,}-byte limit.")
        return pasted, "interactive paste"

    def _read_kubernetes_inventory(
        self, widget_id: str, *, allow_paste: bool = False
    ) -> tuple[Any, str]:
        if allow_paste:
            raw, source_name = self._read_inventory_source(widget_id, 8_000_000)
        else:
            raw, source_name = self._read_inventory_file(
                self.query_one(widget_id, Input).value, 8_000_000
            )
        cluster_name = self.query_one("#k8s-cluster-name", Input).value.strip() or None
        inventory = self.parse_kubernetes_inventory_json(
            raw, cluster_id=self._kubernetes_cluster_id(), cluster_name=cluster_name
        )
        return inventory, source_name

    def _review_kubernetes_rbac(self) -> None:
        try:
            inventory, source_name = self._read_kubernetes_inventory(
                "#k8s-inventory-file", allow_paste=True
            )
            summary = self.summarize_kubernetes_privilege_analysis(inventory)
        except (OSError, UnicodeError, ValueError, ScanParseError) as exc:
            self._set_notice(f"Kubernetes RBAC review failed: {exc}")
            return
        self.query_one("#k8s-rbac-summary", Static).update(
            f"Cluster: {inventory.cluster_id} · source: {source_name}\n"
            f"Objects: {len(inventory.objects)} · grants: {summary.get('grant_count', 0)} · "
            f"candidate privilege paths: {summary.get('privilege_path_count', 0)}\n"
            "Review output is evidence for manual validation, not proof of compromise."
        )
        self._set_notice(
            f"Kubernetes RBAC review complete: {summary.get('grant_count', 0)} grants, "
            f"{summary.get('privilege_path_count', 0)} candidate paths."
        )

    def _import_kubernetes_inventory(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        try:
            inventory, source_name = self._read_kubernetes_inventory(
                "#k8s-inventory-file", allow_paste=True
            )
            summary = self.summarize_kubernetes_privilege_analysis(inventory)
            source_override = self.query_one("#k8s-source-name", Input).value.strip()
            created_by = self.query_one("#k8s-created-by", Input).value.strip() or "operator"
            result = self.kubernetes_importer(
                engagement_id,
                inventory,
                source_name=source_override or source_name,
                created_by=created_by,
            )
        except (OSError, UnicodeError, ValueError, ScanParseError) as exc:
            self._set_notice(f"Kubernetes inventory import failed: {exc}")
            return
        self.query_one("#k8s-rbac-summary", Static).update(
            f"Cluster: {result['cluster_id']} · objects: {result['object_count']} · "
            f"RBAC grants: {summary.get('grant_count', 0)} · "
            f"candidate privilege paths: {summary.get('privilege_path_count', 0)}\n"
            f"Source SHA-256: {result['source_sha256']} · "
            f"assets: {result['asset_observations']} · "
            f"relationships: {result['relationships_created']}\n"
            + "\n".join(f"Warning: {warning}" for warning in result.get("warnings", []))
        )
        self.query_one("#k8s-inventory-file", Input).value = ""
        self.query_one("#inventory-paste", TextArea).text = ""
        self._refresh_assets()
        self._set_notice(
            f"Kubernetes inventory imported: {result['object_count']} objects, "
            f"{summary.get('grant_count', 0)} RBAC grants."
        )

    def _compare_kubernetes_workloads(self) -> None:
        from datetime import datetime

        try:
            previous, previous_name = self._read_kubernetes_inventory("#k8s-previous-file")
            current, current_name = self._read_kubernetes_inventory("#k8s-current-file")
            changes = self.diff_kubernetes_workload_templates(previous, current)
            previous_raw_time = self.query_one("#k8s-previous-time", Input).value.strip()
            current_raw_time = self.query_one("#k8s-current-time", Input).value.strip()
            if bool(previous_raw_time) != bool(current_raw_time):
                raise ValueError(
                    "Both snapshot capture timestamps are required for temporal correlation."
                )
            runtime_correlations = []
            if previous_raw_time:
                previous_time = datetime.fromisoformat(
                    previous_raw_time.replace("Z", "+00:00")
                )
                current_time = datetime.fromisoformat(
                    current_raw_time.replace("Z", "+00:00")
                )
                if previous_time.utcoffset() is None or current_time.utcoffset() is None:
                    raise ValueError("Snapshot capture timestamps must include a timezone.")
                if current_time <= previous_time:
                    raise ValueError("Current snapshot capture time must follow the previous time.")
                runtime_correlations = self.correlate_kubernetes_workload_changes(
                    previous, current, changes,
                    previous_captured_at=previous_time,
                    current_captured_at=current_time,
                )
            audit_path = self.query_one("#k8s-audit-file", Input).value.strip()
            audit_correlations = []
            audit_event_count = 0
            if audit_path:
                if not previous_raw_time:
                    raise ValueError(
                        "Kubernetes Audit Events correlation requires both snapshot timestamps."
                    )
                audit_raw, _audit_source = self._read_inventory_file(
                    audit_path, 8_000_000
                )
                audit_events = self.parse_kubernetes_audit_events_json(audit_raw)
                audit_event_count = len(audit_events)
                audit_correlations = self.correlate_kubernetes_audit_events(
                    changes, audit_events,
                    cluster_id=current.cluster_id,
                    previous_captured_at=previous_time,
                    current_captured_at=current_time,
                )
        except (OSError, UnicodeError, ValueError, TypeError, ScanParseError) as exc:
            self._set_notice(f"Kubernetes workload comparison failed: {exc}")
            return
        lines = [
            f"Cluster: {current.cluster_id} · changes: {len(changes)}",
            f"Sources: {previous_name}; {current_name}",
            "Snapshot differences do not prove actor identity, accepted mutation, or compromise.",
        ]
        lines.extend(
            f"{change.change_kind} · "
            f"{change.workload_kind}/{change.namespace or 'default'}/{change.workload_name}: "
            f"{', '.join(change.changed_fields) or 'template changed'}"
            for change in changes[:30]
        )
        if len(changes) > 30:
            lines.append(f"… {len(changes) - 30} additional changes")
        if previous_raw_time:
            lines.append(
                f"Runtime correlations: {len(runtime_correlations)} "
                "(owner UID and capture-time bounded; not causal proof)."
            )
        if audit_path:
            lines.append(
                f"Audit Events: {audit_event_count}; matching correlations: "
                f"{len(audit_correlations)}."
            )
            lines.extend(
                f"Audit · {item.workload_kind}/{item.namespace or 'default'}/"
                f"{item.workload_name} · {item.verb} · {item.event_outcome} · "
                f"identity: {item.identity_match} · temporal: {item.temporal_match}"
                for item in audit_correlations[:30]
            )
            if len(audit_correlations) > 30:
                lines.append(f"… {len(audit_correlations) - 30} additional audit correlations")
            lines.append(
                "A matching audit event does not establish causation, admission, "
                "controller reconciliation, or runtime access."
            )
        self.query_one("#k8s-assessment-summary", Static).update("\n".join(lines))
        self._set_notice(
            f"Kubernetes workload comparison: {len(changes)} changes, "
            f"{len(runtime_correlations)} runtime correlations, "
            f"{len(audit_correlations)} audit correlations."
        )

    def _preview_kubernetes_assessment(self) -> None:
        self._run_kubernetes_assessment(persist=False)

    def _save_kubernetes_assessment(self) -> None:
        self._run_kubernetes_assessment(persist=True)

    def _run_kubernetes_assessment(self, *, persist: bool) -> None:
        engagement_id = self._active_engagement_id()
        if persist:
            engagement_id = self._require_active_engagement()
            if engagement_id is None:
                return
            if self.query_one("#k8s-save-confirm", Input).value.strip() != "SAVE":
                self._set_notice("Type SAVE to persist the immutable Kubernetes assessment.")
                self.query_one("#k8s-save-confirm", Input).focus()
                return
        import hashlib
        from datetime import datetime

        try:
            previous_raw, previous_name = self._read_inventory_file(
                self.query_one("#k8s-previous-file", Input).value, 8_000_000
            )
            current_raw, current_name = self._read_inventory_file(
                self.query_one("#k8s-current-file", Input).value, 8_000_000
            )
            audit_raw, audit_name = self._read_inventory_file(
                self.query_one("#k8s-audit-file", Input).value, 8_000_000
            )
            cluster_id = self._kubernetes_cluster_id()
            previous = self.parse_kubernetes_inventory_json(previous_raw, cluster_id=cluster_id)
            current = self.parse_kubernetes_inventory_json(current_raw, cluster_id=cluster_id)
            audit_events = self.parse_kubernetes_audit_events_json(audit_raw)
            previous_time = datetime.fromisoformat(
                self.query_one("#k8s-previous-time", Input).value.strip().replace("Z", "+00:00")
            )
            current_time = datetime.fromisoformat(
                self.query_one("#k8s-current-time", Input).value.strip().replace("Z", "+00:00")
            )
            if previous_time.utcoffset() is None or current_time.utcoffset() is None:
                raise ValueError("Snapshot capture timestamps must include a timezone.")
            if current_time <= previous_time:
                raise ValueError("Current snapshot capture time must follow the previous time.")
            analysis = self.analyze_kubernetes_assessment(
                previous, current, audit_events,
                previous_captured_at=previous_time, current_captured_at=current_time,
            )
            saved = None
            if persist:
                previous_bytes, current_bytes, audit_bytes = (
                    previous_raw.encode("utf-8"),
                    current_raw.encode("utf-8"),
                    audit_raw.encode("utf-8"),
                )
                saved = self.kubernetes_analysis_saver(
                    engagement_id,
                    cluster_id=cluster_id,
                    previous_source_sha256=hashlib.sha256(previous_bytes).hexdigest(),
                    current_source_sha256=hashlib.sha256(current_bytes).hexdigest(),
                    audit_source_sha256=hashlib.sha256(audit_bytes).hexdigest(),
                    previous_source_size_bytes=len(previous_bytes),
                    current_source_size_bytes=len(current_bytes),
                    audit_source_size_bytes=len(audit_bytes),
                    previous_captured_at=previous_time,
                    current_captured_at=current_time,
                    analyzer_version=self.kubernetes_analyzer_version,
                    analysis=analysis,
                    created_by=(
                        self.query_one("#k8s-assessment-created-by", Input).value.strip()
                        or "operator"
                    ),
                )
        except (OSError, UnicodeError, ValueError, TypeError, ScanParseError) as exc:
            action = "saved" if persist else "analyzed"
            self._set_notice(f"Kubernetes assessment could not be {action}: {exc}")
            return
        summary = [
            (
                f"Saved analysis: {saved['analysis_id']}\n"
                f"Analysis SHA-256: {saved['analysis_sha256']}"
                if saved is not None
                else "Assessment preview: not persisted to Engagement history."
            ),
            f"Cluster: {cluster_id} · workload changes: {analysis['workload_changes']['count']} · "
            f"Audit correlations: {analysis['audit_analysis']['correlation_count']} · "
            f"RBAC candidate paths: {analysis['rbac_analysis'].get('privilege_path_count', 0)} · "
            f"runtime correlations: {analysis['runtime_analysis']['correlation_count']}",
            f"Sources: {previous_name}; {current_name}; {audit_name}",
            "RBAC paths and temporal correlations are review evidence, not proof of causation.",
        ]
        summary.append(json.dumps(analysis, ensure_ascii=False, indent=2, default=str))
        self.query_one("#k8s-assessment-summary", Static).update("\n".join(summary))
        if saved is not None:
            self.query_one("#k8s-save-confirm", Input).value = ""
            self._refresh_kubernetes_history()
            self._set_notice(f"Kubernetes assessment saved: {saved['analysis_id']}.")
        else:
            self._set_notice(
                f"Kubernetes assessment preview complete: "
                f"{analysis['workload_changes']['count']} workload changes, "
                f"{analysis['audit_analysis']['correlation_count']} audit correlations."
            )

    def _refresh_kubernetes_history(self) -> None:
        table = self.query_one("#k8s-history-table", DataTable)
        table.clear()
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        try:
            cluster_filter = self.query_one("#k8s-history-cluster-filter", Input).value.strip()
            raw_limit = self.query_one("#k8s-history-limit", Input).value.strip()
            limit = int(raw_limit) if raw_limit else 100
            if not 1 <= limit <= 1000:
                raise ValueError("Kubernetes history limit must be between 1 and 1000.")
            records = self.kubernetes_history_loader(
                engagement_id, cluster_id=cluster_filter or None, limit=limit
            )
        except (OSError, ValueError) as exc:
            self._set_notice(f"Kubernetes history could not be loaded: {exc}")
            return
        for record in records:
            table.add_row(
                str(record["cluster_id"]), str(record["created_at"]),
                f"{record['previous_captured_at']} → {record['current_captured_at']}",
                str(record["analyzer_version"]), str(record["created_by"]),
                key=str(record["analysis_id"]),
            )

    def _select_kubernetes_analysis(self, analysis_id: str) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        try:
            record = self.kubernetes_analysis_loader(engagement_id, analysis_id)
        except (OSError, ValueError) as exc:
            self._set_notice(f"Kubernetes analysis could not be loaded: {exc}")
            return
        if record is None:
            self.query_one("#k8s-analysis-details", Static).update(
                "Kubernetes analysis is unavailable in the active Engagement."
            )
            return
        analysis = record["analysis"]
        self.query_one("#k8s-analysis-details", Static).update(
            f"Analysis: {record['analysis_id']} · cluster: {record['cluster_id']}\n"
            f"SHA-256: {record['analysis_sha256']}\n"
            f"Capture window: {record['previous_captured_at']} → {record['current_captured_at']} · "
            f"analyzer {record['analyzer_version']}\n"
            f"Operator: {record['created_by']} · workload changes: "
            f"{analysis['workload_changes']['count']} · Audit Events: "
            f"{analysis['audit_analysis']['event_count']} · "
            f"correlations: {analysis['audit_analysis']['correlation_count']}\n"
            f"RBAC grants: {analysis['rbac_analysis'].get('grant_count', 0)} · "
            f"candidate privilege paths: "
            f"{analysis['rbac_analysis'].get('privilege_path_count', 0)} · "
            f"runtime correlations: {analysis['runtime_analysis']['correlation_count']}\n"
            "Storage verified the immutable analysis record before returning its details.\n\n"
            + json.dumps(record, ensure_ascii=False, indent=2, default=str)
        )

    def _refresh_campaign_discovery(self) -> None:
        previous_selection = self.selected_campaign_discovery_action_id
        coverage_table = self.query_one("#campaign-discovery-coverage-table", DataTable)
        actions_table = self.query_one("#campaign-discovery-actions-table", DataTable)
        details = self.query_one("#campaign-discovery-details", Static)
        coverage_table.clear()
        actions_table.clear()
        self._campaign_discovery_actions_by_id = {}
        self.selected_campaign_discovery_action_id = None
        self.query_one("#campaign-discovery-open", Button).disabled = True
        engagement_id = self._require_active_engagement()
        if engagement_id is None or self.active_engagement is None:
            self._campaign_discovery_snapshot = None
            self._campaign_discovery_snapshot_record = None
            self.query_one("#campaign-discovery-summary", Static).update(
                self._tr("No active Engagement is selected.")
            )
            details.update("")
            self.query_one("#campaign-discovery-history", Static).update("")
            self.query_one("#campaign-discovery-diff", Static).update("")
            self.query_one("#campaign-discovery-baseline-revision", Select).set_options([])
            self.query_one("#campaign-discovery-compare", Button).disabled = True
            return
        try:
            from vre.core.campaign_discovery import (
                build_campaign_discovery_snapshot,
                current_worker_feedback_events,
            )

            engagement = self.active_engagement
            if hasattr(engagement, "model_dump"):
                engagement_data = engagement.model_dump(mode="python")
            elif isinstance(engagement, dict):
                engagement_data = dict(engagement)
            else:
                engagement_data = vars(engagement)
            engagement_data.setdefault("engagement_id", engagement_id)
            worker_feedback_events = current_worker_feedback_events(
                engagement_id=engagement_id,
                events=self.operation_refresh_event_loader(engagement_id),
            )
            try:
                stage_progress = self.stage_progress_loader(engagement_id)
            except (OSError, RuntimeError, TypeError, ValueError):
                stage_progress = []
            snapshot = build_campaign_discovery_snapshot(
                engagement=engagement_data,
                assets=list(self.asset_loader(engagement_id)),
                observations=list(self.engagement_observation_loader(engagement_id)),
                relationships=list(self.relationship_loader(engagement_id)),
                verified_evidence=self.operation_reviewed_evidence_loader(engagement_id),
                worker_feedback_events=worker_feedback_events,
                core_operation_handoffs=self.operation_handoffs_loader(engagement_id),
                stage_progress=stage_progress,
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._campaign_discovery_snapshot = None
            self._campaign_discovery_snapshot_record = None
            self.query_one("#campaign-discovery-summary", Static).update(
                f"{self._tr('Campaign discovery could not be refreshed')}: {exc}"
            )
            details.update("")
            self.query_one("#campaign-discovery-history", Static).update("")
            self.query_one("#campaign-discovery-diff", Static).update("")
            self.query_one("#campaign-discovery-baseline-revision", Select).set_options([])
            self.query_one("#campaign-discovery-compare", Button).disabled = True
            return

        try:
            self._campaign_discovery_snapshot_record = self.discovery_snapshot_saver(
                engagement_id, snapshot, created_by="tui"
            )
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            self._campaign_discovery_snapshot_record = None
            self._set_notice(
                f"{self._tr('Discovery snapshot could not be persisted')}: {exc}"
            )
        self._campaign_discovery_snapshot = snapshot
        history: Sequence[dict[str, Any]] = ()
        try:
            history = self.discovery_snapshot_history_loader(engagement_id, limit=20)
        except (OSError, RuntimeError, TypeError, ValueError):
            history = ()
        history_lines = [
            f"r{item.get('revision')} · {item.get('created_at')} · "
            f"{str(item.get('snapshot_sha256') or '')[:12]}"
            for item in history
        ]
        history_text = "Discovery revision history\\n" + (
            "\\n".join(history_lines) or "No persisted revisions."
        )
        self.query_one("#campaign-discovery-history", Static).update(history_text)
        latest_revision = int(
            self._campaign_discovery_snapshot_record.get("revision", 0)
            if self._campaign_discovery_snapshot_record else 0
        )
        baseline_options = [
            (f"r{item.get('revision')} · {item.get('created_at')}", str(item.get("revision")))
            for item in history
            if int(item.get("revision", 0)) < latest_revision
        ]
        baseline_select = self.query_one("#campaign-discovery-baseline-revision", Select)
        baseline_select.set_options(baseline_options)
        if baseline_options:
            baseline_select.value = baseline_options[0][1]
        self.query_one("#campaign-discovery-compare", Button).disabled = not baseline_options
        self.query_one("#campaign-discovery-diff", Static).update(
            "Choose a baseline revision to compare with the latest snapshot."
        )
        summary = snapshot["summary"]
        snapshot_label = (
            f" · {self._tr('Snapshot')}: "
            f"r{self._campaign_discovery_snapshot_record['revision']}"
            if self._campaign_discovery_snapshot_record is not None
            else ""
        )
        self.query_one("#campaign-discovery-summary", Static).update(
            f"{self._tr('Assets')}: {summary['asset_count']} · "
            f"{self._tr('Classified')}: {summary['classified_asset_count']} · "
            f"{self._tr('Coverage gaps')}: {summary['coverage_gap_count']} · "
            f"{self._tr('Next actions')}: {summary['asset_operation_candidate_count']} · "
            f"{self._tr('Campaign operations')}: "
            f"{summary['campaign_operation_count']} "
            f"({summary['campaign_ready_operation_count']} ready) · "
            f"{self._tr('Worker feedback')}: "
            f"{summary['worker_feedback_candidate_count']} · "
            f"{self._tr('Campaign progress')}: "
            f"{summary['completed_stage_count']}/{summary['stage_count']} "
            f"{self._tr('completed')} · "
            f"{summary['in_progress_stage_count']} {self._tr('in progress')} · "
            f"{summary['skipped_stage_count']} {self._tr('skipped')}"
            f"{snapshot_label}"
        )
        for item in snapshot["coverage"]:
            coverage_table.add_row(
                str(item["asset_type"]),
                str(item["asset_id"])[:8],
                str(item["domain"] or "unknown"),
                str(item["status"]),
                str(item["gap_type"] or "—"),
                key=str(item["asset_id"]),
            )
        for item in [*snapshot["next_actions"], *snapshot["worker_feedback_candidates"]]:
            action_id = str(item["action_id"])
            self._campaign_discovery_actions_by_id[action_id] = item
            actions_table.add_row(
                str(item["phase"]),
                str(item["title"]),
                (
                    f"Task {str(item['asset_id'])[:8]}"
                    if item.get("kind") in {
                        "worker_feedback_candidate", "worker_feedback_branch"
                    }
                    else str(item["asset_id"])[:8]
                ),
                str(item["operation_id"]),
                str(item.get("lifecycle_status") or "—"),
                key=action_id,
            )
        if previous_selection in self._campaign_discovery_actions_by_id:
            self._select_campaign_discovery_action(previous_selection)
        else:
            details.update(
                self._tr(
                    "Select a candidate to inspect evidence and open it in Core Planner."
                )
            )
        self._set_notice(self._tr("Campaign discovery refreshed."))

    def _compare_campaign_discovery_revisions(self) -> None:
        engagement_id = self._require_active_engagement()
        current = self._campaign_discovery_snapshot_record
        selected = self.query_one("#campaign-discovery-baseline-revision", Select).value
        output = self.query_one("#campaign-discovery-diff", Static)
        if engagement_id is None or current is None or selected is None:
            output.update("Select a saved baseline revision first.")
            return
        try:
            baseline_revision = int(str(selected))
            latest_revision = int(current["revision"])
            if baseline_revision < 1 or baseline_revision >= latest_revision:
                raise ValueError("Baseline revision must be older than the latest snapshot.")
            before = self.discovery_snapshot_revision_loader(
                engagement_id, baseline_revision
            )
            after = self.discovery_snapshot_revision_loader(
                engagement_id, latest_revision
            )
            if before is None or after is None:
                raise ValueError("A requested Discovery revision is unavailable.")
            from vre.core.discovery_diff import build_campaign_discovery_diff

            diff = build_campaign_discovery_diff(
                before["snapshot"], after["snapshot"]
            )
        except (KeyError, OSError, RuntimeError, TypeError, ValueError) as exc:
            output.update(f"Discovery comparison failed: {exc}")
            return
        lines = [
            f"DISCOVERY DIFF // r{baseline_revision} → r{latest_revision}",
            f"Changes: {diff['change_count']}",
        ]
        for name, section in diff["sections"].items():
            lines.append(
                f"{name}: +{section['added_count']} "
                f"-{section['removed_count']} ~{section['changed_count']}"
            )
        lines.append("Planning differences only; no Task was created or executed.")
        output.update("\\n".join(lines))

    def _select_campaign_discovery_action(self, action_id: str) -> None:
        action = self._campaign_discovery_actions_by_id.get(action_id)
        if action is None:
            return
        self.selected_campaign_discovery_action_id = action_id
        evidence_refs = action.get("evidence_refs", [])
        matched = action.get("matched_entry_points", [])
        input_lines = []
        for item in action.get("required_inputs", []):
            key = str(item.get("key") or "")
            value = action.get("inputs", {}).get(key)
            if value in (None, ""):
                value = self._tr("operator input required")
            input_lines.append(f"{key}: {value}")
        evidence_lines = []
        for item in action.get("evidence_requests", action.get("required_evidence", [])):
            line = f"{item.get('key')}: {item.get('description', '')}"
            providers = item.get("provider_candidates", [])
            if providers:
                provider_lines = []
                for provider in providers:
                    missing_inputs = ", ".join(
                        map(str, provider.get("missing_inputs", []))
                    ) or self._tr("none")
                    missing_evidence = ", ".join(
                        map(str, provider.get("missing_evidence", []))
                    ) or self._tr("none")
                    provider_lines.append(
                        f"{provider.get('operation_id')} ({provider.get('phase')}) "
                        f"· {self._tr('missing inputs')}: {missing_inputs} "
                        f"· {self._tr('missing evidence')}: {missing_evidence}"
                    )
                line += f" · {self._tr('Providers')}: " + "; ".join(provider_lines)
            else:
                line += f" · {self._tr('Providers')}: {self._tr('operator evidence required')}"
            evidence_lines.append(line)
        missing_lines = [
            str(item.get("key", item)) if isinstance(item, dict) else str(item)
            for item in action.get("missing_prerequisites", [])
        ]
        expected_lines = [str(item) for item in action.get("expected_evidence", [])]
        branch_lines = []
        seen_branches = set()
        for branch in action.get("suggested_branches", []):
            if not isinstance(branch, dict):
                continue
            operation = branch.get("operation", {})
            if not isinstance(operation, dict):
                continue
            operation_id = str(operation.get("operation_id") or "")
            if not operation_id or operation_id in seen_branches:
                continue
            seen_branches.add(operation_id)
            branch_type = str(branch.get("branch_type") or "related")
            missing_inputs = ", ".join(
                map(str, operation.get("provider_missing_inputs", []))
            ) or self._tr("none")
            missing_evidence = ", ".join(
                map(str, operation.get("provider_missing_evidence", []))
            ) or self._tr("none")
            branch_lines.append(
                f"{branch_type}: {operation_id} · {operation.get('title') or ''} "
                f"({operation.get('phase') or '—'}) · "
                f"{self._tr('missing inputs')}: {missing_inputs} · "
                f"{self._tr('missing evidence')}: {missing_evidence}"
            )
        for candidate in action.get("forward_candidates", []):
            if not isinstance(candidate, dict):
                continue
            operation_id = str(candidate.get("operation_id") or "")
            if not operation_id or operation_id in seen_branches:
                continue
            seen_branches.add(operation_id)
            branch_lines.append(
                f"forward: {operation_id} · {candidate.get('title') or ''} "
                f"({candidate.get('phase') or '—'})"
            )
        worker_feedback = action.get("worker_feedback")
        subject_line = (
            f"{self._tr('Source Task')}: {worker_feedback.get('source_task_id')} "
            f"· attempt {worker_feedback.get('source_attempt')} "
            f"· plan {worker_feedback.get('source_plan_id')}"
            if isinstance(worker_feedback, dict)
            else (
                f"{self._tr('Asset')}: {action.get('asset_id')} "
                f"({action.get('asset_type')}) · {action.get('asset_value', 'unknown')}"
            )
        )
        workflow_mode = (
            "operator-supplied evidence only"
            if action.get("operator_evidence_only")
            else "Core operation"
        )
        details = (
            f"{action.get('title')} · {action.get('operation_id')}\n"
            f"{subject_line}\n"
            f"{self._tr('Stage')}: {action.get('phase')}\n"
            f"{self._tr('Reason')}: {action.get('reason')}\n"
            f"{self._tr('Workflow mode')}: {self._tr(workflow_mode)}\n"
            f"{self._tr('Operation summary')}: {action.get('summary') or '—'}\n"
            f"{self._tr('Entry points')}: {', '.join(map(str, matched)) or '—'}\n"
            f"{self._tr('Planner')}: "
            f"{self._tr(str(action.get('planner_status') or 'not_evaluated'))}\n"
            f"{self._tr('Inputs')}: {'; '.join(input_lines) or '—'}\n"
            f"{self._tr('Required Evidence')}: {'; '.join(evidence_lines) or '—'}\n"
            f"Missing: {'; '.join(missing_lines) or '—'}\n"
            f"{self._tr('Expected Evidence')}: {', '.join(expected_lines) or '—'}\n"
            f"{self._tr('Suggested branches')}: {'; '.join(branch_lines) or '—'}\n"
            f"{self._tr('Evidence references')}: "
            f"{', '.join(map(str, evidence_refs)) or '—'}\n"
            f"{self._tr('Planner review required')}: yes"
        )
        self.query_one("#campaign-discovery-details", Static).update(details)
        self.query_one("#campaign-discovery-open", Button).disabled = False

    def _open_selected_campaign_discovery_action(self) -> None:
        action = self._campaign_discovery_actions_by_id.get(
            self.selected_campaign_discovery_action_id or ""
        )
        if action is None:
            self._set_notice(self._tr("Select a candidate first."))
            return
        phase_to_stage = {
            "lateral_movement_research": "lateral_movement_pivot_research",
        }
        stage_id = phase_to_stage.get(str(action.get("phase")), str(action.get("phase")))
        stage = next(
            (item for item in _ASSESSMENT_STAGES if item["stage_id"] == stage_id),
            None,
        )
        if stage is None:
            self._set_notice("The selected operation has no mapped lifecycle stage.")
            return
        self._select_assessment_stage(stage_id)
        worker_feedback = action.get("worker_feedback")
        if isinstance(worker_feedback, dict):
            self.pending_worker_feedback_source = {
                "source_task_id": worker_feedback.get("source_task_id"),
                "source_attempt": worker_feedback.get("source_attempt"),
                "candidate_key": worker_feedback.get("candidate_key"),
            }
        else:
            self.pending_worker_feedback_source = None
        operation_id = str(action.get("operation_id") or "")
        stage_operation = self.query_one("#stage-operation", Select)
        available = _stage_operation_records(stage, self.operation_loader())
        if operation_id not in {
            str(item["operation_id"]) for item in available
        }:
            self._set_notice("The selected operation is no longer registered for this stage.")
            return
        stage_operation.value = operation_id
        self._open_selected_stage_operation()
        matched = action.get("matched_entry_points", [])
        if matched:
            # Scope this Planner selector to the exact entry points that
            # produced the selected asset candidate. Do not reuse stale
            # candidates from a previous manual discovery interaction.
            self._discovery_entry_points[operation_id] = tuple(
                str(value) for value in matched
            )
            entry_point = str(
                action.get("inputs", {}).get("entry_point") or matched[0]
            )
            # Configure the operation's controls before applying the
            # asset-specific entry point; reconfiguration otherwise restores
            # the operation's generic default and loses discovery context.
            self._configure_planner_operation()
            self.query_one("#planner-entry-point", Select).value = entry_point
        operation = next(
            (
                item for item in self.operation_loader()
                if str(item.get("operation_id")) == operation_id
            ),
            None,
        )
        requirements = [
            item for item in (operation or {}).get("prerequisites", [])
            if item.get("kind") == "input"
        ]
        supplied_inputs = action.get("inputs", {})
        for index, requirement in enumerate(requirements):
            field = self.query_one(f"#planner-input-{index}", Input)
            field.value = ""
            value = supplied_inputs.get(str(requirement.get("key") or ""))
            if value not in (None, ""):
                field.value = str(value)
        self._preview_operation_plan()
        subject = (
            "Worker follow-up candidate"
            if action.get("kind") == "worker_feedback_candidate"
            else "selected asset"
        )
        self._set_notice(
            f"Core Planner opened with the {subject}. Review prerequisites and "
            "verified Evidence; no Task was created."
        )

    def _refresh_attack_graph(self) -> None:
        self._refresh_campaign_discovery()
        nodes_table = self.query_one("#attack-graph-nodes-table", DataTable)
        edges_table = self.query_one("#attack-graph-edges-table", DataTable)
        paths_table = self.query_one("#attack-graph-paths-table", DataTable)
        evidence_table = self.query_one("#attack-graph-evidence-table", DataTable)
        details = self.query_one("#attack-graph-details", Static)
        for table in (nodes_table, edges_table, paths_table, evidence_table):
            table.clear()
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self._attack_graph_projection = None
            self._attack_graph_edges_by_id = {}
            self._attack_graph_paths_by_id = {}
            self._attack_graph_evidence_by_id = {}
            self.query_one("#attack-graph-summary", Static).update(
                self._tr("No active Engagement is selected.")
            )
            details.update("")
            return
        try:
            asset_items = list(self.asset_loader(engagement_id))
            relationships = list(self.relationship_loader(engagement_id))
            claims = list(self.attack_path_claim_loader(engagement_id))
            evidence_records = [
                record
                for subject_kind in ("asset", "relationship", "path_claim")
                for record in self.evidence_record_loader(
                    engagement_id,
                    subject_kind=subject_kind,
                    limit=None,
                )
            ]
            evaluations = [
                self.attack_path_evaluator(
                    engagement_id, str(claim.claim_id)
                )
                for claim in claims
            ]
            projection = build_attack_graph_projection(
                engagement_id,
                assets=asset_items,
                relationships=relationships,
                evidence_records=evidence_records,
                claims=claims,
                evaluations=evaluations,
            )
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._attack_graph_projection = None
            self._attack_graph_edges_by_id = {}
            self._attack_graph_paths_by_id = {}
            self._attack_graph_evidence_by_id = {}
            self.query_one("#attack-graph-summary", Static).update(
                f"{self._tr('Attack Graph could not be refreshed')}: {exc}"
            )
            details.update("")
            return

        self._attack_graph_projection = projection
        self._attack_graph_edges_by_id = {
            item.relationship_id: item for item in projection.edges
        }
        self._attack_graph_paths_by_id = {
            item.claim.claim_id: item for item in projection.paths
        }
        self._attack_graph_evidence_by_id = {
            item.record_id: item for item in evidence_records
        }
        self._render_attack_graph_projection()
        self._set_notice(self._tr("Attack Graph refreshed."))

    def _render_attack_graph_projection(self) -> None:
        projection = self._attack_graph_projection
        if projection is None:
            return
        nodes_table = self.query_one("#attack-graph-nodes-table", DataTable)
        edges_table = self.query_one("#attack-graph-edges-table", DataTable)
        paths_table = self.query_one("#attack-graph-paths-table", DataTable)
        for table in (nodes_table, edges_table, paths_table):
            table.clear()

        query = self.query_one("#attack-graph-search", Input).value.strip().casefold()
        edge_state = str(self.query_one("#attack-graph-edge-state", Select).value)
        path_state = str(self.query_one("#attack-graph-path-state", Select).value)
        labels = {
            item.asset_id: f"{item.asset_type}: {item.canonical_value}"
            for item in projection.nodes
        }

        visible_nodes = [
            node
            for node in projection.nodes
            if not query
            or query in f"{node.asset_type} {node.canonical_value}".casefold()
        ]
        visible_edges = [
            edge
            for edge in projection.edges
            if (edge_state == "all" or edge.state == edge_state)
            and (
                not query
                or query
                in " ".join(
                    (
                        labels.get(edge.source_asset_id, edge.source_asset_id),
                        edge.relationship_type,
                        labels.get(edge.target_asset_id, edge.target_asset_id),
                        edge.source,
                        edge.source_ref,
                        edge.state,
                        edge.confidence,
                    )
                ).casefold()
            )
        ]
        visible_paths = [
            path
            for path in projection.paths
            if (path_state == "all" or path.evaluation.state == path_state)
            and (
                not query
                or query
                in " ".join(
                    (
                        labels.get(path.claim.source_asset_id, path.claim.source_asset_id),
                        labels.get(path.claim.terminal_asset_id, path.claim.terminal_asset_id),
                        path.claim.impact_objective,
                        path.evaluation.state,
                        *path.evaluation.blockers,
                    )
                ).casefold()
            )
        ]

        for node in visible_nodes:
            nodes_table.add_row(
                self._tr(node.asset_type.replace("_", " ").title()),
                node.canonical_value,
                str(node.observation_count),
                key=node.asset_id,
            )
        for edge in visible_edges:
            edges_table.add_row(
                labels.get(edge.source_asset_id, edge.source_asset_id),
                self._tr(edge.relationship_type.replace("_", " ").title()),
                labels.get(edge.target_asset_id, edge.target_asset_id),
                self._tr(edge.state.title()),
                str(len(edge.evidence_ids)),
                key=edge.relationship_id,
            )
        for path in visible_paths:
            paths_table.add_row(
                labels.get(path.claim.source_asset_id, path.claim.source_asset_id),
                labels.get(path.claim.terminal_asset_id, path.claim.terminal_asset_id),
                path.claim.impact_objective,
                self._tr(path.evaluation.state.replace("_", " ").title()),
                key=path.claim.claim_id,
            )

        counts = projection.counts
        self.query_one("#attack-graph-summary", Static).update(
            "\n".join(
                (
                    f"Nodes: {len(visible_nodes)}/{counts['nodes']} · "
                    f"Edges: {len(visible_edges)}/{counts['edges']} · "
                    f"Path claims: {len(visible_paths)}/{counts['paths']}",
                    f"Edges — observed: {counts['observed_edges']} · "
                    f"validated: {counts['validated_edges']} · "
                    f"contradicted: {counts['contradicted_edges']} · "
                    f"inconclusive: {counts['inconclusive_edges']}",
                    f"Paths — hypothesized: {counts['hypothesized_paths']} · "
                    f"partial: {counts['partially_confirmed_paths']} · "
                    f"confirmed: {counts['confirmed_paths']} · "
                    f"rejected: {counts['rejected_paths']} · "
                    f"inconclusive: {counts['inconclusive_paths']}",
                )
            )
        )
        self.query_one("#attack-graph-details", Static).update(
            self._tr("Select an asset, edge or path to inspect its evidence state.")
        )

    def _apply_attack_graph_filters(self) -> None:
        self._render_attack_graph_projection()


    def _select_attack_graph_node(self, asset_id: str) -> None:
        projection = self._attack_graph_projection
        if projection is None:
            return
        node = next(
            (item for item in projection.nodes if item.asset_id == asset_id),
            None,
        )
        if node is None:
            return
        incident_edges = [
            edge for edge in projection.edges
            if asset_id in (edge.source_asset_id, edge.target_asset_id)
        ]
        labels = {
            item.asset_id: f"{item.asset_type}: {item.canonical_value}"
            for item in projection.nodes
        }
        lines = [
            f"Asset: {node.asset_type} · {node.canonical_value}",
            f"Observations: {node.observation_count}",
            f"Incident relationships: {len(incident_edges)}",
        ]
        for edge in incident_edges:
            lines.append(
                f"{edge.relationship_type}: {edge.state} · "
                f"{labels.get(edge.source_asset_id, edge.source_asset_id)} → "
                f"{labels.get(edge.target_asset_id, edge.target_asset_id)}"
            )
            lines.extend(f"  Blocker: {item}" for item in edge.blockers)
        self.query_one("#attack-graph-details", Static).update("\n".join(lines))
        evidence_ids = [
            item.record_id
            for item in projection.evidence_records
            if item.subject_kind == "asset" and item.subject_id == asset_id
        ]
        evidence_ids.extend(
            record_id
            for edge in incident_edges
            for record_id in edge.evidence_ids
        )
        self._show_attack_graph_evidence(evidence_ids)

    def _select_attack_graph_edge(self, relationship_id: str) -> None:
        edge = self._attack_graph_edges_by_id.get(relationship_id)
        if edge is None:
            return
        lines = [
            f"Relationship: {edge.relationship_type}",
            f"State: {edge.state}",
            f"Source: {edge.source} · {edge.source_ref}",
            f"Confidence: {edge.confidence}",
            f"Evidence records: {', '.join(edge.evidence_ids) or 'none'}",
        ]
        lines.extend(f"Blocker: {item}" for item in edge.blockers)
        self.query_one("#attack-graph-details", Static).update("\n".join(lines))
        self._show_attack_graph_evidence(edge.evidence_ids)

    def _select_attack_graph_path(self, claim_id: str) -> None:
        path = self._attack_graph_paths_by_id.get(claim_id)
        if path is None:
            return
        evaluation = path.evaluation
        lines = [
            f"Path: {claim_id}",
            f"State: {evaluation.state}",
            f"Impact state: {evaluation.impact_state}",
            f"Objective: {path.claim.impact_objective}",
        ]
        for index, edge in enumerate(evaluation.edges, start=1):
            lines.append(
                f"Transition {index}: {edge.state} · evidence: "
                f"{', '.join(edge.evidence_ids) or 'none'}"
            )
            lines.extend(f"  Blocker: {item}" for item in edge.blockers)
        lines.append(
            f"Impact evidence: {', '.join(evaluation.impact_evidence_ids) or 'none'}"
        )
        lines.extend(f"Blocker: {item}" for item in evaluation.blockers)
        self.query_one("#attack-graph-details", Static).update("\n".join(lines))
        evidence_ids = list(evaluation.impact_evidence_ids)
        evidence_ids.extend(
            record_id
            for edge in evaluation.edges
            for record_id in edge.evidence_ids
        )
        self._show_attack_graph_evidence(evidence_ids)

    def _show_attack_graph_evidence(self, evidence_ids: Sequence[str]) -> None:
        table = self.query_one("#attack-graph-evidence-table", DataTable)
        table.clear()
        for record_id in dict.fromkeys(evidence_ids):
            record = self._attack_graph_evidence_by_id.get(record_id)
            if record is None:
                continue
            table.add_row(
                f"{record.subject_kind}:{record.subject_id}",
                record.evidence_kind,
                record.outcome,
                record.source,
                str(record.recorded_at),
                record.actor,
                str(record.task_id or "—"),
                str(record.artifact_id or "—"),
                str(record.artifact_sha256 or "—"),
                key=record.record_id,
            )

    def _refresh_assets(self) -> None:
        table = self.query_one("#asset-table", DataTable)
        table.clear()
        self.query_one("#asset-evidence-table", DataTable).clear()
        self.query_one("#evidence-record-table", DataTable).clear()
        self.query_one("#asset-relationship-table", DataTable).clear()
        self.query_one("#asset-classification-details", Static).update("")
        self.query_one("#asset-classification-details", Static).add_class("hidden")
        self.query_one("#attack-surface-summary", Static).update("")
        self.query_one("#access-context-table", DataTable).clear()
        self.query_one("#post-access-analysis-table", DataTable).clear()
        self.query_one("#post-access-operation-table", DataTable).clear()
        self.query_one("#evidence-report-table", DataTable).clear()
        self.query_one("#attack-path-table", DataTable).clear()
        self.query_one("#attack-path-evidence-table", DataTable).clear()
        self.query_one("#attack-path-details", Static).update("")
        self._attack_path_relationships_by_id.clear()
        self._attack_path_assets_by_id.clear()
        self.query_one("#evidence-report-details", Static).update("")
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self._refresh_access_contexts(None)
            self.query_one("#asset-details", Static).update(self._tr("No active Engagement"))
            self.query_one("#asset-classification-details", Static).update("")
            self.query_one("#attack-surface-summary", Static).update("")
            self._refresh_asset_relationship_options([])
            self._refresh_attack_path_relationship_options([])
            self._attack_path_draft_relationships.clear()
            self.selected_attack_path_claim_id = None
            self.query_one("#attack-path-draft-table", DataTable).clear()
            self.query_one("#attack-path-evidence-table", DataTable).clear()
            self.query_one("#attack-path-details", Static).update("")
            self.query_one("#attack-path-evaluate", Button).disabled = True
            self.query_one("#attack-path-evidence-new", Button).disabled = True
            self.query_one("#attack-path-evidence-form").add_class("hidden")
            self.query_one("#evidence-record-form").add_class("hidden")
            self.query_one("#evidence-record-new", Button).disabled = True
            return
        self.query_one("#evidence-record-new", Button).disabled = False
        self._refresh_evidence_records()
        self._refresh_evidence_record_subjects()
        asset_items = list(self.asset_loader(engagement_id))
        self._refresh_attack_surface_summary(engagement_id, asset_items)
        for item in asset_items:
            asset = item["asset"]
            table.add_row(
                self._tr(asset.asset_type.replace("_", " ").title()),
                asset.canonical_value, str(item["observation_count"]),
                str(item["latest_observed_at"] or "—"), key=str(asset.asset_id),
            )
        for report in self.report_loader(engagement_id=engagement_id):
            self.query_one("#evidence-report-table", DataTable).add_row(
                str(report["id"]), str(report["created_at"]), str(report["parser"]),
                str(report["finding_count"]), str(report["service_count"]),
                str(report["vulnerability_count"]), key=str(report["id"]),
            )
        self._refresh_asset_relationship_options(asset_items)
        self._refresh_access_contexts(engagement_id)
        self._refresh_attack_paths(asset_items)
        if self.selected_asset_id:
            self._select_asset(self.selected_asset_id)

    def _refresh_evidence_records(self) -> None:
        table = self.query_one("#evidence-record-table", DataTable)
        table.clear()
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        try:
            records = self.evidence_record_loader(engagement_id)
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Could not load evidence records')}: {exc}")
            return
        for record in records:
            table.add_row(
                f"{record.subject_kind}:{str(record.subject_id)[:12]}",
                self._tr(str(record.evidence_kind)),
                self._tr(str(record.outcome)),
                str(record.source),
                str(record.recorded_at),
                str(record.actor),
                key=str(record.record_id),
            )

    def _refresh_evidence_record_subjects(self) -> None:
        engagement_id = self._active_engagement_id()
        kind = self.query_one("#evidence-record-subject-kind", Select).value
        options: list[tuple[str, str]] = []
        if engagement_id is not None and kind == "asset":
            for item in self.asset_loader(engagement_id):
                asset = item.get("asset") if isinstance(item, dict) else item
                if asset is None:
                    continue
                options.append((
                    f"{asset.canonical_value} · {self._tr(asset.asset_type)}",
                    str(asset.asset_id),
                ))
        elif engagement_id is not None and kind == "relationship":
            assets = {
                str(item["asset"].asset_id): str(item["asset"].canonical_value)
                for item in self.asset_loader(engagement_id)
            }
            for item in self.relationship_loader(engagement_id):
                source = assets.get(str(item.source_asset_id), str(item.source_asset_id)[:8])
                target = assets.get(str(item.target_asset_id), str(item.target_asset_id)[:8])
                options.append((
                    f"{source} → {self._tr(str(item.relationship_type))} → {target}",
                    str(item.relationship_id),
                ))
        elif engagement_id is not None and kind == "finding":
            for item in self.finding_loader(engagement_id):
                finding = getattr(item, "finding", item)
                title = str(getattr(finding, "title", "Finding"))
                host = str(getattr(finding, "host", "") or "")
                options.append((
                    f"{title} · {host}" if host else title,
                    str(item.finding_id),
                ))
        elif engagement_id is not None and kind == "path_claim":
            for item in self.attack_path_claim_loader(engagement_id):
                options.append((
                    f"{self._tr('Attack Path claim')} · {item.impact_objective}",
                    str(item.claim_id),
                ))
        subject_select = self.query_one("#evidence-record-subject", Select)
        self._set_select_options_preserving_value(subject_select, options)
        if options and subject_select.value in (None, Select.NULL):
            subject_select.value = options[0][1]

    def _show_evidence_record_form(self) -> None:
        if self._require_active_engagement() is None:
            return
        self._refresh_evidence_record_subjects()
        self.query_one("#evidence-record-form").remove_class("hidden")
        self.query_one("#evidence-record-subject").focus()

    def _add_evidence_record(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        subject_kind = self.query_one("#evidence-record-subject-kind", Select).value
        subject_id = self.query_one("#evidence-record-subject", Select).value
        if subject_kind in (None, Select.NULL) or subject_id in (None, Select.NULL):
            self._set_notice(self._tr("Select an evidence subject."))
            return
        evidence_kind = str(self.query_one("#evidence-record-kind", Select).value)
        outcome = str(self.query_one("#evidence-record-outcome", Select).value)
        if outcome == "validated" and evidence_kind != "validation":
            self._set_notice(self._tr("Validated outcome requires validation evidence kind."))
            return
        if outcome == "contradicted" and evidence_kind != "contradiction":
            self._set_notice(self._tr("Contradicted outcome requires contradiction evidence kind."))
            return
        source = self.query_one("#evidence-record-source", Input).value.strip()
        actor = self.query_one("#evidence-record-actor", Input).value.strip()
        if not source or not actor:
            self._set_notice(self._tr("Evidence source and actor are required."))
            return
        task_id = self.query_one("#evidence-record-task", Input).value.strip() or None
        artifact_id = self.query_one("#evidence-record-artifact", Input).value.strip() or None
        artifact_sha256 = self.query_one("#evidence-record-sha256", Input).value.strip() or None
        if outcome == "validated" and task_id is None:
            self._set_notice(self._tr(
                "Validated evidence requires a succeeded in-scope Task."
            ))
            return
        if outcome == "validated" and (artifact_id is None or artifact_sha256 is None):
            self._set_notice(self._tr(
                "Validated evidence requires an immutable Task Artifact and SHA-256."
            ))
            return
        try:
            context = self._parse_json_object(
                self.query_one("#evidence-record-context", Input).value,
                "Evidence context",
            )
            record = self.evidence_record_adder(
                engagement_id,
                subject_kind=str(subject_kind),
                subject_id=str(subject_id),
                evidence_kind=evidence_kind,
                outcome=outcome,
                source=source,
                actor=actor,
                source_version=(
                    self.query_one("#evidence-record-version", Input).value.strip() or None
                ),
                task_id=task_id,
                source_ref=(
                    self.query_one("#evidence-record-ref", Input).value.strip() or None
                ),
                artifact_id=artifact_id,
                artifact_sha256=artifact_sha256,
                observed_at=self._parse_optional_timestamp(
                    self.query_one("#evidence-record-observed-at", Input).value
                ),
                context=context,
                supersedes_id=(
                    self.query_one("#evidence-record-supersedes", Input).value.strip() or None
                ),
            )
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Evidence record could not be appended')}: {exc}")
            return
        self.query_one("#evidence-record-form").add_class("hidden")
        self._refresh_evidence_records()
        self._set_notice(
            f"{self._tr('Evidence record appended')}: {str(record.record_id)[:8]}"
        )

    def _refresh_attack_surface_summary(
        self, engagement_id: str, asset_items: Sequence[dict[str, Any]]
    ) -> None:
        panel = self.query_one("#attack-surface-summary", Static)
        try:
            from vre.core.attack_surface import build_attack_surface_map

            observations = [
                observation
                for item in asset_items
                for observation in self.observation_loader(
                    str(item["asset"].asset_id), engagement_id
                )
            ]
            surface = build_attack_surface_map(
                engagement_id=engagement_id,
                assets=asset_items,
                observations=observations,
                relationships=self.relationship_loader(engagement_id),
            )
            lines = []
            if not asset_items:
                lines.append(
                    self._tr("No assets are available for the attack surface map.")
                )
            lines.extend(
                [
                    f"{self._tr('Attack Surface Map')} · {len(surface.nodes)} assets · "
                    f"{len(surface.edges)} relationships",
                    f"{self._tr('Confirmed relationships')}: {surface.confirmed_edge_count} · "
                    f"{self._tr('Hypotheses')}: {surface.hypothesis_edge_count} · "
                    f"{self._tr('Unknown asset domains')}: {len(surface.unknown_asset_ids)}",
                    self._tr("Read-only projection over engagement assets and evidence."),
                ]
            )
            lines.extend(
                f"  {domain}: {len(asset_ids)} assets"
                for domain, asset_ids in surface.domains.items()
            )
            if surface.unknown_asset_ids:
                lines.append(
                    "  unknown: "
                    + ", ".join(asset_id[:8] for asset_id in surface.unknown_asset_ids)
                )
            from vre.core.surface_workflows import build_surface_workflow_registry

            engagement = self.active_engagement
            workflows = build_surface_workflow_registry(
                surface=surface,
                assessment_profile=str(
                    getattr(engagement, "assessment_profile", "black_box") or "black_box"
                ),
            )
            from vre.core.coverage import build_engagement_coverage_summary
            from vre.storage import (
                list_engagement_evidence_gaps,
                list_engagement_evidence_records,
            )

            coverage = build_engagement_coverage_summary(
                surface=surface,
                evidence_gaps=list_engagement_evidence_gaps(engagement_id),
                evidence_records=list_engagement_evidence_records(
                    engagement_id, limit=None
                ),
            )
            lines.append(
                f"Coverage: {coverage.overall_status} · "
                f"{len(coverage.assessed_domains)} domains with observations"
            )
            lines.extend(
                f"  {dimension.domain}: {dimension.status} · "
                f"{dimension.evidence_record_count} evidence records · "
                f"{dimension.unresolved_gap_count} open gaps"
                for dimension in coverage.dimensions
            )
            lines.append(
                f"{self._tr('Domain workflow candidates')}: "
                f"{workflows.candidate_count} · "
                f"{self._tr('profile-incompatible')}: "
                f"{workflows.profile_incompatible_count}"
            )
            for group in workflows.groups:
                lines.append(f"  {group.domain} / {group.phase}")
                for candidate in group.candidates[:4]:
                    lines.append(
                        f"    {candidate.status} · {candidate.title} · "
                        f"{candidate.asset_type}:{candidate.asset_id[:8]}"
                    )
            if workflows.unsupported_asset_ids:
                lines.append(
                    self._tr("No declared entry-point workflow for:")
                    + " "
                    + ", ".join(item[:8] for item in workflows.unsupported_asset_ids)
                )
            for edge in surface.edges[:8]:
                lines.append(
                    f"  {edge.status.upper()} · {edge.relationship_type} · "
                    f"{edge.source} · {edge.source_ref}"
                )
            if len(surface.edges) > 8:
                lines.append(f"  … {len(surface.edges) - 8} more relationships")
            planner_note = (
                "Scope and prerequisites are not evaluated here; "
                "review candidates in Core Planner."
            )
            lines.append(self._tr(planner_note))
            panel.update("\n".join(lines))
        except (OSError, RuntimeError, ValueError, TypeError, KeyError) as exc:
            panel.update(f"{self._tr('Attack Surface Map')}: {exc}")

    def _refresh_access_contexts(self, engagement_id: str | None) -> None:
        table = self.query_one("#access-context-table", DataTable)
        table.clear()
        self.selected_access_context_id = None
        if engagement_id is None:
            return
        try:
            records = self.access_context_loader(engagement_id)
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"Could not load Access Context records: {exc}")
            return
        for record in records:
            table.add_row(
                record.principal, record.method, record.privilege, record.state,
                record.asset_id or "—", str(record.last_verified_at or record.observed_at),
                key=str(record.session_id),
            )

    def _analyze_selected_access_context(self) -> None:
        from vre.core.planner import build_post_access_operation_candidates
        from vre.core.post_access import build_post_access_hypotheses

        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        if self.selected_access_context_id is None:
            self._set_notice("Select an Access Context record before running post-access analysis.")
            return
        table = self.query_one("#post-access-analysis-table", DataTable)
        table.clear()
        operation_table = self.query_one("#post-access-operation-table", DataTable)
        operation_table.clear()
        self._post_access_operation_candidates_by_id.clear()
        try:
            contexts = self.access_context_loader(engagement_id)
            assets = self.asset_loader(engagement_id)
            relationships = self.relationship_loader(engagement_id)
            hypotheses = build_post_access_hypotheses(
                contexts,
                assets,
                relationships,
                selected_session_id=self.selected_access_context_id,
            )
            engagement = self.active_engagement
            engagement_context = {
                key: getattr(engagement, key, None)
                for key in (
                    "engagement_id",
                    "assessment_profile",
                    "execution_impact_profile",
                    "scope_mode",
                )
            } if engagement else {}
            evidence_records = self.evidence_record_loader(engagement_id)
            candidates = build_post_access_operation_candidates(
                engagement=engagement_context,
                hypotheses=hypotheses,
                access_contexts=contexts,
                evidence_records=evidence_records,
            )
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            self._set_notice(f"Post-access analysis failed: {exc}")
            return
        for index, item in enumerate(hypotheses):
            table.add_row(
                item["principal"],
                item["asset"],
                item["analysis"],
                item["basis"],
                item["status"],
                key=f"{item['session_id']}:{index}",
            )
        for candidate in candidates:
            missing = ", ".join(
                str(item["key"])
                for item in candidate["missing_prerequisites"]
            ) or "—"
            verified = candidate.get("verified_evidence", {})
            session_evidence = (
                verified.get("access.session_observations", {})
                if isinstance(verified, dict) else {}
            )
            sources = (
                session_evidence.get("sources", [])
                if isinstance(session_evidence, dict) else []
            )
            evidence_lineage = "; ".join(
                f"{str(item.get('record_id', ''))[:8]} · "
                f"Task {str(item.get('task_id', ''))[:8]} · "
                f"SHA-256 {str(item.get('artifact_sha256', ''))[:12]}"
                for item in sources if isinstance(item, dict)
            ) or "No linked validated artifact"
            row_key = f"{candidate['session_id']}:{candidate['operation_id']}"
            self._post_access_operation_candidates_by_id[row_key] = candidate
            operation_table.add_row(
                str(candidate["session_id"])[:8],
                str(candidate["operation_id"]),
                str(candidate["phase"]),
                str(candidate["status"]),
                missing,
                evidence_lineage,
                key=row_key,
            )
        self.query_one("#post-access-summary", Static).update(
            f"{len(hypotheses)} review hypotheses · "
            f"{len(candidates)} prerequisite-gated Core operation candidates. "
            "All hypotheses are unverified; no reachability, privilege escalation, "
            "or attack path is confirmed. No commands or remote sessions were executed."
        )
        self._set_notice(
            f"Post-access review generated {len(hypotheses)} hypotheses; "
            "operator validation is required."
        )

    def _create_access_context(self) -> None:
        from vre.core.access_context import AccessContextRecord

        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        principal = self.query_one("#access-context-principal", Input).value.strip()
        source = self.query_one("#access-context-source", Input).value.strip()
        actor = self.query_one("#access-context-actor", Input).value.strip()
        evidence_ids = tuple(
            item.strip()
            for item in self.query_one("#access-context-evidence", Input).value.split(",")
            if item.strip()
        )
        note = self.query_one("#access-context-note", Input).value.strip()
        if any(
            marker in note.casefold()
            for marker in ("password", "token", "secret", "private key", "cookie")
        ):
            self._set_notice("Access Context note appears to contain credential material.")
            return
        try:
            record = AccessContextRecord(
                engagement_id=engagement_id,
                asset_id=self.selected_asset_id,
                principal=principal,
                method=str(self.query_one("#access-context-method", Select).value),
                privilege=str(self.query_one("#access-context-privilege", Select).value),
                state="observed",
                source=source,
                actor=actor,
                evidence_record_ids=evidence_ids,
                context={"operator_note": note} if note else {},
            )
            saved = self.access_context_creator(
                record, reason="Initial operator-observed access context"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"Access Context registration rejected: {exc}")
            return
        self.query_one("#access-context-form").add_class("hidden")
        self.query_one("#access-context-principal", Input).value = ""
        self.query_one("#access-context-evidence", Input).value = ""
        self.query_one("#access-context-note", Input).value = ""
        self._refresh_access_contexts(engagement_id)
        self.selected_access_context_id = str(saved.session_id)
        self._set_notice(
            f"Access Context recorded as observed. No live session was opened: {saved.session_id}"
        )

    def _transition_selected_access_context(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        if self.selected_access_context_id is None:
            self._set_notice("Select an Access Context record before changing its state.")
            return
        requested_state = str(self.query_one("#access-context-state", Select).value)
        actor = self.query_one("#access-context-transition-actor", Input).value.strip()
        reason = self.query_one("#access-context-transition-reason", Input).value.strip()
        if not actor or not reason:
            self._set_notice("Access Context transitions require an actor and a reason.")
            return
        try:
            updated = self.access_context_transition(
                engagement_id,
                self.selected_access_context_id,
                requested_state,
                actor=actor,
                reason=reason,
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"Access Context transition rejected: {exc}")
            return
        self._refresh_access_contexts(engagement_id)
        self.selected_access_context_id = str(updated.session_id)
        self._show_access_context_history(self.selected_access_context_id)
        self._set_notice(f"Access Context state updated: {updated.state}")

    def _show_access_context_history(self, session_id: str) -> None:
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            return
        try:
            events = self.access_context_events_loader(engagement_id, session_id)
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"Could not load Access Context history: {exc}")
            return
        if events:
            self.query_one("#access-context-intro", Static).update(
                f"{self._tr('Lifecycle history')}: "
                + " · ".join(
                    f"{event['from_state'] or 'created'} → {event['to_state']} "
                    f"({event['actor']})"
                    for event in events
                )
            )

    def _refresh_asset_relationship_options(self, asset_items: Sequence[Any] | None = None) -> None:
        target = self.query_one("#asset-relationship-target", Select)
        if asset_items is None:
            engagement_id = self._active_engagement_id()
            asset_items = list(self.asset_loader(engagement_id)) if engagement_id else []
        options = [
            (
                f"{self._tr(item['asset'].asset_type.replace('_', ' ').title())}: "
                f"{item['asset'].canonical_value}",
                str(item["asset"].asset_id),
            )
            for item in asset_items
            if str(item["asset"].asset_id) != self.selected_asset_id
        ]
        target.set_options(options)
        if options:
            target.value = options[0][1]
        else:
            target.clear()

    def _refresh_attack_path_relationship_options(
        self, relationships: Sequence[Any]
    ) -> None:
        asset_labels = self._attack_path_assets_by_id
        options = [
            (
                f"{asset_labels.get(str(item.source_asset_id), str(item.source_asset_id))} "
                f"→ {self._tr(item.relationship_type.replace('_', ' ').title())} → "
                f"{asset_labels.get(str(item.target_asset_id), str(item.target_asset_id))}",
                str(item.relationship_id),
            )
            for item in relationships
        ]
        self._set_select_options_preserving_value(
            self.query_one("#attack-path-relationship", Select), options
        )

    def _refresh_attack_paths(self, asset_items: Sequence[Any]) -> None:
        engagement_id = self._active_engagement_id()
        table = self.query_one("#attack-path-table", DataTable)
        table.clear()
        self.query_one("#attack-path-evidence-table", DataTable).clear()
        if engagement_id is None:
            self._refresh_attack_path_relationship_options([])
            return
        self._attack_path_assets_by_id = {
            str(item["asset"].asset_id): (
                f"{self._tr(item['asset'].asset_type.replace('_', ' ').title())}: "
                f"{item['asset'].canonical_value}"
            )
            for item in asset_items
        }
        try:
            relationships = list(self.relationship_loader(engagement_id))
            claims = list(self.attack_path_claim_loader(engagement_id))
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Attack Paths could not be refreshed')}: {exc}")
            relationships, claims = [], []
        self._attack_path_relationships_by_id = {
            str(item.relationship_id): item for item in relationships
        }
        self._refresh_attack_path_relationship_options(relationships)
        for claim in claims:
            try:
                evaluation = self.attack_path_evaluator(
                    engagement_id, str(claim.claim_id)
                )
                state = evaluation.state
            except (OSError, RuntimeError, ValueError, TypeError):
                state = "inconclusive"
            source_label = self._attack_path_assets_by_id.get(
                claim.source_asset_id, claim.source_asset_id
            )
            terminal_label = self._attack_path_assets_by_id.get(
                claim.terminal_asset_id, claim.terminal_asset_id
            )
            table.add_row(
                f"{source_label} → {terminal_label}",
                source_label,
                terminal_label,
                claim.impact_objective,
                self._tr(state.replace("_", " ").title()),
                key=str(claim.claim_id),
            )
        if self.selected_attack_path_claim_id and any(
            str(item.claim_id) == self.selected_attack_path_claim_id for item in claims
        ):
            self._select_attack_path(self.selected_attack_path_claim_id)
        else:
            self.selected_attack_path_claim_id = None
            self.query_one("#attack-path-details", Static).update(
                self._tr("Select a path claim to inspect its evidence evaluation.")
            )
            self.query_one("#attack-path-evaluate", Button).disabled = True
            self.query_one("#attack-path-evidence-new", Button).disabled = True
            self.query_one("#attack-path-evidence-form").add_class("hidden")
        self._render_attack_path_draft()

    def _render_attack_path_draft(self) -> None:
        table = self.query_one("#attack-path-draft-table", DataTable)
        table.clear()
        for index, relationship in enumerate(self._attack_path_draft_relationships, start=1):
            table.add_row(
                str(index),
                self._attack_path_assets_by_id.get(
                    str(relationship.source_asset_id), str(relationship.source_asset_id)
                ),
                self._tr(relationship.relationship_type.replace("_", " ").title()),
                self._attack_path_assets_by_id.get(
                    str(relationship.target_asset_id), str(relationship.target_asset_id)
                ),
                key=str(relationship.relationship_id),
            )

    def _add_attack_path_edge(self) -> None:
        if self._require_active_engagement() is None:
            return
        selected = self.query_one("#attack-path-relationship", Select).value
        if selected in (None, Select.NULL):
            self._set_notice(self._tr("Select a relationship to add."))
            return
        relationship_id = str(selected)
        relationship = self._attack_path_relationships_by_id.get(relationship_id)
        if relationship is None:
            self._set_notice(self._tr("Selected relationship is no longer available."))
            return
        if any(
            str(item.relationship_id) == relationship_id
            for item in self._attack_path_draft_relationships
        ):
            self._set_notice(self._tr("A relationship cannot appear twice in a path."))
            return
        if len(self._attack_path_draft_relationships) >= 64:
            self._set_notice(self._tr("A path can contain at most 64 relationships."))
            return
        if self._attack_path_draft_relationships:
            previous = self._attack_path_draft_relationships[-1]
            if str(previous.target_asset_id) != str(relationship.source_asset_id):
                self._set_notice(self._tr(
                    "The next relationship must start at the previous relationship target."
                ))
                return
        self._attack_path_draft_relationships.append(relationship)
        self._render_attack_path_draft()
        self._set_notice(self._tr("Path transition added to draft."))

    def _undo_attack_path_edge(self) -> None:
        if not self._attack_path_draft_relationships:
            self._set_notice(self._tr("The path draft is already empty."))
            return
        removed = self._attack_path_draft_relationships.pop()
        self._render_attack_path_draft()
        self._set_notice(
            f"{self._tr('Removed last transition')}: "
            f"{str(removed.relationship_id)[:8]}"
        )

    def _clear_attack_path_draft(self) -> None:
        self._attack_path_draft_relationships.clear()
        self._render_attack_path_draft()
        self._set_notice(self._tr("Path draft cleared."))

    def _create_attack_path_claim(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        if not self._attack_path_draft_relationships:
            self._set_notice(self._tr("Add at least one transition before creating a path."))
            return
        relationships = self._attack_path_draft_relationships
        relationship_ids = [str(item.relationship_id) for item in relationships]
        if len(relationship_ids) != len(set(relationship_ids)):
            self._set_notice(self._tr("A relationship cannot appear twice in a path."))
            return
        for previous, current in zip(relationships, relationships[1:], strict=False):
            if str(previous.target_asset_id) != str(current.source_asset_id):
                self._set_notice(self._tr(
                    "The path draft contains a disconnected transition sequence."
                ))
                return
        impact = self.query_one("#attack-path-impact", Input).value.strip()
        if not impact:
            self._set_notice(self._tr("Declared terminal impact objective is required."))
            self.query_one("#attack-path-impact", Input).focus()
            return
        try:
            claim = self.attack_path_claim_creator(
                engagement_id,
                source_asset_id=str(relationships[0].source_asset_id),
                terminal_asset_id=str(relationships[-1].target_asset_id),
                relationship_ids=[str(item.relationship_id) for item in relationships],
                impact_objective=impact,
                created_by="operator",
            )
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Attack Path claim could not be created')}: {exc}")
            return
        self.selected_attack_path_claim_id = str(claim.claim_id)
        self._attack_path_draft_relationships.clear()
        self.query_one("#attack-path-impact", Input).value = ""
        self._refresh_assets()
        self._set_notice(self._tr("Attack Path claim created."))

    def _refresh_attack_path_evidence_subject_options(self, claim: Any) -> None:
        options = [
            (
                f"{self._tr('Terminal impact')}: {claim.impact_objective}",
                f"path_claim:{claim.claim_id}",
            )
        ]
        for relationship_id in claim.relationship_ids:
            relationship = self._attack_path_relationships_by_id.get(str(relationship_id))
            if relationship is None:
                continue
            source = self._attack_path_assets_by_id.get(
                str(relationship.source_asset_id), str(relationship.source_asset_id)
            )
            target = self._attack_path_assets_by_id.get(
                str(relationship.target_asset_id), str(relationship.target_asset_id)
            )
            options.append((
                f"{source} → {self._tr(relationship.relationship_type.replace('_', ' ').title())} "
                f"→ {target}",
                f"relationship:{relationship.relationship_id}",
            ))
        self._set_select_options_preserving_value(
            self.query_one("#attack-path-evidence-subject", Select), options
        )

    def _show_attack_path_evidence_form(self) -> None:
        engagement_id = self._require_active_engagement()
        claim_id = self.selected_attack_path_claim_id
        if engagement_id is None or claim_id is None:
            self._set_notice(self._tr("Select a path claim first."))
            return
        try:
            claim = next(
                (
                    item for item in self.attack_path_claim_loader(engagement_id)
                    if str(item.claim_id) == claim_id
                ),
                None,
            )
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self._set_notice(f"{self._tr('Evidence subject could not be loaded')}: {exc}")
            return
        if claim is None:
            self._set_notice(self._tr("Selected path claim is no longer available."))
            return
        self._refresh_attack_path_evidence_subject_options(claim)
        self.query_one("#attack-path-evidence-form").remove_class("hidden")
        self.query_one("#attack-path-evidence-source", Input).focus()

    def _add_attack_path_evidence(self) -> None:
        engagement_id = self._require_active_engagement()
        claim_id = self.selected_attack_path_claim_id
        if engagement_id is None or claim_id is None:
            return
        selected_subject = self.query_one("#attack-path-evidence-subject", Select).value
        if selected_subject in (None, Select.NULL):
            self._set_notice(self._tr("Select an evidence subject."))
            return
        subject_kind, separator, subject_id = str(selected_subject).partition(":")
        if not separator or subject_kind not in {"relationship", "path_claim"}:
            self._set_notice(self._tr("Selected evidence subject is invalid."))
            return
        evidence_kind = str(self.query_one("#attack-path-evidence-kind", Select).value)
        outcome = str(self.query_one("#attack-path-evidence-outcome", Select).value)
        if outcome == "validated" and evidence_kind != "validation":
            self._set_notice(self._tr("Validated outcome requires validation evidence kind."))
            return
        if outcome == "contradicted" and evidence_kind != "contradiction":
            self._set_notice(self._tr("Contradicted outcome requires contradiction evidence kind."))
            return
        source = self.query_one("#attack-path-evidence-source", Input).value.strip()
        actor = self.query_one("#attack-path-evidence-actor", Input).value.strip()
        if not source or not actor:
            self._set_notice(self._tr("Evidence source and actor are required."))
            return
        task_id = self.query_one("#attack-path-evidence-task", Input).value.strip() or None
        artifact_id = (
            self.query_one("#attack-path-evidence-artifact", Input).value.strip() or None
        )
        artifact_sha256 = (
            self.query_one("#attack-path-evidence-sha256", Input).value.strip() or None
        )
        if outcome == "validated" and task_id is None:
            self._set_notice(self._tr(
                "Validated evidence requires a succeeded in-scope Task."
            ))
            return
        if outcome == "validated" and (artifact_id is None or artifact_sha256 is None):
            self._set_notice(self._tr(
                "Validated evidence requires an immutable Task Artifact and SHA-256."
            ))
            return
        try:
            claim = next(
                item for item in self.attack_path_claim_loader(engagement_id)
                if str(item.claim_id) == claim_id
            )
            context = self._parse_json_object(
                self.query_one("#attack-path-evidence-context", Input).value,
                "Evidence context",
            )
            if subject_kind == "relationship":
                relationship = self._attack_path_relationships_by_id.get(subject_id)
                if relationship is None:
                    raise ValueError("Evidence relationship is not part of the selected path.")
                context.update({
                    "relationship_id": str(relationship.relationship_id),
                    "source_asset_id": str(relationship.source_asset_id),
                    "target_asset_id": str(relationship.target_asset_id),
                })
            else:
                if subject_id != claim_id:
                    raise ValueError("Evidence path claim does not match the selected path.")
                context["impact_objective"] = claim.impact_objective
            record = self.evidence_record_adder(
                engagement_id,
                subject_kind=subject_kind,
                subject_id=subject_id,
                evidence_kind=evidence_kind,
                outcome=outcome,
                source=source,
                actor=actor,
                source_version=(
                    self.query_one("#attack-path-evidence-version", Input).value.strip() or None
                ),
                task_id=task_id,
                source_ref=(
                    self.query_one("#attack-path-evidence-ref", Input).value.strip() or None
                ),
                artifact_id=artifact_id,
                artifact_sha256=artifact_sha256,
                observed_at=self._parse_optional_timestamp(
                    self.query_one("#attack-path-evidence-observed-at", Input).value
                ),
                context=context,
                supersedes_id=(
                    self.query_one("#attack-path-evidence-supersedes", Input).value.strip()
                    or None
                ),
            )
        except (OSError, RuntimeError, ValueError, TypeError, StopIteration) as exc:
            self._set_notice(f"{self._tr('Evidence record could not be appended')}: {exc}")
            return
        self.query_one("#attack-path-evidence-form").add_class("hidden")
        self._evaluate_selected_attack_path()
        self._set_notice(
            f"{self._tr('Evidence record appended')}: {str(record.record_id)[:8]}"
        )

    def _select_attack_path(self, claim_id: str) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        self.selected_attack_path_claim_id = claim_id
        self.query_one("#attack-path-evaluate", Button).disabled = False
        self.query_one("#attack-path-evidence-new", Button).disabled = False
        claim = next(
            (
                item for item in self.attack_path_claim_loader(engagement_id)
                if str(item.claim_id) == claim_id
            ),
            None,
        )
        if claim is not None:
            self._refresh_attack_path_evidence_subject_options(claim)
        self._evaluate_selected_attack_path()

    def _evaluate_selected_attack_path(self) -> None:
        engagement_id = self._require_active_engagement()
        claim_id = self.selected_attack_path_claim_id
        if engagement_id is None or claim_id is None:
            self._set_notice(self._tr("Select a path claim first."))
            return
        try:
            evaluation = self.attack_path_evaluator(engagement_id, claim_id)
            claim = next(
                item for item in self.attack_path_claim_loader(engagement_id)
                if str(item.claim_id) == claim_id
            )
            details = [
                f"{self._tr('Evaluation')}: {self._tr(evaluation.state.replace('_', ' ').title())}",
                f"{self._tr('Terminal impact')}: {self._tr(evaluation.impact_state.title())}",
            ]
            for index, edge in enumerate(evaluation.edges, start=1):
                details.append(
                    f"{index}. {self._tr('Transition')}: "
                    f"{self._tr(edge.state.title())} · "
                    f"{', '.join(edge.evidence_ids) or self._tr('No evidence records')}"
                )
                details.extend(f"   {self._tr('Blocker')}: {item}" for item in edge.blockers)
            details.extend(f"{self._tr('Blocker')}: {item}" for item in evaluation.blockers)
            self.query_one("#attack-path-details", Static).update("\n".join(details))
            evidence_table = self.query_one("#attack-path-evidence-table", DataTable)
            evidence_table.clear()
            subjects = [
                ("relationship", str(item))
                for item in claim.relationship_ids
            ] + [("path_claim", claim_id)]
            for subject_kind, subject_id in subjects:
                for record in self.evidence_record_loader(
                    engagement_id, subject_kind=subject_kind, subject_id=subject_id
                ):
                    evidence_table.add_row(
                        f"{subject_kind}:{subject_id[:8]}",
                        str(record.evidence_kind),
                        str(record.outcome),
                        str(record.source),
                        str(record.recorded_at),
                        str(record.actor),
                        str(record.task_id or "—"),
                        str(record.artifact_id or "—"),
                        str(record.artifact_sha256 or "—"),
                        key=str(record.record_id),
                    )
            self._set_notice(self._tr("Attack Path evaluation refreshed."))
        except (OSError, RuntimeError, ValueError, TypeError, StopIteration) as exc:
            self._set_notice(f"{self._tr('Attack Path evaluation failed')}: {exc}")

    def _select_asset(self, asset_id: str) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        asset_record = next(
            (item for item in self.asset_loader(engagement_id)
             if str(item["asset"].asset_id) == asset_id), None
        )
        evidence_table = self.query_one("#asset-evidence-table", DataTable)
        evidence_table.clear()
        if asset_record is None:
            self.selected_asset_id = None
            self.query_one("#asset-details", Static).update(self._tr("No asset selected"))
            self.query_one("#asset-classification-details", Static).update("")
            self.query_one("#asset-classification-details", Static).add_class("hidden")
            return
        self.selected_asset_id = asset_id
        self.query_one("#asset-classification-details", Static).remove_class("hidden")
        asset = asset_record["asset"]
        self.query_one("#asset-details", Static).update(
            f"{self._tr(asset.asset_type.replace('_', ' ').title())}: {asset.canonical_value}\n"
            f"{asset.display_name or '—'} · {asset_record['observation_count']} observations"
        )
        observations = list(self.observation_loader(asset_id, engagement_id))
        try:
            from vre.core.classification import classify_asset

            classification = classify_asset(
                asset=asset,
                engagement_id=engagement_id,
                observations=observations,
            )
            classification_lines = [
                f"Classification: {classification.status} · "
                f"{classification.evaluated_observation_count} observations"
            ]
            for claim in classification.claims:
                source = f" · {claim.source}"
                if claim.source_ref:
                    source += f" ({claim.source_ref})"
                classification_lines.append(
                    f"  {claim.category}: {claim.value} [{claim.confidence}]{source}"
                )
            for conflict in classification.conflicts:
                classification_lines.append(
                    f"CONFLICT {conflict.category}: {' vs '.join(conflict.values)}"
                )
                classification_lines.append(f"  {conflict.reason}")
            if not classification.conflicts:
                classification_lines.append("No mutually exclusive platform conflicts detected.")
            classification_lines.append(
                "Read-only projection; insufficient evidence does not mean absence."
            )
            self.query_one("#asset-classification-details", Static).update(
                "\n".join(classification_lines)
            )
        except (OSError, RuntimeError, ValueError, TypeError) as exc:
            self.query_one("#asset-classification-details", Static).update(
                f"Classification unavailable: {exc}"
            )
        for observation in observations:
            evidence_table.add_row(
                observation.source, observation.source_ref or "—",
                self._tr(observation.confidence),
                str(observation.observed_at), observation.created_by,
                key=str(observation.observation_id),
            )
        relationship_table = self.query_one("#asset-relationship-table", DataTable)
        relationship_table.clear()
        asset_labels = {
            str(item["asset"].asset_id): (
                f"{self._tr(item['asset'].asset_type.replace('_', ' ').title())}: "
                f"{item['asset'].canonical_value}"
            )
            for item in self.asset_loader(engagement_id)
        }
        for relationship in self.relationship_loader(engagement_id, asset_id=asset_id):
            relationship_table.add_row(
                asset_labels.get(relationship.source_asset_id, relationship.source_asset_id),
                self._tr(relationship.relationship_type.replace("_", " ").title()),
                asset_labels.get(relationship.target_asset_id, relationship.target_asset_id),
                relationship.source,
                self._tr(relationship.confidence),
                key=str(relationship.relationship_id),
            )
        self._refresh_asset_relationship_options()

    @staticmethod
    def _parse_json_object(value: str, label: str) -> dict[str, Any]:
        parsed = json.loads(value or "{}")
        if not isinstance(parsed, dict):
            raise ValueError(f"{label} must be a JSON object.")
        return parsed

    @staticmethod
    def _parse_optional_timestamp(value: str) -> datetime | None:
        normalized = value.strip()
        if not normalized:
            return None
        return datetime.fromisoformat(normalized.replace("Z", "+00:00"))

    def _add_asset_relationship(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None or self.selected_asset_id is None:
            return
        target_id = self.query_one("#asset-relationship-target", Select).value
        if target_id is None or str(target_id) == self.selected_asset_id:
            self._set_notice(self._tr("Select a different target asset."))
            return
        source_ref = self.query_one("#asset-relationship-ref", Input).value.strip()
        if not source_ref:
            self._set_notice(self._tr("Relationship evidence reference is required."))
            self.query_one("#asset-relationship-ref", Input).focus()
            return
        try:
            relationship = self.asset_relationship_adder(
                engagement_id,
                self.selected_asset_id,
                str(target_id),
                str(self.query_one("#asset-relationship-type", Select).value),
                source=(
                    self.query_one("#asset-relationship-source", Input).value.strip() or "manual"
                ),
                source_ref=source_ref,
                confidence=str(self.query_one("#asset-relationship-confidence", Select).value),
                evidence=self._parse_json_object(
                    self.query_one("#asset-relationship-evidence", Input).value,
                    "Relationship evidence",
                ),
                observed_at=self._parse_optional_timestamp(
                    self.query_one("#asset-relationship-observed-at", Input).value
                ),
                created_by=(
                    self.query_one("#asset-relationship-created-by", Input).value.strip()
                    or "operator"
                ),
            )
        except (ValueError, TypeError, OSError) as exc:
            self._set_notice(f"{self._tr('Asset relationship could not be saved: ')}{exc}")
            return
        self.query_one("#asset-relationship-ref", Input).value = ""
        self.query_one("#asset-relationship-form").add_class("hidden")
        self._select_asset(self.selected_asset_id)
        self._refresh_attack_paths(list(self.asset_loader(engagement_id)))
        self._set_notice(
            f"{self._tr('Asset relationship saved')}: "
            f"{self._tr(relationship.relationship_type.replace('_', ' ').title())}"
        )

    def _add_asset_observation(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        value = self.query_one("#asset-value", Input).value.strip()
        if not value:
            self._set_notice("Asset value is required.")
            self.query_one("#asset-value", Input).focus()
            return
        try:
            asset, observation = self.asset_adder(
                engagement_id, str(self.query_one("#asset-type", Select).value), value,
                display_name=self.query_one("#asset-display-name", Input).value.strip() or None,
                source=self.query_one("#asset-source", Input).value.strip() or "manual",
                source_ref=self.query_one("#asset-source-ref", Input).value.strip() or None,
                confidence=str(self.query_one("#asset-confidence", Select).value),
                details=self._parse_json_object(
                    self.query_one("#asset-details-json", Input).value,
                    "Asset details",
                ),
                observed_at=self._parse_optional_timestamp(
                    self.query_one("#asset-observed-at", Input).value
                ),
                created_by=(
                    self.query_one("#asset-created-by", Input).value.strip() or "operator"
                ),
            )
        except (ValueError, TypeError, OSError) as exc:
            self._set_notice(f"Asset observation could not be saved: {exc}")
            return
        self.selected_asset_id = str(asset.asset_id)
        self.query_one("#asset-value", Input).value = ""
        self.query_one("#asset-display-name", Input).value = ""
        self.query_one("#asset-source-ref", Input).value = ""
        self.query_one("#asset-form").add_class("hidden")
        self._refresh_assets()
        self._set_notice(f"Asset observation saved: {asset.canonical_value}")

    def _run_analysis(self) -> None:
        from vre.core.models import MAX_SCAN_INPUT_CHARS

        file_value = self.query_one("#analyze-file", Input).value.strip()
        pasted = self.query_one("#analyze-paste", TextArea).text
        stderr_text = self.query_one("#analyze-stderr", TextArea).text
        has_stdout = bool(file_value) or bool(pasted.strip())
        manual_import = self._manual_import_context is not None
        if (bool(file_value) and bool(pasted.strip())) or (
            not has_stdout and not (manual_import and stderr_text.strip())
        ):
            self._set_notice(
                self._tr(
                    "Provide stdout or stderr for manual import; otherwise choose "
                    "exactly one stdout source: a file path or pasted content."
                )
            )
            return
        try:
            if file_value:
                source_path = Path(file_value).expanduser()
                with source_path.open("r", encoding="utf-8", newline="") as stream:
                    raw_text = stream.read(MAX_SCAN_INPUT_CHARS + 1)
                source_name = str(source_path)
            else:
                raw_text = pasted
                source_name = (
                    "manual operator stderr"
                    if manual_import and not raw_text.strip()
                    else "interactive paste"
                )
            if len(raw_text) > MAX_SCAN_INPUT_CHARS:
                raise ValueError(f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit")
            output_path = self.query_one("#analyze-output-path", Input).value.strip()
            destination = Path(output_path).expanduser() if output_path else None
            if destination is not None and destination.exists():
                raise FileExistsError(destination)
            engagement_id = self._active_engagement_id()
            if (
                self._manual_import_context is not None
                and engagement_id != self._manual_import_context.get("engagement_id")
            ):
                raise ValueError(
                    "The active Engagement changed after the manual command preview."
                )
            store = self.query_one("#analyze-store", Select).value == "true"
            if len(stderr_text) > MAX_SCAN_INPUT_CHARS:
                raise ValueError(
                    f"stderr exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit"
                )
            analyzer_kwargs = {
                "input_format": str(self.query_one("#analyze-format", Select).value),
                "source_name": source_name,
                "engagement_id": engagement_id,
                "enrich": self.query_one("#analyze-enrich", Select).value == "true",
                "store": store,
            }
            if stderr_text or self._manual_import_context is not None:
                analyzer_kwargs.update(
                    stderr_text=stderr_text or None,
                    record_evidence=self._manual_import_context is not None,
                    actor="manual-operator",
                )
            report_id, report = self.report_analyzer(raw_text, **analyzer_kwargs)
            if self.query_one("#analyze-output-format", Select).value == "json":
                rendered = json.dumps(
                    report.model_dump(mode="json"), ensure_ascii=False, indent=2, default=str
                )
            else:
                from vre.main import _render_text
                rendered = _render_text(report)
            if destination is not None:
                with destination.open("x", encoding="utf-8", newline="") as stream:
                    stream.write(
                        json.dumps(
                            report.model_dump(mode="json"), ensure_ascii=False,
                            indent=2, default=str,
                        )
                    )
                    stream.write("\n")
            summary = (
                f"Analysis complete · {report.parser} · {len(report.hosts)} hosts · "
                f"{len(report.services)} services · {len(report.findings)} findings · "
                f"{len(report.vulnerabilities)} vulnerability candidates"
            )
            if report_id is not None:
                summary += f" · saved as report #{report_id}"
            else:
                summary += " · not saved to local history"
            if destination is not None:
                summary += f" · JSON written to {destination}"
            if self._manual_import_context is not None:
                summary += (
                    " · manual output imported; evidence records saved for observed assets/findings"
                )
                self._manual_import_context = None
                self.query_one("#planner-manual-import", Button).disabled = True
                self.query_one("#analyze-store", Select).disabled = False
            self.query_one("#analyze-result", Static).update(f"{summary}\n\n{rendered}")
            if store:
                self._refresh_reports()
                self._refresh_assets()
                self._refresh_findings()
                self._refresh_recommendations()
            self._set_notice(summary)
        except FileExistsError:
            self._set_notice(self._tr("Output file already exists; choose another path."))
        except (OSError, UnicodeError, ValueError, TypeError, ScanParseError) as exc:
            self._set_notice(f"{self._tr('Analysis failed')}: {exc}")

    def _import_evidence_report(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        input_path = self.query_one("#evidence-file", Input).value.strip()
        if not input_path:
            self._set_notice("Scanner artifact path is required.")
            self.query_one("#evidence-file", Input).focus()
            return
        try:
            report_id, report = self.report_importer(
                input_path,
                input_format=str(self.query_one("#evidence-format", Select).value),
                engagement_id=engagement_id,
                enrich=False,
            )
        except (OSError, UnicodeError, ValueError, ScanParseError) as exc:
            if isinstance(exc, ScanParseError):
                self._set_notice(f"Scanner artifact could not be parsed: {exc}")
            else:
                self._set_notice(f"Scanner artifact could not be imported: {exc}")
            return
        self.query_one("#evidence-file", Input).value = ""
        self._refresh_assets()
        self._refresh_findings()
        self._refresh_recommendations()
        self._set_notice(
            f"Scanner evidence imported as report #{report_id}: "
            f"{len(report.findings)} findings, {len(report.services)} services."
        )

    def _select_evidence_report(self, report_id: int) -> None:
        report = self.report_detail_loader(report_id)
        if report is None or (
            self._active_engagement_id() is not None
            and report.engagement_id != self._active_engagement_id()
        ):
            self.query_one("#evidence-report-details", Static).update(
                "Report is unavailable in the active Engagement."
            )
            return
        report_details = (
            f"{self._tr('Report')} #{report_id} · {report.parser} · {report.source_name}\n"
            f"SHA-256: {report.source_sha256}\n"
            f"{self._tr('Hosts')}: {len(report.hosts)} · "
            f"{self._tr('Services')}: {len(report.services)} · "
            f"{self._tr('Findings')}: {len(report.findings)} · "
            f"{self._tr('Components')}: {len(report.components)} · "
            f"{self._tr('Vulnerabilities')}: {len(report.vulnerabilities)}\n"
            f"{self._tr('Warnings')}: {len(report.warnings)}"
        )
        engagement_id = self._active_engagement_id()
        if engagement_id is None:
            source_status = self._tr("Original source artifact is unavailable for this report.")
        else:
            try:
                source = self.report_source_loader(engagement_id, report_id)
            except (OSError, RuntimeError, ValueError) as exc:
                source_status = (
                    f"{self._tr('Original source integrity verification failed: ')}{exc}"
                )
            else:
                if source is None:
                    source_status = self._tr(
                        "Original source artifact is unavailable for this report."
                    )
                else:
                    source_status = (
                        f"{self._tr('Original source')}: {source['size_bytes']} bytes · "
                        f"{source['media_type']} · "
                        f"{self._tr('retained · SHA-256 verified')}"
                    )
        details = self.query_one("#evidence-report-details", Static)
        details.update(f"{report_details}\n{source_status}")

    def _refresh_pocs(self) -> None:
        table = self.query_one("#poc-table", DataTable)
        table.clear()
        try:
            engagement_id = self._active_engagement_id()
            records = [
                item for item in self.poc_loader()
                if getattr(item, "engagement_id", engagement_id)
                in {None, engagement_id}
            ]
            for item in records:
                table.add_row(
                    item.title, item.language, item.origin, str(item.current_revision),
                    str(item.updated_at), key=item.poc_id,
                )
            selected_exists = any(item.poc_id == self.selected_poc_id for item in records)
            if selected_exists and self.selected_poc_id:
                self._select_poc(self.selected_poc_id)
            else:
                self.selected_poc_id = None
                self.query_one("#poc-details", Static).update(
                    self._tr("Select a PoC to inspect its revisions.")
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#poc-details", Static).update(
                f"{self._tr('Could not load PoCs')}: {exc}"
            )

    def _select_poc(self, poc_id: str) -> None:
        record = self.poc_getter(poc_id)
        if record is None:
            self.selected_poc_id = None
            return
        self.selected_poc_id = poc_id
        revisions = self.poc_revision_loader(poc_id)
        table = self.query_one("#poc-revision-table", DataTable)
        table.clear()
        for revision in revisions:
            table.add_row(
                str(revision.revision_number), revision.source_sha256[:16],
                revision.author, str(revision.created_at), key=str(revision.revision_number),
            )
        current = self.poc_revision_getter(poc_id, record.current_revision)
        self.selected_poc_revision_number = record.current_revision
        context = (
            current.source_reference.get("aptt_context")
            if current is not None else None
        )
        usage_guide = (
            json.dumps(
                current.source_reference.get("usage_guide", {}),
                ensure_ascii=False,
                indent=2,
            )
            if current is not None else "{}"
        )
        self.query_one("#poc-details", Static).update(
            f"{record.title}\n{record.purpose}\n"
            f"{record.language} · {record.origin} · revision {record.current_revision}\n"
            f"CVE: {', '.join(record.cve_ids) or '—'} · "
            f"CWE: {', '.join(record.cwe_ids) or '—'}\n"
            f"SHA-256: {current.source_sha256 if current else 'unavailable'}\n"
            f"Usage guide:\n{usage_guide}"
        )
        self._refresh_poc_execution_history(poc_id)
        self._poc_context_preview = context
        self.query_one("#poc-context-preview-details", Static).update(
            json.dumps(context, ensure_ascii=False, indent=2) if context else ""
        )
        if current is not None:
            source_reference = current.source_reference
            editor_metadata = {
                key: source_reference[key]
                for key in (
                    "generator", "generator_version", "template", "parameters",
                    "execution_note", "usage_guide", "validation_contract",
                )
                if key in source_reference
            }
            editor_value = (
                editor_metadata
                if "generator" in source_reference
                else source_reference.get("validation_contract")
            )
            self.query_one("#poc-validation-contract", TextArea).text = (
                json.dumps(editor_value, ensure_ascii=False, indent=2)
                if isinstance(editor_value, dict) else ""
            )
            self.query_one("#poc-name", Input).value = record.title
            self.query_one("#poc-purpose", Input).value = record.purpose
            self.query_one("#poc-origin", Select).value = record.origin
            self.query_one("#poc-author", Input).value = record.created_by
            self.query_one("#poc-cves", Input).value = ", ".join(record.cve_ids)
            self.query_one("#poc-cwes", Input).value = ", ".join(record.cwe_ids)
            self.query_one("#poc-finding", Input).value = record.finding_id or ""
            self.query_one("#poc-language", Select).value = (
                record.language if record.language in {
                    "python", "powershell", "bash", "javascript", "other"
                } else "other"
            )
            self.query_one("#poc-source", TextArea).text = current.source_code

    def _select_poc_revision(self, revision_number: int) -> None:
        if self.selected_poc_id is None:
            return
        revision = self.poc_revision_getter(self.selected_poc_id, revision_number)
        if revision is None:
            return
        self.selected_poc_revision_number = revision_number
        self.query_one("#poc-source", TextArea).text = revision.source_code
        context = revision.source_reference.get("aptt_context")
        source_reference = revision.source_reference
        editor_metadata = {
            key: source_reference[key]
            for key in (
                "generator", "generator_version", "template", "parameters",
                "execution_note", "usage_guide", "validation_contract",
            )
            if key in source_reference
        }
        editor_value = (
            editor_metadata
            if "generator" in source_reference
            else source_reference.get("validation_contract")
        )
        self.query_one("#poc-validation-contract", TextArea).text = (
            json.dumps(editor_value, ensure_ascii=False, indent=2)
            if isinstance(editor_value, dict) else ""
        )
        self._poc_context_preview = context
        self.query_one("#poc-context-preview-details", Static).update(
            json.dumps(context, ensure_ascii=False, indent=2) if context else ""
        )
        self._set_notice(
            f"{self._tr('Selected PoC revision')}: {revision_number} · "
            f"{revision.source_sha256[:16]}"
        )

    def _preview_poc_context(self) -> None:
        try:
            from vre.poc_engine import resolve_poc_context

            context = resolve_poc_context(
                engagement_id=self._active_engagement_id(),
                finding_id=self.query_one("#poc-finding", Input).value.strip() or None,
                cve_ids=[
                    item.strip() for item in self.query_one("#poc-cves", Input).value.split(",")
                    if item.strip()
                ],
                cwe_ids=[
                    item.strip() for item in self.query_one("#poc-cwes", Input).value.split(",")
                    if item.strip()
                ],
            )
            self._poc_context_preview = context
            self.query_one("#poc-context-preview-details", Static).update(
                json.dumps(context, ensure_ascii=False, indent=2)
            )
            self._set_notice(self._tr("PoC context resolved."))
        except (OSError, RuntimeError, ValueError) as exc:
            self._poc_context_preview = None
            self.query_one("#poc-context-preview-details", Static).update(
                f"{self._tr('PoC context could not be resolved')}: {exc}"
            )
            self._set_notice(self._tr("PoC context could not be resolved"))

    def _search_public_poc_sources_from_form(self) -> None:
        """Search public GitHub repository metadata for unverified PoC research leads."""
        try:
            cve_ids = [
                item.strip() for item in self.query_one("#poc-cves", Input).value.split(",")
                if item.strip()
            ]
            cwe_ids = [
                item.strip() for item in self.query_one("#poc-cwes", Input).value.split(",")
                if item.strip()
            ]
            title = self.query_one("#poc-name", Input).value.strip()
            result = self.poc_public_source_searcher(
                cve_ids=cve_ids,
                cwe_ids=cwe_ids,
                terms=[title] if title else [],
            )
            candidates = result["candidates"]
            lines = [self._tr("Public repository search results")]
            for item in candidates:
                lines.append(
                    f"{item['repository']} · {item.get('license_spdx_id') or 'Unknown license'}"
                )
                if item.get("description"):
                    lines.append(f"  {item['description']}")
                lines.append(f"  {item['repository_url']}")
                lines.append(
                    f"  {self._tr('Matched queries')}: "
                    + ", ".join(item.get("matched_queries", []))
                )
            if not candidates:
                lines.append(self._tr("No public repositories matched the query."))
            lines.append(self._tr(
                "Candidates are unverified research leads; inspect an exact file URL before import."
            ))
            self.query_one("#poc-source-search-results", Static).update("\\n".join(lines))
            self._set_notice(self._tr(
                "Repository search returned research leads only; "
                "no source was downloaded or executed."
            ))
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('PoC repository search failed')}: {exc}")

    def _inspect_public_poc_source_from_form(self) -> None:
        """Fetch and preview an allowlisted GitHub source without importing or executing it."""
        try:
            source_url = self.query_one("#poc-source-url", Input).value.strip()
            reviewed = self.poc_public_source_inspector(source_url)
            source = reviewed["source"]
            license_info = reviewed["license"]
            self._reviewed_source_sha256 = str(reviewed["source_sha256"])
            self._reviewed_license_spdx_id = str(license_info.get("spdx_id") or "")
            checks = reviewed["review"]["checks"]
            self.query_one("#poc-source", TextArea).text = str(reviewed["source_code"])
            self.query_one("#poc-origin", Select).value = "imported"
            language = str(source["language"])
            self.query_one("#poc-language", Select).value = (
                language if language in {"python", "powershell", "bash", "javascript"}
                else "other"
            )
            details = [
                f"Source: {source['canonical_url']}",
                f"Revision: {source['revision']} · SHA-256: {reviewed['source_sha256']}",
                f"License: {license_info.get('spdx_id') or 'Unknown'}",
                *[
                    f"{item['status'].upper()} · {item['check_id']}: {item['summary']}"
                    for item in checks
                ],
                "Source was fetched for review only; it was not executed.",
            ]
            self.query_one("#poc-source-review-details", Static).update("\n".join(details))
            self._set_notice(self._tr(
                "Public source is ready for manual review; no code was executed."
            ))
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('PoC source review failed')}: {exc}")

    def _assess_poc_source_applicability_from_form(self) -> None:
        """Compare explicit source claims with operator-supplied target evidence."""
        try:
            source_claims = json.loads(
                self.query_one("#poc-source-claims", TextArea).text
            )
            target_evidence = json.loads(
                self.query_one("#poc-target-evidence", TextArea).text
            )
            if not isinstance(source_claims, dict) or not isinstance(target_evidence, dict):
                raise ValueError("Source claims and target evidence must be JSON objects.")
            result = self.poc_source_applicability_assessor(
                source_claims=source_claims, target_evidence=target_evidence
            )
            self.query_one("#poc-source-applicability-result", Static).update(
                json.dumps(result, ensure_ascii=False, indent=2)
            )
            self._set_notice(
                self._tr("Source claims match supplied evidence")
                if result.get("status") == "claims_match"
                else self._tr("Source applicability remains unresolved")
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            message = self._tr("PoC source applicability assessment failed")
            self._set_notice(f"{message}: {exc}")

    def _generate_diagnostic_poc_from_form(self) -> None:
        """Generate a deterministic HTTP diagnostic source into the PoC editor."""
        try:
            from vre.poc_generation import build_diagnostic_poc_source

            template = str(self.query_one("#poc-generation-template", Select).value)
            timeout = int(self.query_one("#poc-generation-timeout", Input).value or "10")
            expected_status = int(
                self.query_one("#poc-generation-status", Input).value or "200"
            )
            generated = build_diagnostic_poc_source(
                template=template,
                timeout_seconds=timeout,
                expected_status=expected_status,
                header_name=self.query_one("#poc-generation-header", Input).value,
                header_value=self.query_one("#poc-generation-header-value", Input).value,
                body_marker=self.query_one("#poc-generation-body-marker", Input).value,
                parameter_name=self.query_one("#poc-generation-parameter", Input).value,
                reflection_marker=self.query_one(
                    "#poc-generation-reflection-marker", Input
                ).value,
                cwe_ids=[
                    item.strip() for item in self.query_one("#poc-cwes", Input).value.split(",")
                    if item.strip()
                ],
            )
            title = self.query_one("#poc-name", Input)
            purpose = self.query_one("#poc-purpose", Input)
            if not title.value.strip():
                title.value = {
                    "http_status": "HTTP status diagnostic",
                    "http_header": "HTTP response header diagnostic",
                    "http_body_marker": "HTTP response body marker diagnostic",
                    "http_reflected_marker": "CWE-79 reflected input diagnostic",
                    "http_security_headers": "CWE-693 browser security header review",
                    "http_cookie_flags": "CWE-614/1004 cookie attribute review",
                    "http_cors_origin": "CWE-942 controlled CORS origin review",
                }[template]
                title.value = self._tr(title.value)
            if not purpose.value.strip():
                purpose.value = str(generated["validation_contract"]["objective"])
            self.query_one("#poc-origin", Select).value = "generated_diagnostic"
            self.query_one("#poc-type", Select).value = "diagnostic"
            self.query_one("#poc-language", Select).value = "python"
            self.query_one("#poc-source", TextArea).text = str(generated["source_code"])
            self.query_one("#poc-validation-contract", TextArea).text = json.dumps(
                {
                    "generator": generated["generator"],
                    "generator_version": generated["generator_version"],
                    "template": generated["template"],
                    "parameters": generated["parameters"],
                    "execution_note": generated["execution_note"],
                    "usage_guide": generated["usage_guide"],
                    "validation_contract": generated["validation_contract"],
                },
                ensure_ascii=False,
                indent=2,
            )
            self._set_notice(self._tr(
                "Diagnostic source generated; no network request or execution performed."
            ))
        except (OSError, RuntimeError, TypeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC generation failed')}: {exc}")

    def _generate_diagnostics_from_finding(self) -> None:
        """Generate supported diagnostic PoCs from the selected Finding's CWE context."""
        try:
            from vre.poc_engine import generate_diagnostic_pocs_for_finding

            engagement_id = self._active_engagement_id()
            if not engagement_id:
                raise ValueError(
                    self._tr("Select an active Engagement before generating from a Finding.")
                )
            finding_id = self._resolve_poc_finding_id(engagement_id)
            result = generate_diagnostic_pocs_for_finding(
                engagement_id=engagement_id,
                finding_id=finding_id,
                author=self.query_one("#poc-author", Input).value.strip() or "operator",
                timeout_seconds=int(
                    self.query_one("#poc-generation-timeout", Input).value or "10"
                ),
                parameter_name=(
                    self.query_one("#poc-generation-parameter", Input).value.strip() or None
                ),
                reflection_marker=(
                    self.query_one("#poc-generation-reflection-marker", Input).value.strip()
                    or None
                ),
            )
            generated = result["generated"]
            if generated:
                first = generated[0]
                poc = first["poc"]
                revision = first["revision"]
                validation = first.get("validation", {})
                if validation:
                    self.query_one("#poc-validation-result", Static).update(
                        f"{str(validation.get('status', 'unknown')).upper()} · "
                        f"revision {revision['revision_number']} · {self._tr('Static validation')}"
                    )
                self.selected_poc_id = str(poc["poc_id"])
                self.query_one("#poc-name", Input).value = str(poc["title"])
                self.query_one("#poc-purpose", Input).value = str(poc["purpose"])
                self.query_one("#poc-origin", Select).value = "generated_diagnostic"
                self.query_one("#poc-type", Select).value = "diagnostic"
                self.query_one("#poc-source", TextArea).text = str(revision["source_code"])
                self.query_one("#poc-cves", Input).value = ", ".join(
                    result["cve_context"].get("ids", [])
                )
                self.query_one("#poc-cwes", Input).value = ", ".join(
                    result["cwe_context"].get("ids", [])
                )
                self.query_one("#poc-validation-contract", TextArea).text = json.dumps(
                    {
                        "generated": generated,
                        "skipped": result["skipped"],
                        "execution_performed": False,
                        "network_requests_performed": 0,
                    },
                    ensure_ascii=False,
                    indent=2,
                )
                self._refresh_pocs()
                self._preview_poc_context()
            else:
                self.query_one("#poc-validation-contract", TextArea).text = json.dumps(
                    result, ensure_ascii=False, indent=2
                )
            self._set_notice(
                self._tr(
                    "Generated {count} diagnostic PoC(s) from Finding; no network requests "
                    "or source execution performed."
                ).format(count=len(generated))
                if generated
                else self._tr(
                    "No supported diagnostic template could be generated; review skipped reasons."
                )
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('Finding-based PoC generation failed')}: {exc}")


    def _resolve_poc_finding_id(self, engagement_id: str) -> str:
        """Resolve a Finding from the selected row, displayed number, ID or title."""
        records = self.finding_loader(engagement_id)
        if not records:
            raise ValueError(self._tr("No Findings are available in the active Engagement."))
        entered = self.query_one("#poc-finding", Input).value.strip()
        selected_id = self.selected_finding_id
        if entered.isdecimal():
            index = int(entered)
            if not 1 <= index <= len(records):
                raise ValueError(
                    self._tr(
                        "Select a Finding in the Findings workspace or enter its displayed number."
                    )
                )
            return str(records[index - 1].finding_id)
        if entered:
            matches = [
                item for item in records
                if str(item.finding_id) == entered
                or str(getattr(item.finding, "title", "")).casefold() == entered.casefold()
            ]
            if len(matches) == 1:
                return str(matches[0].finding_id)
            if len(matches) > 1:
                raise ValueError("The Finding title is ambiguous; use its displayed number.")
            raise ValueError(
                self._tr("The selected Finding is no longer available in this Engagement.")
            )
        if selected_id:
            if any(str(item.finding_id) == str(selected_id) for item in records):
                return str(selected_id)
        if len(records) == 1:
            return str(records[0].finding_id)
        raise ValueError(
            self._tr("Select a Finding in the Findings workspace or enter its displayed number.")
        )

    def _generate_vulnerability_templates_from_finding(self) -> None:
        """Generate and load the separate CWE/CVE templates for the active Finding."""
        try:
            from vre.poc_engine import generate_vulnerability_poc_templates_for_finding

            engagement_id = self._active_engagement_id()
            if not engagement_id:
                raise ValueError(
                    self._tr("Select an active Engagement before generating from a Finding.")
                )
            finding_id = self._resolve_poc_finding_id(engagement_id)
            result = generate_vulnerability_poc_templates_for_finding(
                engagement_id=engagement_id,
                finding_id=finding_id,
                author=self.query_one("#poc-author", Input).value.strip() or "operator",
            )
            generated = result["generated"]
            self.query_one("#poc-validation-contract", TextArea).text = json.dumps(
                {
                    "generated_count": result["generated_count"],
                    "templates": [
                        {
                            "template": item["template"],
                            "cve_ids": item["cve_ids"],
                            "cwe_ids": item["cwe_ids"],
                            "poc": item["poc"],
                            "revision": item["revision"],
                            "validation": item["validation"],
                        }
                        for item in generated
                    ],
                    "execution_performed": False,
                    "network_requests_performed": 0,
                },
                ensure_ascii=False,
                indent=2,
            )
            if generated:
                first = generated[0]
                poc = first["poc"]
                revision = first["revision"]
                validation = first.get("validation", {})
                self.selected_poc_id = str(poc["poc_id"])
                self.query_one("#poc-name", Input).value = str(poc["title"])
                self.query_one("#poc-purpose", Input).value = str(poc["purpose"])
                self.query_one("#poc-origin", Select).value = "generated_diagnostic"
                self.query_one("#poc-type", Select).value = "diagnostic"
                self.query_one("#poc-language", Select).value = "python"
                self.query_one("#poc-source", TextArea).text = str(revision["source_code"])
                self.query_one("#poc-cves", Input).value = ", ".join(
                    result["cve_context"].get("ids", [])
                )
                self.query_one("#poc-cwes", Input).value = ", ".join(
                    result["cwe_context"].get("ids", [])
                )
                if validation:
                    self.query_one("#poc-validation-result", Static).update(
                        f"{str(validation.get('status', 'unknown')).upper()} · "
                        f"revision {revision['revision_number']} · "
                        f"{self._tr('Static validation')}"
                    )
                self._refresh_pocs()
                self._preview_poc_context()
            self._set_notice(
                self._tr("Generated {count} editable CWE/CVE PoC template(s).").format(
                    count=len(generated)
                )
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('PoC template generation failed')}: {exc}")

    def _generate_exploit_scaffold_from_finding(self) -> None:
        """Create an editable exploit-development scaffold from Finding provenance."""
        try:
            from vre.poc_engine import generate_exploit_poc_scaffold_for_finding

            engagement_id = self._active_engagement_id()
            if not engagement_id:
                raise ValueError(
                    self._tr("Select an active Engagement before generating from a Finding.")
                )
            finding_id = self._resolve_poc_finding_id(engagement_id)
            result = generate_exploit_poc_scaffold_for_finding(
                engagement_id=engagement_id,
                finding_id=finding_id,
                author=self.query_one("#poc-author", Input).value.strip() or "operator",
            )
            poc = result["poc"]
            revision = result["revision"]
            validation = result.get("validation", {})
            if validation:
                self.query_one("#poc-validation-result", Static).update(
                    f"{str(validation.get('status', 'unknown')).upper()} · "
                    f"revision {revision['revision_number']} · {self._tr('Static validation')}"
                )
            self.selected_poc_id = str(poc["poc_id"])
            self.query_one("#poc-name", Input).value = str(poc["title"])
            self.query_one("#poc-purpose", Input).value = str(poc["purpose"])
            self.query_one("#poc-origin", Select).value = "generated_exploit"
            self.query_one("#poc-type", Select).value = "exploit"
            self.query_one("#poc-language", Select).value = "python"
            self.query_one("#poc-source", TextArea).text = str(revision["source_code"])
            self.query_one("#poc-cves", Input).value = ", ".join(
                result["cve_context"].get("ids", [])
            )
            self.query_one("#poc-cwes", Input).value = ", ".join(
                result["cwe_context"].get("ids", [])
            )
            self.query_one("#poc-validation-contract", TextArea).text = json.dumps(
                {
                    "generation": result["generation"],
                    "operator_editable": True,
                    "execution_performed": False,
                    "network_requests_performed": 0,
                },
                ensure_ascii=False,
                indent=2,
            )
            self._refresh_pocs()
            self._preview_poc_context()
            self._set_notice(
                f"{self._tr('PoC created')}: {poc['title']} · "
                f"{self._tr('editable source')} · revision {revision['revision_number']}"
            )
        except (OSError, RuntimeError, TypeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('PoC generation failed')}: {exc}")

    def _create_poc_from_form(self) -> None:
        try:
            source_url = self.query_one("#poc-source-url", Input).value.strip()
            if source_url:
                if not self.query_one("#poc-source-review-ack", Checkbox).value:
                    raise ValueError("Public source content must be explicitly reviewed.")
                if not self.query_one("#poc-license-review-ack", Checkbox).value:
                    raise ValueError("Repository license must be explicitly reviewed.")
                if not self._reviewed_source_sha256 or not self._reviewed_license_spdx_id:
                    raise ValueError("Inspect the source and license snapshot before import.")
                imported = self.poc_public_source_importer(
                    source_url=source_url,
                    title=self.query_one("#poc-name", Input).value,
                    purpose=self.query_one("#poc-purpose", Input).value,
                    author=self.query_one("#poc-author", Input).value,
                    poc_type=self.query_one("#poc-type", Select).value,
                    source_review_acknowledged=True,
                    license_reviewed=True,
                    expected_source_sha256=self._reviewed_source_sha256,
                    expected_license_spdx_id=self._reviewed_license_spdx_id,
                    engagement_id=self._active_engagement_id(),
                    finding_id=self.query_one("#poc-finding", Input).value.strip() or None,
                    cve_ids=[
                        item.strip() for item in self.query_one("#poc-cves", Input).value.split(",")
                        if item.strip()
                    ],
                    cwe_ids=[
                        item.strip() for item in self.query_one("#poc-cwes", Input).value.split(",")
                        if item.strip()
                    ],
                )
                self.selected_poc_id = str(imported["poc"]["poc_id"])
                self.selected_poc_revision_number = int(
                    imported["poc"]["current_revision"]
                )
                self._refresh_pocs()
                self._preview_poc_context()
                self._set_notice(f"{self._tr('PoC created')}: {self.selected_poc_id}")
                return
            source_reference: dict[str, object] = {}
            contract_text = self.query_one(
                "#poc-validation-contract", TextArea
            ).text.strip()
            if contract_text:
                validation_contract = json.loads(contract_text)
                if not isinstance(validation_contract, dict):
                    raise ValueError("Validation contract JSON must contain an object.")
                if (
                    isinstance(validation_contract.get("validation_contract"), dict)
                    and validation_contract.get("generator")
                ):
                    source_reference.update(validation_contract)
                else:
                    source_reference["validation_contract"] = validation_contract
            record = self.poc_creator(
                title=self.query_one("#poc-name", Input).value,
                purpose=self.query_one("#poc-purpose", Input).value,
                origin=self.query_one("#poc-origin", Select).value,
                poc_type=self.query_one("#poc-type", Select).value,
                language=self.query_one("#poc-language", Select).value,
                source_code=self.query_one("#poc-source", TextArea).text,
                author=self.query_one("#poc-author", Input).value,
                engagement_id=self._active_engagement_id(),
                finding_id=self.query_one("#poc-finding", Input).value.strip() or None,
                cve_ids=[
                    item.strip() for item in self.query_one("#poc-cves", Input).value.split(",")
                    if item.strip()
                ],
                cwe_ids=[
                    item.strip() for item in self.query_one("#poc-cwes", Input).value.split(",")
                    if item.strip()
                ],
                source_reference=source_reference,
            )
            self.selected_poc_id = record.poc_id
            self.selected_poc_revision_number = record.current_revision
            self._refresh_pocs()
            self._preview_poc_context()
            self._set_notice(f"{self._tr('PoC created')}: {record.poc_id}")
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC creation failed')}: {exc}")

    def _save_poc_revision(self) -> None:
        if self.selected_poc_id is None:
            self._set_notice(self._tr("Select a PoC before saving a revision."))
            return
        try:
            source_reference: dict[str, object] = {}
            contract_text = self.query_one(
                "#poc-validation-contract", TextArea
            ).text.strip()
            if contract_text:
                validation_contract = json.loads(contract_text)
                if not isinstance(validation_contract, dict):
                    raise ValueError("Validation contract JSON must contain an object.")
                if (
                    isinstance(validation_contract.get("validation_contract"), dict)
                    and validation_contract.get("generator")
                ):
                    source_reference.update(validation_contract)
                else:
                    source_reference["validation_contract"] = validation_contract
            revision = self.poc_revision_adder(
                self.selected_poc_id,
                self.query_one("#poc-source", TextArea).text,
                author=self.query_one("#poc-author", Input).value,
                rationale="Operator-authored TUI revision",
                source_reference=source_reference,
            )
            self.selected_poc_revision_number = revision.revision_number
            validation = self.poc_validator(
                self.selected_poc_id, revision_number=revision.revision_number
            )
            rendered = [
                f"{validation.status.upper()} · revision {validation.revision_number}",
                f"SHA-256: {validation.source_sha256}",
            ]
            rendered.extend(
                f"{check.status.upper()} · {check.check_id}: {check.summary}"
                for check in validation.checks
            )
            self.query_one("#poc-validation-result", Static).update("\n".join(rendered))
            self._refresh_pocs()
            self._set_notice(
                f"{self._tr('PoC revision saved')}: {revision.revision_number} · "
                f"{revision.source_sha256[:16]} · "
                f"{self._tr('Static validation')}: {validation.status.upper()}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC revision failed')}: {exc}")

    def _validate_selected_poc(self) -> None:
        if self.selected_poc_id is None:
            self._set_notice(self._tr("Select a PoC before validation."))
            return
        try:
            result = self.poc_validator(
                self.selected_poc_id, revision_number=self.selected_poc_revision_number
            )
            rendered = [
                f"{result.status.upper()} · revision {result.revision_number}",
                f"SHA-256: {result.source_sha256}",
            ]
            rendered.extend(
                f"{check.status.upper()} · {check.check_id}: {check.summary}"
                + (f" ({', '.join(check.details)})" if check.details else "")
                for check in result.checks
            )
            self.query_one("#poc-validation-result", Static).update("\n".join(rendered))
            self._set_notice(self._tr("PoC validation recorded; source was not executed."))
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC validation failed')}: {exc}")

    def _refresh_poc_execution_history(self, poc_id: str) -> None:
        try:
            attempts = self.poc_execution_attempt_loader(poc_id)
            table = self.query_one("#poc-execution-table", DataTable)
            table.clear()
            rendered: list[str] = []
            for attempt in attempts:
                linked_task_id = getattr(attempt, "task_id", None)
                task_label = linked_task_id[:12] if linked_task_id else "standalone"
                table.add_row(
                    str(attempt.status), str(attempt.revision_number),
                    str(attempt.created_at), str(attempt.attempt_id)[:12],
                    key=str(attempt.attempt_id),
                )
                rendered.append(
                    f"{attempt.status.upper()} · {attempt.attempt_id} · "
                    f"revision {attempt.revision_number} · {attempt.created_at} · "
                    f"Task {task_label}"
                )
                for event in self.poc_execution_events_loader(attempt.attempt_id):
                    rendered.append(
                        f"  {event.get('created_at', '')} · {event.get('event_type', 'event')} "
                        f"· {event.get('from_status') or '—'} → {event.get('to_status') or '—'}"
                    )
            self.query_one("#poc-execution-history", Static).update(
                "\n".join(rendered) if rendered else self._tr("No execution attempts recorded.")
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self.query_one("#poc-execution-history", Static).update(
                f"{self._tr('Execution history unavailable')}: {exc}"
            )

    def _select_poc_execution_attempt(self, attempt_id: str) -> None:
        self.selected_poc_execution_attempt_id = attempt_id
        try:
            events = self.poc_execution_events_loader(attempt_id)
            rendered = [
                f"{event.get('created_at', '')} · {event.get('event_type', 'event')} "
                f"· {event.get('from_status') or '—'} → {event.get('to_status') or '—'}"
                for event in events
            ]
            self.query_one("#poc-execution-history", Static).update(
                "\n".join(rendered) if rendered else self._tr("No execution events recorded.")
            )
            attempts = (
                self.poc_execution_attempt_loader(self.selected_poc_id)
                if self.selected_poc_id else []
            )
            selected = next(
                (item for item in attempts if item.attempt_id == attempt_id), None
            )
            result = getattr(selected, "result", None) if selected is not None else None
            process = result.get("process") if isinstance(result, dict) else None
            if isinstance(process, dict):
                self.query_one("#poc-execution-output", Static).update(
                    f"Runtime: {' '.join(process.get('runtime_argv') or [])}\n"
                    f"Exit code: {process.get('exit_code')}\n"
                    f"Error: {process.get('error') or '—'}\n"
                    f"STDOUT:\n{process.get('stdout', process.get('stdout_excerpt')) or ''}\n"
                    f"STDERR:\n{process.get('stderr', process.get('stderr_excerpt')) or ''}"
                )
            else:
                self.query_one("#poc-execution-output", Static).update(
                    self._tr("No captured process output for this attempt.")
                )
            self._set_notice(f"{self._tr('Selected execution attempt')}: {attempt_id}")
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Execution attempt could not be loaded')}: {exc}")

    def _start_selected_poc_execution(self) -> None:
        if self.selected_poc_id is None:
            self._set_notice(self._tr("Select a PoC before starting an execution attempt."))
            return
        if not self.query_one("#poc-risk-ack", Checkbox).value:
            self._set_notice(self._tr("Explicit risk acknowledgement is required."))
            return
        reason = self.query_one("#poc-risk-reason", Input).value.strip()
        if not reason:
            self._set_notice(self._tr("Enter the reason for approving this execution."))
            return
        try:
            attempt = self.poc_execution_starter(
                self.selected_poc_id,
                actor="operator",
                idempotency_key=str(uuid4()),
                risk_acknowledged=True,
                acknowledgement_reason=reason,
                revision_number=self.selected_poc_revision_number,
            )
            self.selected_poc_execution_attempt_id = attempt.attempt_id
            self._refresh_poc_execution_history(self.selected_poc_id)
            linked_task_id = getattr(attempt, "task_id", None)
            task_label = linked_task_id[:12] if linked_task_id else self._tr("standalone")
            self._set_notice(
                f"{self._tr('Acknowledged attempt created; source was not executed')}: "
                f"{attempt.attempt_id} · Task {task_label}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC execution start failed')}: {exc}")

    def _run_selected_poc_revision(self) -> None:
        if self.selected_poc_id is None:
            self._set_notice(self._tr("Select a PoC before starting an execution attempt."))
            return
        if not self.query_one("#poc-risk-ack", Checkbox).value:
            self._set_notice(self._tr("Explicit risk acknowledgement is required."))
            return
        reason = self.query_one("#poc-risk-reason", Input).value.strip()
        if not reason:
            self._set_notice(self._tr("Enter the reason for approving this execution."))
            return
        import shlex

        from vre.poc_runtime import (
            classify_poc_process_result,
            execute_poc_source,
            resolve_poc_runtime,
        )

        record = self.poc_getter(self.selected_poc_id)
        if record is None:
            self._set_notice(self._tr("PoC not found."))
            return
        revision_number = self.selected_poc_revision_number or record.current_revision
        revision = self.poc_revision_getter(self.selected_poc_id, revision_number)
        if revision is None:
            self._set_notice(self._tr("PoC revision not found."))
            return
        runtime = self.query_one("#poc-runtime-command", Input).value.strip() or None
        raw_arguments = self.query_one("#poc-runtime-arguments", Input).value.strip()
        try:
            arguments = shlex.split(raw_arguments) if raw_arguments else []
            raw_timeout = self.query_one("#poc-runtime-timeout", Input).value.strip()
            timeout = float(raw_timeout) if raw_timeout else None
            if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
                raise ValueError("Timeout must be finite and positive.")
            cwd = self.query_one("#poc-runtime-cwd", Input).value.strip() or None
            resolve_poc_runtime(record.language, runtime or record.runtime)
            execution_mode = str(self.query_one("#poc-execution-mode", Select).value)
            if execution_mode == "worker_queued":
                attempt = self.poc_execution_starter(
                    self.selected_poc_id,
                    actor="operator",
                    idempotency_key=str(uuid4()),
                    risk_acknowledged=True,
                    acknowledgement_reason=reason,
                    revision_number=revision_number,
                    execution_mode="worker_queued",
                    runtime_command=runtime,
                    arguments=arguments,
                    working_directory=cwd,
                    timeout_seconds=timeout,
                )
                if not getattr(attempt, "task_id", None):
                    raise ValueError("Worker-queued execution did not create a Task.")
                self.selected_poc_execution_attempt_id = attempt.attempt_id
                self._refresh_poc_execution_history(self.selected_poc_id)
                self._set_notice(
                    f"{self._tr('PoC execution queued')}: Task {attempt.task_id} · "
                    f"attempt {attempt.attempt_id}"
                )
                return
            attempt = self.poc_execution_starter(
                self.selected_poc_id,
                actor="operator",
                idempotency_key=str(uuid4()),
                risk_acknowledged=True,
                acknowledgement_reason=reason,
                revision_number=revision_number,
            )
            result = execute_poc_source(
                source_code=revision.source_code,
                language=record.language,
                runtime_command=runtime or record.runtime,
                arguments=arguments,
                cwd=cwd,
                timeout_seconds=timeout,
                filename_stem=record.poc_id,
            )
            outcome, _ = classify_poc_process_result(result)
            summary = (
                f"Runtime: {' '.join(result['runtime_argv'])}; "
                f"performed: {result['performed']}; exit code: {result['exit_code']}; "
                f"error: {result['error'] or '—'}"
            )
            finalized = self.poc_execution_recorder(
                attempt.attempt_id,
                outcome=outcome,
                summary=summary,
                actor="operator",
                process_result=result,
            )
            self.selected_poc_execution_attempt_id = attempt.attempt_id
            self.query_one("#poc-execution-summary", Input).value = summary[:1000]
            self.query_one("#poc-execution-outcome", Select).value = outcome
            self.query_one("#poc-execution-output", Static).update(
                f"Runtime: {' '.join(result['runtime_argv'])}\n"
                f"Exit code: {result['exit_code']}\n"
                f"Error: {result['error'] or '—'}\n"
                f"STDOUT:\n{result['stdout']}\nSTDERR:\n{result['stderr']}"
            )
            self._refresh_poc_execution_history(self.selected_poc_id)
            self._set_notice(
                f"{self._tr('PoC execution completed')}: {finalized.status} · "
                f"exit {result['exit_code']}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC execution start failed')}: {exc}")

    def _record_selected_poc_execution_result(self) -> None:
        attempt_id = self.selected_poc_execution_attempt_id
        if not attempt_id:
            self._set_notice(self._tr("Start or select an execution attempt first."))
            return
        summary = self.query_one("#poc-execution-summary", Input).value.strip()
        if not summary:
            self._set_notice(self._tr("Enter an execution result summary."))
            return
        evidence_ids = [
            item.strip()
            for item in self.query_one("#poc-execution-evidence", Input).value.split(",")
            if item.strip()
        ]
        try:
            attempt = self.poc_execution_recorder(
                attempt_id,
                outcome=self.query_one("#poc-execution-outcome", Select).value,
                summary=summary,
                actor="operator",
                evidence_record_ids=evidence_ids,
            )
            self._refresh_poc_execution_history(self.selected_poc_id or attempt.poc_id)
            self._set_notice(
                f"{self._tr('Operator-reported result recorded')}: {attempt.status}"
            )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('PoC execution result failed')}: {exc}")

    def _refresh_findings(self) -> None:
        table = self.query_one("#finding-table", DataTable)
        table.clear()
        self.query_one("#finding-events-table", DataTable).clear()
        self.query_one("#finding-update", Button).disabled = True
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self.query_one("#finding-details", Static).update(self._tr("No active Engagement"))
            return
        for record in self.finding_loader(engagement_id):
            finding = record.finding
            table.add_row(
                self._tr(str(finding.severity or "unknown")), finding.title, finding.host or "—",
                self._tr(str(record.status)), str(record.occurrence_count),
                key=str(record.finding_id),
            )
        if self.selected_finding_id:
            self._select_finding(self.selected_finding_id)

    def _select_finding(self, finding_id: str) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        record = next((item for item in self.finding_loader(engagement_id)
                       if str(item.finding_id) == finding_id), None)
        if record is None:
            self.selected_finding_id = None
            return
        self.selected_finding_id = finding_id
        finding = record.finding
        self.query_one("#finding-details", Static).update(
            f"{finding.title}\n{finding.description or '—'}\n"
            f"{finding.host or '—'}:{finding.port or '—'} · {finding.source}\n"
            f"CVEs: {', '.join(finding.cve_ids) or '—'} · CWEs: {', '.join(finding.cwe_ids) or '—'}"
        )
        self.query_one("#finding-status", Select).value = str(record.status)
        self.query_one("#finding-update", Button).disabled = False
        events_table = self.query_one("#finding-events-table", DataTable)
        events_table.clear()
        for event in self.finding_events_loader(engagement_id, finding_id):
            events_table.add_row(
                str(event.from_status or "—"), str(event.to_status), event.actor,
                event.note or "—", str(event.created_at), key=str(event.event_id),
            )

    def _update_selected_finding(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None or self.selected_finding_id is None:
            return
        try:
            self.finding_status_updater(
                engagement_id, self.selected_finding_id,
                str(self.query_one("#finding-status", Select).value),
                actor="operator", note=self.query_one("#finding-note", Input).value.strip() or None,
            )
        except (ValueError, OSError) as exc:
            self._set_notice(f"Finding could not be updated: {exc}")
            return
        self._refresh_findings()
        self._select_finding(self.selected_finding_id)
        self._set_notice("Finding updated")

    def _refresh_recommendations(self) -> None:
        table = self.query_one("#recommendation-table", DataTable)
        table.clear()
        self.query_one("#recommendation-update", Button).disabled = True
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self.query_one("#recommendation-details",
                Static).update(self._tr("No active Engagement"))
            return
        for record in self.recommendation_loader(engagement_id):
            recommendation = record.recommendation
            table.add_row(
                recommendation.priority, recommendation.objective[:100],
                recommendation.target, recommendation.tool, self._tr(recommendation.status),
                str(record.last_seen), key=str(record.recommendation_id),
            )
        if self.selected_recommendation_id:
            self._select_recommendation(self.selected_recommendation_id)

    def _select_recommendation(self, recommendation_id: str) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            return
        record = next((item for item in self.recommendation_loader(engagement_id)
                       if str(item.recommendation_id) == recommendation_id), None)
        if record is None:
            self.selected_recommendation_id = None
            return
        self.selected_recommendation_id = recommendation_id
        recommendation = record.recommendation
        integration_level = self._tr(
            recommendation.tool_integration_level or "integration maturity unknown"
        )
        self.query_one("#recommendation-details", Static).update(
            f"{recommendation.objective}\n"
            f"{self._tr('Priority')}: {self._tr(recommendation.priority)} · "
            f"{self._tr('Target')}: {recommendation.target}\n"
            f"{self._tr('Reason')}: {recommendation.reason}\n"
            f"{self._tr('Tool')}: {recommendation.tool} "
            f"({integration_level})\n"
            f"{self._tr('Tool selection')}: {recommendation.tool_selection_reason or '—'}\n"
            f"{self._tr('Constraints')}: {', '.join(recommendation.tool_constraints) or '—'}\n"
            f"{self._tr('Missing data')}: {', '.join(recommendation.missing_data) or '—'}\n"
            f"{self._tr('Expected evidence')}: {recommendation.expected_evidence}\n"
            f"{self._tr('Next action')}: {recommendation.next_action}"
        )
        self.query_one("#recommendation-status", Select).value = recommendation.status
        self.query_one("#recommendation-update", Button).disabled = False

    def _update_selected_recommendation(self) -> None:
        engagement_id = self._require_active_engagement()
        if engagement_id is None or self.selected_recommendation_id is None:
            return
        try:
            self.recommendation_status_updater(
                self.selected_recommendation_id,
                str(self.query_one("#recommendation-status", Select).value),
                engagement_id,
            )
        except (ValueError, OSError) as exc:
            self._set_notice(f"Recommendation could not be updated: {exc}")
            return
        self._refresh_recommendations()
        self._select_recommendation(self.selected_recommendation_id)
        self._set_notice("Recommendation updated")

def run_textual_workspace() -> None:
    """Launch the native Textual Operator Workspace."""
    OperatorWorkspaceApp().run()
