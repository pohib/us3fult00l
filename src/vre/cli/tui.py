"""Textual-based interactive Operator Workspace.

The legacy prompt workspace remains available during the staged migration, but
bare `aptt` launches this native terminal application.
"""

import importlib
import json
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from textual.app import App, ComposeResult, ScreenStackError
from textual.containers import Horizontal, Vertical
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    Select,
    Static,
    TextArea,
)

from vre.core.exceptions import ScanParseError

_RU = {
    "Assessment workflow": "Процесс тестирования",
    "1 · Projects": "1 · Проекты", "2 · Campaigns": "2 · Кампании",
    "3 · Core Planner": "3 · Планировщик", "4 · Tasks": "4 · Задачи",
    (
        "1. Select or create a Project.  2. Create an Engagement (campaign). "
        "3. Choose its starting lifecycle phase and operating profile. "
        "4. Configure Scope and evidence. 5. Open Core Planner, choose an operation "
        "and phase, inspect prerequisites, then preview and save the plan. "
        "6. Hand off a ready plan to Tasks. 7. Start/approve the Task in Task Manager "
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
    "Lease expires": "Аренда до",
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
    "Settings": "Настройки", "Container & Kubernetes": "Контейнеры и Kubernetes",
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
    "Priority": "Приоритет", "Reason": "Причина", "Tool": "Инструмент",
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
    "Saved plan history": "История сохранённых планов",
    "Refresh history": "Обновить историю", "Task handoff": "Передача в менеджер задач",
    "Create Task from ready plan": "Создать задачу из готового плана",
    "Task target": "Цель задачи", "Created by": "Кем создано",
    "Approval required": "Требуется подтверждение",
    "No additional approval": "Без дополнительного подтверждения",
    "Third-party unknown": "Сторонняя цель: неизвестно",
    "Third-party: yes": "Сторонняя цель: да", "Third-party: no": "Сторонняя цель: нет",
    "Type HANDOFF to create a Task (not execute it)": (
        "Введите HANDOFF для создания задачи (без запуска)"
    ),
    "Select a saved plan": "Выберите сохранённый план",
    "Select an active Engagement and saved plan.": (
        "Выберите активную кампанию и сохранённый план."
    ),
    "Task target, tool and actor are required.": (
        "Укажите цель задачи, инструмент и оператора."
    ),
    "Type HANDOFF exactly; no Task was created.": (
        "Введите HANDOFF точно; задача не создана."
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
    "Type REVIEW to append an immutable review": (
        "Введите REVIEW для добавления неизменяемой записи проверки"
    ),
    "Record artifact review": "Записать результат проверки",
    "Select a saved plan and verified artifact first.": (
        "Сначала выберите сохранённый план и проверенный артефакт."
    ),
    "Reviewer and rationale are required.": "Укажите проверяющего и обоснование.",
    "Type REVIEW exactly; no review was recorded.": (
        "Введите REVIEW точно; запись не создана."
    ),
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
    "Target IP address": "IP-адрес цели", "Operator": "Оператор",
    "Type CREATE to submit through Scope/impact preflight": (
        "Введите CREATE для проверки через Scope и профиль воздействия"
    ),
    "Create Nmap Task": "Создать задачу Nmap",
    "Select the Nmap capability first.": "Сначала выберите возможность Nmap.",
    "Target IP and operator are required.": "Укажите IP-адрес цели и оператора.",
    "Type CREATE exactly; no Task was created.": (
        "Введите CREATE точно; задача не создана."
    ),
    "Nmap Task created": "Задача Nmap создана",
    "Nmap Task blocked by Scope or impact policy": (
        "Задача Nmap заблокирована политикой Scope или воздействия"
    ),
    "Nmap Task could not be created": "Не удалось создать задачу Nmap",
    "ready_for_analysis": "Готова к анализу",
    "needs_prerequisites": "Не хватает предпосылок",
    "incompatible_entry_point": "Несовместимая начальная точка",
    "profile_incompatible": "Несовместимый профиль тестирования",
    "impact_profile_blocked": "Заблокировано профилем воздействия",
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
    "available": "доступен", "not available": "недоступен",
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
    "Navigation: arrows and Enter activate controls; Tab moves focus; Escape closes "
    "an open selector. Shortcuts: D dashboard · P projects · E engagements · "
    "K container/Kubernetes · S settings · O planner · T tools · R reports · "
    "L timeline · B knowledge base · A adapters · X diagnostics · H help · Q quit. "
    "Press H to open this Help panel.": (
        "Навигация: стрелки и Enter активируют элементы; Tab перемещает фокус; Escape "
        "закрывает раскрытый список. Клавиши: D обзор · P проекты · E кампании · "
        "K контейнеры/Kubernetes · S настройки · O планировщик · T инструменты · "
        "R отчёты · L хронология · B база знаний · A адаптеры · X диагностика · "
        "H справка · Q выход."
    ),
    "Not found on PATH": "Не найден в PATH",
    "No execution adapter": "Адаптер запуска не реализован",
    "Assessment stages": "Этапы оценки",
    "Open stage workspace": "Открыть рабочую область этапа",
    "Open selected operation in Core Planner": "Открыть выбранную операцию в планировщике",
    "Choose one of the twelve assessment areas. Entry is independent: start wherever the required context and evidence exist.": (
        "Выберите одну из двенадцати областей оценки. Начинать можно с любого этапа, "
        "если есть необходимые контекст и доказательства."
    ),
    "Stage": "Этап",
    "Status": "Статус",
    "Available operations": "Доступные операции",
    "Select a stage to inspect its workflow, current implementation boundary, and available Core operations.": (
        "Выберите этап, чтобы посмотреть его процесс, текущую степень реализации "
        "и доступные операции Core."
    ),
    "No registered Core operations for this stage yet. The stage remains selectable, but its dedicated workflow is not implemented.": (
        "Для этого этапа пока нет зарегистрированных операций Core. Этап доступен "
        "для выбора, но отдельный рабочий процесс ещё не реализован."
    ),
    "Open the stage's related workspace. Existing capabilities remain subject to the active Engagement and its policies.": (
        "Откройте связанную рабочую область. Доступные функции по-прежнему учитывают "
        "активную кампанию и её политики."
    ),
    "Partially implemented": "Реализовано частично",
    "Not implemented": "Не реализовано",
    "Documented target": "Описано в документации",
    "PoC Engine not implemented": "PoC Engine не реализован",
    "No exploit execution adapter or confirmed Access Context workflow.": (
        "Адаптер эксплуатации и подтверждённый процесс управления контекстом доступа "
        "отсутствуют."
    ),
    "Public PoC references can be researched; authoring, revision history, validation, and repair are not available yet.": (
        "Можно изучать публичные ссылки на PoC; создание, версии, проверка и "
        "исправление пока недоступны."
    ),
    "Use imported evidence and bounded Nmap support; broad autonomous discovery and adapters remain incomplete.": (
        "Используйте импорт доказательств и ограниченный запуск Nmap; полноценная "
        "автоматическая разведка и адаптеры ещё не реализованы."
    ),
    "CVE and selected advisory research are available; complete CWE-first workflows and broad coverage remain incomplete.": (
        "Доступны исследования CVE и отдельных бюллетеней; полноценные CWE-first "
        "процессы и широкий охват ещё не реализованы."
    ),
    "Kubernetes inventory and selected RBAC/audit analysis are available; general session-bound internal reconnaissance is incomplete.": (
        "Доступны импорт Kubernetes и отдельный анализ RBAC/аудита; полноценная "
        "внутренняя разведка с привязкой к сессии ещё не реализована."
    ),
    "Selected Kubernetes RBAC privilege-path analysis is available; host privilege-escalation workflows are incomplete.": (
        "Доступен отдельный анализ путей повышения привилегий Kubernetes RBAC; "
        "процессы для хостов ещё не реализованы."
    ),
    "Asset and evidence views are available, but a dedicated persistence assessment workflow is not implemented.": (
        "Доступны представления активов и доказательств, но отдельный процесс "
        "исследования закрепления не реализован."
    ),
    "Asset and evidence views are available, but session-bound post-exploitation workflows are not implemented.": (
        "Доступны представления активов и доказательств, но процессы постэксплуатации "
        "с привязкой к сессии не реализованы."
    ),
    "Asset and relationship views are available, but validated lateral-movement and pivot workflows are not implemented.": (
        "Доступны представления активов и связей, но проверенные процессы "
        "горизонтального перемещения и pivot не реализованы."
    ),
    "Task history is available; cleanup obligations, restoration execution, and verification are not implemented.": (
        "Доступна история задач; обязательства по очистке, восстановление и проверка "
        "результата не реализованы."
    ),
    "Engagement-linked reports and history are available; complete lifecycle coverage reporting remains in progress.": (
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
    "External Reconnaissance": "Внешняя разведка",
    "Vulnerability Research": "Исследование уязвимостей",
    "PoC Engineering": "Разработка PoC",
    "Initial Access": "Первичный доступ",
    "Internal Reconnaissance": "Внутренняя разведка",
    "Privilege Escalation Research": "Исследование повышения привилегий",
    "Persistence Research": "Исследование закрепления",
    "Post-Exploitation Research": "Исследование после эксплуатации",
    "Lateral Movement & Pivot Research": "Горизонтальное перемещение и pivot",
    "Cleanup & Recovery": "Очистка и восстановление",
    "Reporting": "Отчётность",
    "Establish the Project and Engagement, objectives, assessment profile, operating mode, Scope, impact policy, and starting point.": (
        "Настройте проект и кампанию, цели, профиль оценки, режим работы, Scope, "
        "политику воздействия и начальный этап."
    ),
    "Collect passive and permitted active observations, import scanner results, enumerate services and endpoints, and track coverage gaps.": (
        "Собирайте пассивные и разрешённые активные наблюдения, импортируйте "
        "результаты сканеров, выявляйте сервисы и конечные точки, отслеживайте пробелы покрытия."
    ),
    "Correlate assets, components, versions, CVE/CWE hypotheses, advisories, applicability evidence, and confidence.": (
        "Сопоставляйте активы, компоненты, версии, гипотезы CVE/CWE, бюллетени, "
        "применимость и достоверность."
    ),
    "Discover and review public PoCs, author diagnostic or exploit PoCs, manage revisions, validate, repair, and retain provenance.": (
        "Ищите и анализируйте публичные PoC, создавайте диагностические и "
        "эксплуатационные PoC, управляйте версиями, проверяйте и исправляйте их, "
        "сохраняя происхождение."
    ),
    "Review an access hypothesis, validate prerequisites and policy, select a PoC revision, and record only evidence-backed outcomes.": (
        "Проверяйте гипотезу первичного доступа, предварительные условия и политики, "
        "выбирайте версию PoC и фиксируйте только подтверждённые доказательствами результаты."
    ),
    "Review internal assets, services, identities, network context, Kubernetes inventory, RBAC, and audit evidence.": (
        "Исследуйте внутренние активы, сервисы, учётные записи, сетевой контекст, "
        "инвентаризацию Kubernetes, RBAC и аудит."
    ),
    "Inspect identity and privilege evidence, build candidate paths, and distinguish hypotheses from verified privilege transitions.": (
        "Анализируйте идентичности и привилегии, строьте возможные пути и отделяйте "
        "гипотезы от подтверждённых переходов привилегий."
    ),
    "Assess persistence mechanisms, ownership, changes, defensive controls, and restoration obligations.": (
        "Оценивайте механизмы закрепления, владельцев, изменения, защитные меры "
        "и обязательства по восстановлению."
    ),
    "Assess effective access, reachable resources, and impact with minimal, attributable evidence collection.": (
        "Оценивайте фактический доступ, доступные ресурсы и влияние, собирая "
        "минимальные доказательства с установленным происхождением."
    ),
    "Analyze trust relationships, candidate paths, vantage changes, and independently verified access transitions.": (
        "Анализируйте доверительные отношения, возможные пути, изменение точки "
        "наблюдения и независимо подтверждённые переходы доступа."
    ),
    "Track temporary artifacts, restoration procedures, residual state, and independently verified cleanup results.": (
        "Отслеживайте временные артефакты, процедуры восстановления, остаточные "
        "изменения и независимо проверенные результаты очистки."
    ),
    "Produce engagement-linked reports with findings, evidence lineage, limitations, unassessed areas, and coverage gaps.": (
        "Формируйте отчёты кампании с результатами, происхождением доказательств, "
        "ограничениями, непроверенными областями и пробелами покрытия."
    ),
    "Persistent Project/Engagement setup and policy foundations exist; complete campaign setup coverage is still in progress.": (
        "Реализованы основы проектов, кампаний и политик; полноценная настройка "
        "кампании ещё в разработке."
    ),
    "No Core operation available for this stage": "Для этого этапа пока нет операции Core",
    "Assessment lifecycle": "Жизненный цикл оценки",
    "1 · Assessment stages": "1 · Этапы оценки",

}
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
        "operations": ("source.dependency_review", "source.code_review"),
    },
    {
        "stage_id": "poc_engineering",
        "title": "PoC Engineering",
        "summary": (
            "Discover and review public PoCs, author diagnostic or exploit PoCs, manage "
            "revisions, validate, repair, and retain provenance."
        ),
        "status": "PoC Engine not implemented",
        "note": (
            "Public PoC references can be researched; authoring, revision history, "
            "validation, and repair are not available yet."
        ),
        "workspace": "kb",
        "operations": (),
    },
    {
        "stage_id": "initial_access",
        "title": "Initial Access",
        "summary": (
            "Review an access hypothesis, validate prerequisites and policy, select a "
            "PoC revision, and record only evidence-backed outcomes."
        ),
        "status": "Not implemented",
        "note": "No exploit execution adapter or confirmed Access Context workflow.",
        "workspace": "tasks",
        "operations": (),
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
        "operations": ("kubernetes.rbac_path_review",),
    },
    {
        "stage_id": "persistence_research",
        "title": "Persistence Research",
        "summary": (
            "Assess persistence mechanisms, ownership, changes, defensive controls, "
            "and restoration obligations."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and evidence views are available, but a dedicated persistence "
            "assessment workflow is not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "post_exploitation_research",
        "title": "Post-Exploitation Research",
        "summary": (
            "Assess effective access, reachable resources, and impact with minimal, "
            "attributable evidence collection."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and evidence views are available, but session-bound "
            "post-exploitation workflows are not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "lateral_movement_pivot_research",
        "title": "Lateral Movement & Pivot Research",
        "summary": (
            "Analyze trust relationships, candidate paths, vantage changes, and "
            "independently verified access transitions."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and relationship views are available, but validated lateral-movement "
            "and pivot workflows are not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "cleanup_recovery",
        "title": "Cleanup & Recovery",
        "summary": (
            "Track temporary artifacts, restoration procedures, residual state, and "
            "independently verified cleanup results."
        ),
        "status": "Not implemented",
        "note": (
            "Task history is available; cleanup obligations, restoration execution, "
            "and verification are not implemented."
        ),
        "workspace": "tasks",
        "operations": (),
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
        "operations": (),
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
        color: #E8E3E5;
        text-style: bold;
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

    #dashboard-view, #stages-view, #analyze-view, #projects-view, #engagements-view,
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
    #tools-details, #tasks-intro, #tasks-detail, #tasks-events, #tasks-artifacts,
    #reports-overview, #report-detail, #reports-compare-result,
    #timeline-detail, #kb-article, #kb-sources, #diagnostics-summary,
    #backup-summary, #adapter-detail, #help-content,
    #scope-summary, #asset-details, #finding-details, #recommendation-details,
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
    #tasks-select, #tasks-action, #tasks-actor,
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
        asset_relationship_adder: Callable[..., Any] | None = None,
        relationship_loader: Callable[..., Sequence[Any]] | None = None,
        finding_loader: Callable[[str], Sequence[Any]] | None = None,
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
        operation_evidence_resolver: Callable[..., dict[str, Any]] | None = None,
        operation_reviewed_evidence_loader: Callable[..., dict[str, Any]] | None = None,
        operation_handoff: Callable[..., Any] | None = None,
        operation_task_results_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_review_history_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_artifact_reviewer: Callable[..., Any] | None = None,
        sbom_document_loader: Callable[..., Any] | None = None,
        tool_registry: Any | None = None,
        timeline_loader: Callable[..., Sequence[Any]] | None = None,
        knowledge_base_factory: Callable[[], Any] | None = None,
        backup_creator: Callable[[str, str], Any] | None = None,
        backup_verifier: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__()
        from vre.application.assessment import import_scan_report, import_scan_report_file
        from vre.application.context import WorkspaceContextService
        from vre.application.preferences import WorkspacePreferencesStore
        from vre.core.evidence_resolver import resolve_core_evidence_sources
        from vre.core.operating import StealthStrategy
        from vre.core.operations import build_operation_plan, list_core_operations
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
        from vre.storage import (
            add_asset_observation,
            add_asset_relationship,
            create_engagement,
            create_project,
            get_core_operation_plan,
            get_engagement_findings,
            get_engagement_recommendations,
            get_engagement_report_source,
            get_engagement_sbom_document,
            get_engagement_timeline,
            get_kubernetes_assessment_analysis,
            get_report,
            get_scope_policy,
            get_task,
            import_docker_image_inventory,
            import_docker_inventory,
            import_kubernetes_inventory,
            list_asset_observations,
            list_asset_relationships,
            list_assets,
            list_core_operation_plans,
            list_core_operation_task_results,
            list_core_task_artifact_reviews,
            list_engagement_stealth_strategy_events,
            list_engagements,
            list_finding_events,
            list_kubernetes_assessment_analyses,
            list_projects,
            list_reports,
            list_scope_decisions,
            list_scope_policy_history,
            list_task_artifacts,
            list_task_events,
            list_tasks,
            record_scope_decision,
            resolve_core_task_artifact_evidence,
            review_core_task_artifact,
            save_core_operation_plan,
            save_kubernetes_assessment_analysis,
            save_scope_policy,
            set_engagement_status,
            set_project_status,
            transition_task_record,
            update_engagement,
            update_engagement_stealth_strategy,
            update_finding_status,
            update_project,
            update_recommendation_status,
        )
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
        self.asset_relationship_adder = asset_relationship_adder or add_asset_relationship
        self.relationship_loader = relationship_loader or list_asset_relationships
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
        self.operation_plan_saver = operation_plan_saver or save_core_operation_plan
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
        self.task_loader = list_tasks
        self.task_getter = get_task
        self.task_transition = transition_task_record
        self.task_events_loader = list_task_events
        self.task_artifacts_loader = list_task_artifacts
        self.selected_task_id: str | None = None
        self.pending_operation_plan: dict[str, Any] | None = None
        self.pending_operation_request: dict[str, Any] = {}
        self._configured_operation_id: str | None = None
        self.selected_assessment_stage_id = "external_reconnaissance"
        self.selected_operation_plan_id: str | None = None
        self.selected_tool_id: str | None = None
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
                yield Button(self._tr("Findings"), id="nav-findings")
                yield Button(self._tr("Recommendations"), id="nav-recommendations")
                yield Button(self._tr("Container & Kubernetes"), id="nav-inventory")
                yield Button(self._tr("Core Planner"), id="nav-planner")
                yield Button(self._tr("Tasks"), id="nav-tasks")
                yield Button(self._tr("Tools"), id="nav-tools")
                yield Button(self._tr("Reports & History"), id="nav-reports")
                yield Button(self._tr("Timeline"), id="nav-timeline")
                yield Button(self._tr("Knowledge Base"), id="nav-kb")
                yield Button(self._tr("Adapters"), id="nav-adapters")
                yield Button(self._tr("Diagnostics"), id="nav-diagnostics")
                yield Button(self._tr("Settings"), id="nav-settings")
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
                            "the plan. 6. Hand off a ready plan to Tasks. 7. Start/approve the "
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
                        yield Button(self._tr("2 · Projects"), id="dashboard-projects")
                        yield Button(self._tr("3 · Campaigns"), id="dashboard-engagements")
                        yield Button(self._tr("4 · Core Planner"), id="dashboard-planner")
                        yield Button(self._tr("5 · Tasks"), id="dashboard-tasks")
                with Vertical(id="stages-view", classes="hidden"):
                    yield Label(self._tr("Assessment lifecycle"), id="stages-title",
                        classes="section-title")
                    yield Static(
                        self._tr(
                            "Choose any of the twelve stages. Start where context and evidence permit."
                        ),
                        id="stages-intro", classes="view-intro")
                    yield DataTable(id="assessment-stages-table", cursor_type="row")
                    yield Static(
                        self._tr("Select a stage to inspect its workflow, status, and Core operations."),
                        id="stage-details", classes="view-panel")
                    yield Label(self._tr("Available operations"), id="stage-operation-label",
                        classes="field-label")
                    yield Select([], allow_blank=True,
                        prompt=self._tr("No Core operation available for this stage"),
                        id="stage-operation")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Open stage workspace"), id="stage-open",
                            variant="primary")
                        yield Button(self._tr("Open selected operation in Core Planner"),
                            id="stage-open-planner", disabled=True)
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
                    yield Static(self._tr("Select an asset to inspect its evidence provenance."),
                        id="asset-details")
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
                    yield Label(self._tr("Asset relationships"), id="asset-relationships-title",
                        classes="section-title")
                    yield DataTable(id="asset-relationship-table")
                    yield Button(self._tr("Add asset relationship"), id="asset-relationship-new",
                        variant="primary")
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
                    yield Label(self._tr("Operation"), id="planner-operation-label")
                    yield Select(
                        [
                            (self._tr(str(item["title"])), item["operation_id"])
                            for item in self.operation_loader()
                        ],
                        allow_blank=False,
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
                        yield Button(self._tr("Save plan"), id="planner-save",
                            variant="success", disabled=True)
                        yield Button(self._tr("Refresh history"), id="planner-history-refresh")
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
                            value="true", allow_blank=False, id="planner-approval",
                        )
                        yield Select(
                            [(self._tr("Third-party unknown"), "unknown"),
                             (self._tr("Third-party: yes"), "true"),
                             (self._tr("Third-party: no"), "false")],
                            value="unknown", allow_blank=False, id="planner-third-party",
                        )
                    yield Input(
                        placeholder=self._tr(
                            "Type HANDOFF to create a Task (not execute it)"
                        ),
                        id="planner-handoff-confirm")
                    yield Button(self._tr("Create Task from ready plan"), id="planner-handoff",
                        variant="warning")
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
                    yield Input(placeholder=self._tr("Type REVIEW to append an immutable review"),
                        id="planner-review-confirm")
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
                    yield Static("", id="tasks-result")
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
                    yield DataTable(id="tools-table", cursor_type="row")
                    yield Static(
                        self._tr(
                            "Select a tool to inspect its integration and execution limits."
                        ),
                        id="tools-details")
                    yield Label(self._tr("Prepare supported Nmap task"), id="tools-nmap-form-title",
                        classes="section-title")
                    yield Input(placeholder=self._tr("Target IP address"), id="tools-target")
                    yield Input(
                        value="operator", placeholder=self._tr("Operator"), id="tools-actor"
                    )
                    yield Select(
                        [(self._tr("Third-party unknown"), "unknown"),
                         (self._tr("Third-party: yes"), "true"),
                         (self._tr("Third-party: no"), "false")],
                        value="unknown", allow_blank=False, id="tools-third-party",
                    )
                    yield Input(
                        placeholder=self._tr(
                            "Type CREATE to submit through Scope/impact preflight"
                        ),
                        id="tools-create-confirm")
                    yield Button(self._tr("Create Nmap Task"), id="tools-nmap-prepare",
                        variant="warning", disabled=True)

                with Vertical(id="settings-view", classes="hidden"):
                    yield Label(self._tr("Settings"), id="settings-title", classes="section-title")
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
                with Vertical(id="timeline-view", classes="hidden"):
                    yield Label(self._tr("Engagement Timeline"), id="timeline-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(value="200", id="timeline-limit",
                            placeholder=self._tr("Event limit (1–500)"))
                        yield Button(self._tr("Refresh timeline"), id="timeline-refresh",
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
        self.query_one("#asset-relationship-table", DataTable).add_columns(
            "From", "Relationship", "To", "Source", "Confidence"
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

    def _restore_context(self) -> None:
        try:
            restored = self.context_service.restore()
        except (OSError, ValueError) as exc:
            self._set_notice(f"Could not restore workspace context: {exc}")
            return
        self.active_project = restored.project
        self.active_engagement = restored.engagement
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
        if event.data_table.id == "project-table":
            self._select_project(str(event.row_key.value))
        elif event.data_table.id == "engagement-table":
            self._select_engagement(str(event.row_key.value))
        elif event.data_table.id == "asset-table":
            self._select_asset(str(event.row_key.value))
        elif event.data_table.id == "evidence-report-table":
            self._select_evidence_report(int(event.row_key.value))
        elif event.data_table.id == "finding-table":
            self._select_finding(str(event.row_key.value))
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
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = None
        self._update_context_label()
        self._render_project_details(selected.project)
        self._refresh_dashboard()
        self._refresh_engagements()
        self._set_notice(f"{self._tr('Selected project')}: {selected.project.name}")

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
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = str(selected.engagement.engagement_id)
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
            self._tr("Stage"), self._tr("Status"), self._tr("Available operations")
        )
        operations = {str(item["operation_id"]): item for item in self.operation_loader()}
        for index, stage in enumerate(_ASSESSMENT_STAGES, start=1):
            available = [
                operations[operation_id]["title"]
                for operation_id in stage["operations"]
                if operation_id in operations
            ]
            table.add_row(
                f"{index:02d} · {self._tr(stage['title'])}",
                self._tr(stage["status"]),
                ", ".join(self._tr(str(title)) for title in available)
                if available else "—",
                key=stage["stage_id"],
            )
        if not any(item["stage_id"] == self.selected_assessment_stage_id
                   for item in _ASSESSMENT_STAGES):
            self.selected_assessment_stage_id = "external_reconnaissance"
        self._render_assessment_stage()

    def _select_assessment_stage(self, stage_id: str) -> None:
        if not any(item["stage_id"] == stage_id for item in _ASSESSMENT_STAGES):
            return
        self.selected_assessment_stage_id = stage_id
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
        operation_index = {
            str(item["operation_id"]): item for item in self.operation_loader()
        }
        available = [
            operation_index[operation_id]
            for operation_id in stage["operations"]
            if operation_id in operation_index
        ]
        detail = (
            f"{self._tr(stage['title'])}\n"
            f"{self._tr(stage['summary'])}\n\n"
            f"{self._tr('Status')}: {self._tr(stage['status'])}\n"
            f"{self._tr(stage['note'])}"
        )
        if available:
            detail += "\n\n" + self._tr("Available operations") + ":\n" + "\n".join(
                f"• {self._tr(str(item['title']))} — {item['operation_id']}"
                for item in available
            )
        else:
            detail += "\n\n" + self._tr(
                "No Core operation is registered for this stage yet; its dedicated workflow is not implemented."
            )
        self.query_one("#stage-details", Static).update(detail)
        self._set_select_options_preserving_value(
            self.query_one("#stage-operation", Select),
            [
                (self._tr(str(item["title"])), str(item["operation_id"]))
                for item in available
            ],
        )
        self.query_one("#stage-open-planner", Button).disabled = not available

    def _open_selected_stage_workspace(self) -> None:
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        view = str(stage["workspace"])
        if view in {"findings", "tasks", "inventory", "assets", "reports"}:
            if self._active_engagement_id() is None:
                self._set_notice(self._tr(
                    "Select an active Engagement before opening this stage workspace."
                ))
                self.action_show_engagements()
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
        if self._active_engagement_id() is None:
            self._set_notice(self._tr(
                "Select an active Engagement before planning this stage."
            ))
            self.action_show_engagements()
            return
        self.query_one("#planner-operation", Select).value = str(operation_id)
        self._configure_planner_operation()
        self.action_show_planner()

    def _refresh_planner_operation_options(self) -> None:
        operations = self.operation_loader()
        self._set_select_options_preserving_value(
            self.query_one("#planner-operation", Select),
            [(self._tr(str(item["title"])), str(item["operation_id"])) for item in operations],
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
                for parser in ("zap_xml", "burp_xml", "nuclei_json", "nuclei_text")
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
        entry_points = list(operation["entry_points"]) if operation else []
        entry_select = self.query_one("#planner-entry-point", Select)
        self._set_select_options_preserving_value(
            entry_select,
            [(self._tr(str(value)), str(value)) for value in entry_points],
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
            self.query_one("#planner-preview-details", Static).update(
                self._tr("Complete the required inputs, then preview the plan.")
            )

    def _refresh_planner(self) -> None:
        if self._require_active_engagement() is None:
            self._refresh_planner_evidence_sources()
            self.query_one("#planner-history-table", DataTable).clear()
            self.query_one("#planner-plan-select", Select).set_options([])
            self.query_one("#planner-preview-details", Static).update(
                self._tr("Select an active Engagement before planning.")
            )
            return
        self._refresh_planner_operation_options()
        self._refresh_planner_tool_options()
        self._refresh_planner_history()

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
            self.query_one("#planner-preview-details", Static).update("\n".join(lines))
            self.query_one("#planner-save", Button).disabled = False
            if save:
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
            domain_target = {
                "network": "target", "web_api": "base_url", "source": "source_ref",
                "kubernetes": "cluster_id",
            }.get(str(operation["domain"]), "")
            default_target = str(inputs.get(domain_target, "")) if domain_target else ""
            self.query_one("#planner-target", Input).value = default_target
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
                for artifact in result.get("artifacts", []):
                    artifacts.append(artifact)
                    result_lines.append(
                        f"  {self._tr('Artifact')}: {artifact['name']} · "
                        f"{self._tr('SHA-256 verified')} · "
                        f"{self._tr('semantic review required')}"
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
                f"{item.get('actor')} · {item.get('rationale')}"
                for item in reviews
            )
        self.query_one("#planner-review-history", Static).update(rendered)

    def _handoff_operation_plan(self) -> None:
        from uuid import uuid4

        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        plan_id = self.query_one("#planner-plan-select", Select).value
        if engagement is None or plan_id is Select.NULL:
            self._set_notice(self._tr("Select an active Engagement and saved plan."))
            return
        if self.query_one("#planner-handoff-confirm", Input).value.strip() != "HANDOFF":
            self._set_notice(self._tr("Type HANDOFF exactly; no Task was created."))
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
            result = self.operation_handoff(
                engagement_id=engagement_id,
                engagement=engagement,
                stored_plan=stored,
                target=target,
                tool_id=str(tool_id),
                idempotency_key=f"aptt-tui-{uuid4()}",
                created_by=actor,
                approval_required=(
                    self.query_one("#planner-approval", Select).value == "true"
                ),
                third_party={
                    "true": True, "false": False, "unknown": None
                }[str(self.query_one("#planner-third-party", Select).value)],
            )
            self.query_one("#planner-handoff-confirm", Input).value = ""
            self._set_notice(
                f"{self._tr('Task created; execution was not started')}: "
                f"{result['task']['task_id']} · "
                f"{self._tr(str(result['task']['status']))}"
            )
            self._select_operation_plan(str(plan_id))
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('Task handoff failed')}: {exc}")

    def _save_operation_artifact_review(self) -> None:
        engagement_id = self._active_engagement_id()
        plan_id = self.query_one("#planner-plan-select", Select).value
        artifact_id = self.query_one("#planner-artifact-select", Select).value
        decision = self.query_one("#planner-review-decision", Select).value
        actor = self.query_one("#planner-review-actor", Input).value.strip()
        rationale = self.query_one("#planner-review-rationale", Input).value.strip()
        confirmation = self.query_one("#planner-review-confirm", Input).value.strip()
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
        if confirmation != "REVIEW":
            self._set_notice(self._tr("Type REVIEW exactly; no review was recorded."))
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
            self.query_one("#planner-review-confirm", Input).value = ""
            self._set_notice(f"{self._tr('Artifact review recorded')}: {review['review_id']}")
            self._select_operation_plan(str(plan_id))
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
        )
        self.query_one("#tools-nmap-prepare", Button).disabled = (
            tool_id != "nmap" or not bool(item.execution_adapter)
        )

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
        if not target or not actor:
            self._set_notice(self._tr("Target IP and operator are required."))
            return
        if self.query_one("#tools-create-confirm", Input).value.strip() != "CREATE":
            self._set_notice(self._tr("Type CREATE exactly; no Task was created."))
            return
        try:
            from uuid import uuid4

            from vre.core.tasks import TaskStatus
            from vre.storage import create_task
            from vre.tools.nmap import NmapAdapter

            adapter = NmapAdapter()
            normalized_target = adapter.normalize_target(target)
            adapter.build_command(
                target=normalized_target, options={"profile": "quick_tcp"}
            )
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="network_discovery",
                target=normalized_target,
                action=self._scope_action_type.ACTIVE_SCANNING,
                tool_id="nmap",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={"profile": "quick_tcp"},
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            self.query_one("#tools-create-confirm", Input).value = ""
            status = task.status.value
            self._set_notice(
                f"{self._tr('Nmap Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
            if task.status is TaskStatus.BLOCKED:
                self._set_notice(
                    f"{self._tr('Nmap Task blocked by Scope or impact policy')}: "
                    f"{task.task_id} · {status}"
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Nmap Task could not be created')}: {exc}")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "tasks-select" and event.value is not Select.NULL:
            self._show_task_details(str(event.value))
        elif event.select.id == "tasks-status-filter":
            self._refresh_tasks()
        elif event.select.id == "reports-filter":
            self._refresh_reports()
        elif event.select.id == "kb-category":
            self._refresh_kb()
        elif event.select.id == "planner-operation":
            self._configure_planner_operation()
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
            "analyze": "#analyze-view",
            "projects": "#projects-view",
            "engagements": "#engagements-view",
            "settings": "#settings-view",
            "scope": "#scope-view",
            "assets": "#assets-view",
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
\n    def action_show_analyze(self) -> None:
        self._show_view("analyze")
        self.query_one("#analyze-result", Static).update("")

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def action_show_engagements(self) -> None:
        self._show_view("engagements")
        self._refresh_engagements()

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
            "an open selector. Shortcuts: D dashboard · P projects · E engagements · "
            "K container/Kubernetes · S settings · O planner · T tools · R reports · "
            "L timeline · B knowledge base · A adapters · X diagnostics · H help · Q quit. "
            "Press H to open this Help panel."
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
            for item in events:
                table.add_row(
                    str(item.occurred_at), str(item.event_type), str(item.entity_type),
                    str(item.actor), str(item.summary), key=str(item.event_id),
                )
            self.query_one("#timeline-detail", Static).update(
                f"{self._tr('Timeline events')}: {len(events)} · "
                f"{self._tr('Engagement')}: {self.active_engagement.name}"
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
            self.query_one("#tasks-detail", Static).update(
                self._tr("Select an active Engagement to view its Tasks.")
            )
            self.query_one("#tasks-result", Static).update("")
            self.query_one("#tasks-events", Static).update("")
            self.query_one("#tasks-artifacts", Static).update("")
            self.query_one("#tasks-apply", Button).disabled = True
            return
        try:
            from vre.core.tasks import TaskStatus

            tasks = self.task_loader(engagement_id, limit=200)
            counts = {status.value: 0 for status in TaskStatus}
            for task in tasks:
                counts[task.status.value] = counts.get(task.status.value, 0) + 1
            self.query_one("#tasks-overview", Static).update(
                f"{self._tr('Queue overview')} · {len(tasks)}\n"
                + "  ".join(
                    f"{self._tr(status)}: {count}"
                    for status, count in counts.items() if count
                )
            )
            filter_value = self.query_one("#tasks-status-filter", Select).value
            visible_tasks = [
                task for task in tasks
                if filter_value in (Select.NULL, "all")
                or task.status.value == str(filter_value)
            ]
            options = [
                (f"{task.task_type} · {task.target} · "
                 f"{self._tr(task.status.value)} · #{task.attempt}", task.task_id)
                for task in visible_tasks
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
                self.query_one("#tasks-apply", Button).disabled = True
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Could not load Tasks')}: {exc}")

    def _show_task_details(self, task_id: str) -> None:
        task = self.task_getter(task_id)
        if task is None or task.engagement_id != self._active_engagement_id():
            self._set_notice(self._tr("Task is unavailable in the active Engagement."))
            return
        self.selected_task_id = task_id
        status = task.status.value
        action = task.action.value if hasattr(task.action, "value") else task.action
        detail_lines = [
            f"{task.task_type} · {self._tr(status)}",
            f"ID: {task.task_id}",
            f"Target: {task.target}",
            f"Tool: {task.tool_id}",
            f"Action: {action}",
            f"Attempt: {task.attempt}",
            f"Created by: {task.created_by}",
            f"{self._tr('Worker')}: {task.worker_id or '—'}",
            f"{self._tr('Lease expires')}: {task.lease_expires_at or '—'}",
            f"{self._tr('Heartbeat')}: {task.heartbeat_at or '—'}",
        ]
        if task.error:
            detail_lines.append(f"{self._tr('Error')}: {task.error}")
        detail_lines.extend([
            f"{self._tr('Started')}: {task.started_at or '—'}",
            f"{self._tr('Finished')}: {task.finished_at or '—'}",
            f"{self._tr('Updated')}: {task.updated_at}",
            f"{self._tr('Input')}: {task.input}",
        ])
        self.query_one("#tasks-detail", Static).update("\n".join(detail_lines))
        result_text = task.result if task.result is not None else "—"
        self.query_one("#tasks-result", Static).update(
            f"{self._tr('Task result')}\n{result_text}"
        )
        events = self.task_events_loader(task_id, limit=200)
        self.query_one("#tasks-events", Static).update("\n".join(
            f"#{event.event_id} · {event.created_at} · {event.event_type}\n"
            f"{event.from_status or '—'} → {event.to_status} · {event.actor}\n"
            f"{self._tr('Payload')}: {event.payload}"
            for event in events
        ) or self._tr("No task events."))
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
        }.get(task.status, [])
        action_select = self.query_one("#tasks-action", Select)
        self._set_select_options_preserving_value(
            action_select,
            [(self._tr(action.value), action.value) for action in allowed_actions],
        )
        self.query_one("#tasks-apply", Button).disabled = not allowed_actions
        artifacts = self.task_artifacts_loader(task_id)
        self.query_one("#tasks-artifacts", Static).update("\n".join(
            f"{item.get('name') or item.get('artifact_id')} · "
            f"{item.get('media_type') or '—'} · "
            f"{self._tr('Size')}: {item.get('size_bytes', '—')} bytes · "
            f"SHA-256 {item.get('sha256')} · "
            f"{item.get('created_at') or '—'} · {item.get('created_by') or '—'}"
            for item in artifacts
        ) or self._tr("No task artifacts."))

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
            self.task_transition(task_id, TaskAction(str(action_value)), actor=actor)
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
        select: Select, options: Sequence[tuple[str, str]]
    ) -> None:
        """Relabel a selector without silently changing the operator's selection."""
        selected = select.value
        normalized_options = list(options)
        values = {value for _, value in normalized_options}
        select.set_options(normalized_options)
        if selected in values:
            select.value = selected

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
        self.title = self._tr("APTT Operator Workspace")
        self.sub_title = self._tr("Assessment operations")
        labels = {
            "nav-dashboard": "Dashboard", "nav-stages": "Assessment stages",
            "nav-projects": "Projects",
            "nav-engagements": "Engagements", "nav-scope": "Scope",
            "nav-assets": "Assets & Evidence", "nav-findings": "Findings",
            "nav-planner": "Core Planner", "nav-tasks": "Tasks",
            "nav-tools": "Tools", "nav-reports": "Reports & History",
            "nav-settings": "Settings", "nav-recommendations": "Recommendations",
            "nav-inventory": "Container & Kubernetes", "nav-timeline": "Timeline",
            "nav-kb": "Knowledge Base", "nav-adapters": "Adapters",
            "nav-diagnostics": "Diagnostics", "nav-help": "Help & shortcuts",
            "planner-preview": "Preview plan", "planner-save": "Save plan",
            "planner-history-refresh": "Refresh history",
            "planner-handoff": "Create Task from ready plan",
            "planner-review-save": "Record artifact review",
            "tools-search-button": "Search", "tools-nmap-prepare": "Create Nmap Task",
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
            "finding-update": "Update finding",
            "recommendation-update": "Update recommendation",
            "dashboard-stages": "1 · Assessment stages",
            "stage-open": "Open stage workspace",
            "stage-open-planner": "Open selected operation in Core Planner",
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
        self.query_one("#settings-title", Label).update(self._tr("Settings"))
        self.query_one("#reports-title", Label).update(self._tr("Reports & History"))
        self.query_one("#timeline-title", Label).update(self._tr("Engagement Timeline"))
        self.query_one("#kb-title", Label).update(self._tr("Knowledge Base"))
        self.query_one("#adapters-title", Label).update(self._tr("Adapter management"))
        self.query_one("#diagnostics-title", Label).update(self._tr("Diagnostics & Backups"))
        self.query_one("#help-title", Label).update(self._tr("Help & keyboard shortcuts"))
        self.query_one("#planner-title", Label).update(self._tr("Core Planner"))
        self.query_one("#tools-title", Label).update(self._tr("Tools"))
        for widget_id, label in {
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
            "planner-handoff-confirm": "Type HANDOFF to create a Task (not execute it)",
            "planner-review-actor": "Reviewer",
            "planner-review-rationale": "Review rationale",
            "planner-review-confirm": "Type REVIEW to append an immutable review",
            "tools-search": "Search tool, ID, domain, action or platform",
            "tools-target": "Target IP address",
            "tools-actor": "Operator",
            "tools-create-confirm": "Type CREATE to submit through Scope/impact preflight",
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
        self.query_one("#language-label", Label).update(self._tr("Workspace language"))
        self.query_one("#settings-theme-label", Label).update(self._tr("Color theme"))
        self.query_one("#settings-output-label", Label).update(self._tr("Result density"))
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
            "asset-relationship-table": ("From", "Relationship", "To", "Source", "Confidence"),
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
        elif button_id == "nav-stages":
            self.action_show_stages()
        elif button_id == "stage-open":
            self._open_selected_stage_workspace()
        elif button_id == "stage-open-planner":
            self._open_selected_stage_operation()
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
        elif button_id == "tasks-apply":
            self._apply_task_action()
        elif button_id == "planner-preview":
            self._preview_operation_plan()
        elif button_id == "planner-save":
            self._preview_operation_plan(save=True)
        elif button_id == "planner-history-refresh":
            self._refresh_planner_history()
        elif button_id == "planner-handoff":
            self._handoff_operation_plan()
        elif button_id == "planner-review-save":
            self._save_operation_artifact_review()
        elif button_id == "tools-search-button":
            self._refresh_tools_catalog(self.query_one("#tools-search", Input).value)
        elif button_id == "tools-nmap-prepare":
            self._prepare_nmap_tool_task()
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
                "No Scope policy saved. Scoped decisions fail closed "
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

    def _refresh_assets(self) -> None:
        table = self.query_one("#asset-table", DataTable)
        table.clear()
        self.query_one("#asset-evidence-table", DataTable).clear()
        self.query_one("#asset-relationship-table", DataTable).clear()
        self.query_one("#evidence-report-table", DataTable).clear()
        self.query_one("#evidence-report-details", Static).update("")
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self.query_one("#asset-details", Static).update(self._tr("No active Engagement"))
            self._refresh_asset_relationship_options([])
            return
        asset_items = list(self.asset_loader(engagement_id))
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
        if self.selected_asset_id:
            self._select_asset(self.selected_asset_id)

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
            return
        self.selected_asset_id = asset_id
        asset = asset_record["asset"]
        self.query_one("#asset-details", Static).update(
            f"{self._tr(asset.asset_type.replace('_', ' ').title())}: {asset.canonical_value}\n"
            f"{asset.display_name or '—'} · {asset_record['observation_count']} observations"
        )
        for observation in self.observation_loader(asset_id, engagement_id):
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
        if bool(file_value) == bool(pasted.strip()):
            self._set_notice(
                self._tr("Provide exactly one input source: a file path or pasted content.")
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
                source_name = "interactive paste"
            if len(raw_text) > MAX_SCAN_INPUT_CHARS:
                raise ValueError(f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit")
            output_path = self.query_one("#analyze-output-path", Input).value.strip()
            destination = Path(output_path).expanduser() if output_path else None
            if destination is not None and destination.exists():
                raise FileExistsError(destination)
            engagement_id = self._active_engagement_id()
            store = self.query_one("#analyze-store", Select).value == "true"
            report_id, report = self.report_analyzer(
                raw_text,
                input_format=str(self.query_one("#analyze-format", Select).value),
                source_name=source_name,
                engagement_id=engagement_id,
                enrich=self.query_one("#analyze-enrich", Select).value == "true",
                store=store,
            )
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
    OperatorWorkspaceApp().run()_ASSESSMENT_STAGES: tuple[dict[str, Any], ...] = (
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
        "operations": ("source.dependency_review", "source.code_review"),
    },
    {
        "stage_id": "poc_engineering",
        "title": "PoC Engineering",
        "summary": (
            "Discover and review public PoCs, author diagnostic or exploit PoCs, manage "
            "revisions, validate, repair, and retain provenance."
        ),
        "status": "PoC Engine not implemented",
        "note": (
            "Public PoC references can be researched; authoring, revision history, "
            "validation, and repair are not available yet."
        ),
        "workspace": "kb",
        "operations": (),
    },
    {
        "stage_id": "initial_access",
        "title": "Initial Access",
        "summary": (
            "Review an access hypothesis, validate prerequisites and policy, select a "
            "PoC revision, and record only evidence-backed outcomes."
        ),
        "status": "Not implemented",
        "note": "No exploit execution adapter or confirmed Access Context workflow.",
        "workspace": "tasks",
        "operations": (),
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
        "operations": ("kubernetes.rbac_path_review",),
    },
    {
        "stage_id": "persistence_research",
        "title": "Persistence Research",
        "summary": (
            "Assess persistence mechanisms, ownership, changes, defensive controls, "
            "and restoration obligations."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and evidence views are available, but a dedicated persistence "
            "assessment workflow is not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "post_exploitation_research",
        "title": "Post-Exploitation Research",
        "summary": (
            "Assess effective access, reachable resources, and impact with minimal, "
            "attributable evidence collection."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and evidence views are available, but session-bound "
            "post-exploitation workflows are not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "lateral_movement_pivot_research",
        "title": "Lateral Movement & Pivot Research",
        "summary": (
            "Analyze trust relationships, candidate paths, vantage changes, and "
            "independently verified access transitions."
        ),
        "status": "Not implemented",
        "note": (
            "Asset and relationship views are available, but validated lateral-movement "
            "and pivot workflows are not implemented."
        ),
        "workspace": "assets",
        "operations": (),
    },
    {
        "stage_id": "cleanup_recovery",
        "title": "Cleanup & Recovery",
        "summary": (
            "Track temporary artifacts, restoration procedures, residual state, and "
            "independently verified cleanup results."
        ),
        "status": "Not implemented",
        "note": (
            "Task history is available; cleanup obligations, restoration execution, "
            "and verification are not implemented."
        ),
        "workspace": "tasks",
        "operations": (),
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
        "operations": (),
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
        color: #E8E3E5;
        text-style: bold;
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

    #dashboard-view, #stages-view, #analyze-view, #projects-view, #engagements-view,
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
    #tools-details, #tasks-intro, #tasks-detail, #tasks-events, #tasks-artifacts,
    #reports-overview, #report-detail, #reports-compare-result,
    #timeline-detail, #kb-article, #kb-sources, #diagnostics-summary,
    #backup-summary, #adapter-detail, #help-content,
    #scope-summary, #asset-details, #finding-details, #recommendation-details,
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
    #tasks-select, #tasks-action, #tasks-actor,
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
        asset_relationship_adder: Callable[..., Any] | None = None,
        relationship_loader: Callable[..., Sequence[Any]] | None = None,
        finding_loader: Callable[[str], Sequence[Any]] | None = None,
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
        operation_evidence_resolver: Callable[..., dict[str, Any]] | None = None,
        operation_reviewed_evidence_loader: Callable[..., dict[str, Any]] | None = None,
        operation_handoff: Callable[..., Any] | None = None,
        operation_task_results_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_review_history_loader: Callable[..., Sequence[dict[str, Any]]] | None = None,
        operation_artifact_reviewer: Callable[..., Any] | None = None,
        sbom_document_loader: Callable[..., Any] | None = None,
        tool_registry: Any | None = None,
        timeline_loader: Callable[..., Sequence[Any]] | None = None,
        knowledge_base_factory: Callable[[], Any] | None = None,
        backup_creator: Callable[[str, str], Any] | None = None,
        backup_verifier: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__()
        from vre.application.assessment import import_scan_report, import_scan_report_file
        from vre.application.context import WorkspaceContextService
        from vre.application.preferences import WorkspacePreferencesStore
        from vre.core.evidence_resolver import resolve_core_evidence_sources
        from vre.core.operating import StealthStrategy
        from vre.core.operations import build_operation_plan, list_core_operations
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
        from vre.storage import (
            add_asset_observation,
            add_asset_relationship,
            create_engagement,
            create_project,
            get_core_operation_plan,
            get_engagement_findings,
            get_engagement_recommendations,
            get_engagement_report_source,
            get_engagement_sbom_document,
            get_engagement_timeline,
            get_kubernetes_assessment_analysis,
            get_report,
            get_scope_policy,
            get_task,
            import_docker_image_inventory,
            import_docker_inventory,
            import_kubernetes_inventory,
            list_asset_observations,
            list_asset_relationships,
            list_assets,
            list_core_operation_plans,
            list_core_operation_task_results,
            list_core_task_artifact_reviews,
            list_engagement_stealth_strategy_events,
            list_engagements,
            list_finding_events,
            list_kubernetes_assessment_analyses,
            list_projects,
            list_reports,
            list_scope_decisions,
            list_scope_policy_history,
            list_task_artifacts,
            list_task_events,
            list_tasks,
            record_scope_decision,
            resolve_core_task_artifact_evidence,
            review_core_task_artifact,
            save_core_operation_plan,
            save_kubernetes_assessment_analysis,
            save_scope_policy,
            set_engagement_status,
            set_project_status,
            transition_task_record,
            update_engagement,
            update_engagement_stealth_strategy,
            update_finding_status,
            update_project,
            update_recommendation_status,
        )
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
        self.asset_relationship_adder = asset_relationship_adder or add_asset_relationship
        self.relationship_loader = relationship_loader or list_asset_relationships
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
        self.operation_plan_saver = operation_plan_saver or save_core_operation_plan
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
        self.task_loader = list_tasks
        self.task_getter = get_task
        self.task_transition = transition_task_record
        self.task_events_loader = list_task_events
        self.task_artifacts_loader = list_task_artifacts
        self.selected_task_id: str | None = None
        self.pending_operation_plan: dict[str, Any] | None = None
        self.pending_operation_request: dict[str, Any] = {}
        self._configured_operation_id: str | None = None
        self.selected_assessment_stage_id = "external_reconnaissance"
        self.selected_operation_plan_id: str | None = None
        self.selected_tool_id: str | None = None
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
                yield Button(self._tr("Findings"), id="nav-findings")
                yield Button(self._tr("Recommendations"), id="nav-recommendations")
                yield Button(self._tr("Container & Kubernetes"), id="nav-inventory")
                yield Button(self._tr("Core Planner"), id="nav-planner")
                yield Button(self._tr("Tasks"), id="nav-tasks")
                yield Button(self._tr("Tools"), id="nav-tools")
                yield Button(self._tr("Reports & History"), id="nav-reports")
                yield Button(self._tr("Timeline"), id="nav-timeline")
                yield Button(self._tr("Knowledge Base"), id="nav-kb")
                yield Button(self._tr("Adapters"), id="nav-adapters")
                yield Button(self._tr("Diagnostics"), id="nav-diagnostics")
                yield Button(self._tr("Settings"), id="nav-settings")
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
                            "the plan. 6. Hand off a ready plan to Tasks. 7. Start/approve the "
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
                        yield Button(self._tr("2 · Projects"), id="dashboard-projects")
                        yield Button(self._tr("3 · Campaigns"), id="dashboard-engagements")
                        yield Button(self._tr("4 · Core Planner"), id="dashboard-planner")
                        yield Button(self._tr("5 · Tasks"), id="dashboard-tasks")
                with Vertical(id="stages-view", classes="hidden"):
                    yield Label(self._tr("Assessment lifecycle"), id="stages-title",
                        classes="section-title")
                    yield Static(
                        self._tr("Choose one of the twelve assessment areas. Entry is independent: start wherever the required context and evidence exist."),
                        id="stages-intro", classes="view-intro")
                    yield DataTable(id="assessment-stages-table", cursor_type="row")
                    yield Static(self._tr("Select a stage to inspect its workflow, current implementation boundary, and available Core operations."),
                        id="stage-details", classes="view-panel")
                    yield Label(self._tr("Available operations"), id="stage-operation-label",
                        classes="field-label")
                    yield Select([], allow_blank=True,
                        prompt=self._tr("No Core operation available for this stage"),
                        id="stage-operation")
                    with Horizontal(classes="workflow-actions"):
                        yield Button(self._tr("Open stage workspace"), id="stage-open",
                            variant="primary")
                        yield Button(self._tr("Open selected operation in Core Planner"),
                            id="stage-open-planner", disabled=True)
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
                    yield Static(self._tr("Select an asset to inspect its evidence provenance."),
                        id="asset-details")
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
                    yield Label(self._tr("Asset relationships"), id="asset-relationships-title",
                        classes="section-title")
                    yield DataTable(id="asset-relationship-table")
                    yield Button(self._tr("Add asset relationship"), id="asset-relationship-new",
                        variant="primary")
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
                    yield Label(self._tr("Operation"), id="planner-operation-label")
                    yield Select(
                        [
                            (self._tr(str(item["title"])), item["operation_id"])
                            for item in self.operation_loader()
                        ],
                        allow_blank=False,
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
                        yield Button(self._tr("Save plan"), id="planner-save",
                            variant="success", disabled=True)
                        yield Button(self._tr("Refresh history"), id="planner-history-refresh")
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
                            value="true", allow_blank=False, id="planner-approval",
                        )
                        yield Select(
                            [(self._tr("Third-party unknown"), "unknown"),
                             (self._tr("Third-party: yes"), "true"),
                             (self._tr("Third-party: no"), "false")],
                            value="unknown", allow_blank=False, id="planner-third-party",
                        )
                    yield Input(
                        placeholder=self._tr(
                            "Type HANDOFF to create a Task (not execute it)"
                        ),
                        id="planner-handoff-confirm")
                    yield Button(self._tr("Create Task from ready plan"), id="planner-handoff",
                        variant="warning")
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
                    yield Input(placeholder=self._tr("Type REVIEW to append an immutable review"),
                        id="planner-review-confirm")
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
                    yield Static("", id="tasks-result")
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
                    yield DataTable(id="tools-table", cursor_type="row")
                    yield Static(
                        self._tr(
                            "Select a tool to inspect its integration and execution limits."
                        ),
                        id="tools-details")
                    yield Label(self._tr("Prepare supported Nmap task"), id="tools-nmap-form-title",
                        classes="section-title")
                    yield Input(placeholder=self._tr("Target IP address"), id="tools-target")
                    yield Input(
                        value="operator", placeholder=self._tr("Operator"), id="tools-actor"
                    )
                    yield Select(
                        [(self._tr("Third-party unknown"), "unknown"),
                         (self._tr("Third-party: yes"), "true"),
                         (self._tr("Third-party: no"), "false")],
                        value="unknown", allow_blank=False, id="tools-third-party",
                    )
                    yield Input(
                        placeholder=self._tr(
                            "Type CREATE to submit through Scope/impact preflight"
                        ),
                        id="tools-create-confirm")
                    yield Button(self._tr("Create Nmap Task"), id="tools-nmap-prepare",
                        variant="warning", disabled=True)

                with Vertical(id="settings-view", classes="hidden"):
                    yield Label(self._tr("Settings"), id="settings-title", classes="section-title")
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
                with Vertical(id="timeline-view", classes="hidden"):
                    yield Label(self._tr("Engagement Timeline"), id="timeline-title",
                        classes="section-title")
                    with Horizontal():
                        yield Input(value="200", id="timeline-limit",
                            placeholder=self._tr("Event limit (1–500)"))
                        yield Button(self._tr("Refresh timeline"), id="timeline-refresh",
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
        self.query_one("#asset-relationship-table", DataTable).add_columns(
            "From", "Relationship", "To", "Source", "Confidence"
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

    def _restore_context(self) -> None:
        try:
            restored = self.context_service.restore()
        except (OSError, ValueError) as exc:
            self._set_notice(f"Could not restore workspace context: {exc}")
            return
        self.active_project = restored.project
        self.active_engagement = restored.engagement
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
        if event.data_table.id == "project-table":
            self._select_project(str(event.row_key.value))
        elif event.data_table.id == "engagement-table":
            self._select_engagement(str(event.row_key.value))
        elif event.data_table.id == "asset-table":
            self._select_asset(str(event.row_key.value))
        elif event.data_table.id == "evidence-report-table":
            self._select_evidence_report(int(event.row_key.value))
        elif event.data_table.id == "finding-table":
            self._select_finding(str(event.row_key.value))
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
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = None
        self._update_context_label()
        self._render_project_details(selected.project)
        self._refresh_dashboard()
        self._refresh_engagements()
        self._set_notice(f"{self._tr('Selected project')}: {selected.project.name}")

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
        self.active_project = selected.project
        self.active_engagement = selected.engagement
        self.selected_engagement_id = str(selected.engagement.engagement_id)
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
            self._tr("Stage"), self._tr("Status"), self._tr("Available operations")
        )
        operations = {str(item["operation_id"]): item for item in self.operation_loader()}
        for index, stage in enumerate(_ASSESSMENT_STAGES, start=1):
            available = [
                operations[operation_id]["title"]
                for operation_id in stage["operations"]
                if operation_id in operations
            ]
            table.add_row(
                f"{index:02d} · {self._tr(stage['title'])}",
                self._tr(stage["status"]),
                ", ".join(self._tr(str(title)) for title in available)
                if available else "—",
                key=stage["stage_id"],
            )
        if not any(item["stage_id"] == self.selected_assessment_stage_id
                   for item in _ASSESSMENT_STAGES):
            self.selected_assessment_stage_id = "external_reconnaissance"
        self._render_assessment_stage()

    def _select_assessment_stage(self, stage_id: str) -> None:
        if not any(item["stage_id"] == stage_id for item in _ASSESSMENT_STAGES):
            return
        self.selected_assessment_stage_id = stage_id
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
        operation_index = {
            str(item["operation_id"]): item for item in self.operation_loader()
        }
        available = [
            operation_index[operation_id]
            for operation_id in stage["operations"]
            if operation_id in operation_index
        ]
        detail = (
            f"{self._tr(stage['title'])}\n"
            f"{self._tr(stage['summary'])}\n\n"
            f"{self._tr('Status')}: {self._tr(stage['status'])}\n"
            f"{self._tr(stage['note'])}"
        )
        if available:
            detail += "\n\n" + self._tr("Available operations") + ":\n" + "\n".join(
                f"• {self._tr(str(item['title']))} — {item['operation_id']}"
                for item in available
            )
        else:
            detail += "\n\n" + self._tr(
                "No registered Core operations for this stage yet. The stage remains selectable, but its dedicated workflow is not implemented."
            )
        self.query_one("#stage-details", Static).update(detail)
        self._set_select_options_preserving_value(
            self.query_one("#stage-operation", Select),
            [
                (self._tr(str(item["title"])), str(item["operation_id"]))
                for item in available
            ],
        )
        self.query_one("#stage-open-planner", Button).disabled = not available

    def _open_selected_stage_workspace(self) -> None:
        stage = next(
            item for item in _ASSESSMENT_STAGES
            if item["stage_id"] == self.selected_assessment_stage_id
        )
        view = str(stage["workspace"])
        if view in {"findings", "tasks", "inventory", "assets", "reports"}:
            if self._active_engagement_id() is None:
                self._set_notice(self._tr(
                    "Select an active Engagement before opening this stage workspace."
                ))
                self.action_show_engagements()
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
        if self._active_engagement_id() is None:
            self._set_notice(self._tr(
                "Select an active Engagement before planning this stage."
            ))
            self.action_show_engagements()
            return
        self.query_one("#planner-operation", Select).value = str(operation_id)
        self._configure_planner_operation()
        self.action_show_planner()

    def _refresh_planner_operation_options(self) -> None:
        operations = self.operation_loader()
        self._set_select_options_preserving_value(
            self.query_one("#planner-operation", Select),
            [(self._tr(str(item["title"])), str(item["operation_id"])) for item in operations],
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
                for parser in ("zap_xml", "burp_xml", "nuclei_json", "nuclei_text")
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
        entry_points = list(operation["entry_points"]) if operation else []
        entry_select = self.query_one("#planner-entry-point", Select)
        self._set_select_options_preserving_value(
            entry_select,
            [(self._tr(str(value)), str(value)) for value in entry_points],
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
            self.query_one("#planner-preview-details", Static).update(
                self._tr("Complete the required inputs, then preview the plan.")
            )

    def _refresh_planner(self) -> None:
        if self._require_active_engagement() is None:
            self._refresh_planner_evidence_sources()
            self.query_one("#planner-history-table", DataTable).clear()
            self.query_one("#planner-plan-select", Select).set_options([])
            self.query_one("#planner-preview-details", Static).update(
                self._tr("Select an active Engagement before planning.")
            )
            return
        self._refresh_planner_operation_options()
        self._refresh_planner_tool_options()
        self._refresh_planner_history()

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
            self.query_one("#planner-preview-details", Static).update("\n".join(lines))
            self.query_one("#planner-save", Button).disabled = False
            if save:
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
            domain_target = {
                "network": "target", "web_api": "base_url", "source": "source_ref",
                "kubernetes": "cluster_id",
            }.get(str(operation["domain"]), "")
            default_target = str(inputs.get(domain_target, "")) if domain_target else ""
            self.query_one("#planner-target", Input).value = default_target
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
                for artifact in result.get("artifacts", []):
                    artifacts.append(artifact)
                    result_lines.append(
                        f"  {self._tr('Artifact')}: {artifact['name']} · "
                        f"{self._tr('SHA-256 verified')} · "
                        f"{self._tr('semantic review required')}"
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
                f"{item.get('actor')} · {item.get('rationale')}"
                for item in reviews
            )
        self.query_one("#planner-review-history", Static).update(rendered)

    def _handoff_operation_plan(self) -> None:
        from uuid import uuid4

        if self._require_active_engagement() is None:
            return
        engagement = self.active_engagement
        plan_id = self.query_one("#planner-plan-select", Select).value
        if engagement is None or plan_id is Select.NULL:
            self._set_notice(self._tr("Select an active Engagement and saved plan."))
            return
        if self.query_one("#planner-handoff-confirm", Input).value.strip() != "HANDOFF":
            self._set_notice(self._tr("Type HANDOFF exactly; no Task was created."))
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
            result = self.operation_handoff(
                engagement_id=engagement_id,
                engagement=engagement,
                stored_plan=stored,
                target=target,
                tool_id=str(tool_id),
                idempotency_key=f"aptt-tui-{uuid4()}",
                created_by=actor,
                approval_required=(
                    self.query_one("#planner-approval", Select).value == "true"
                ),
                third_party={
                    "true": True, "false": False, "unknown": None
                }[str(self.query_one("#planner-third-party", Select).value)],
            )
            self.query_one("#planner-handoff-confirm", Input).value = ""
            self._set_notice(
                f"{self._tr('Task created; execution was not started')}: "
                f"{result['task']['task_id']} · "
                f"{self._tr(str(result['task']['status']))}"
            )
            self._select_operation_plan(str(plan_id))
        except (OSError, RuntimeError, ValueError, KeyError) as exc:
            self._set_notice(f"{self._tr('Task handoff failed')}: {exc}")

    def _save_operation_artifact_review(self) -> None:
        engagement_id = self._active_engagement_id()
        plan_id = self.query_one("#planner-plan-select", Select).value
        artifact_id = self.query_one("#planner-artifact-select", Select).value
        decision = self.query_one("#planner-review-decision", Select).value
        actor = self.query_one("#planner-review-actor", Input).value.strip()
        rationale = self.query_one("#planner-review-rationale", Input).value.strip()
        confirmation = self.query_one("#planner-review-confirm", Input).value.strip()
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
        if confirmation != "REVIEW":
            self._set_notice(self._tr("Type REVIEW exactly; no review was recorded."))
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
            self.query_one("#planner-review-confirm", Input).value = ""
            self._set_notice(f"{self._tr('Artifact review recorded')}: {review['review_id']}")
            self._select_operation_plan(str(plan_id))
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
        )
        self.query_one("#tools-nmap-prepare", Button).disabled = (
            tool_id != "nmap" or not bool(item.execution_adapter)
        )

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
        if not target or not actor:
            self._set_notice(self._tr("Target IP and operator are required."))
            return
        if self.query_one("#tools-create-confirm", Input).value.strip() != "CREATE":
            self._set_notice(self._tr("Type CREATE exactly; no Task was created."))
            return
        try:
            from uuid import uuid4

            from vre.core.tasks import TaskStatus
            from vre.storage import create_task
            from vre.tools.nmap import NmapAdapter

            adapter = NmapAdapter()
            normalized_target = adapter.normalize_target(target)
            adapter.build_command(
                target=normalized_target, options={"profile": "quick_tcp"}
            )
            task = create_task(
                engagement_id=engagement.engagement_id,
                task_type="network_discovery",
                target=normalized_target,
                action=self._scope_action_type.ACTIVE_SCANNING,
                tool_id="nmap",
                idempotency_key=str(uuid4()),
                created_by=actor,
                input_data={"profile": "quick_tcp"},
                third_party={
                    "unknown": None, "true": True, "false": False
                }[str(third_party)],
            )
            self.query_one("#tools-create-confirm", Input).value = ""
            status = task.status.value
            self._set_notice(
                f"{self._tr('Nmap Task created')}: {task.task_id} · {status}. "
                f"{self._tr('The Worker has not been started by this action.')}"
            )
            if task.status is TaskStatus.BLOCKED:
                self._set_notice(
                    f"{self._tr('Nmap Task blocked by Scope or impact policy')}: "
                    f"{task.task_id} · {status}"
                )
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Nmap Task could not be created')}: {exc}")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "tasks-select" and event.value is not Select.NULL:
            self._show_task_details(str(event.value))
        elif event.select.id == "tasks-status-filter":
            self._refresh_tasks()
        elif event.select.id == "reports-filter":
            self._refresh_reports()
        elif event.select.id == "kb-category":
            self._refresh_kb()
        elif event.select.id == "planner-operation":
            self._configure_planner_operation()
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
            "analyze": "#analyze-view",
            "projects": "#projects-view",
            "engagements": "#engagements-view",
            "settings": "#settings-view",
            "scope": "#scope-view",
            "assets": "#assets-view",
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
\n    def action_show_analyze(self) -> None:
        self._show_view("analyze")
        self.query_one("#analyze-result", Static).update("")

    def action_show_projects(self) -> None:
        self._show_view("projects")
        self._refresh_projects()

    def action_show_engagements(self) -> None:
        self._show_view("engagements")
        self._refresh_engagements()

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
            "an open selector. Shortcuts: D dashboard · P projects · E engagements · "
            "K container/Kubernetes · S settings · O planner · T tools · R reports · "
            "L timeline · B knowledge base · A adapters · X diagnostics · H help · Q quit. "
            "Press H to open this Help panel."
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
            for item in events:
                table.add_row(
                    str(item.occurred_at), str(item.event_type), str(item.entity_type),
                    str(item.actor), str(item.summary), key=str(item.event_id),
                )
            self.query_one("#timeline-detail", Static).update(
                f"{self._tr('Timeline events')}: {len(events)} · "
                f"{self._tr('Engagement')}: {self.active_engagement.name}"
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
            self.query_one("#tasks-detail", Static).update(
                self._tr("Select an active Engagement to view its Tasks.")
            )
            self.query_one("#tasks-result", Static).update("")
            self.query_one("#tasks-events", Static).update("")
            self.query_one("#tasks-artifacts", Static).update("")
            self.query_one("#tasks-apply", Button).disabled = True
            return
        try:
            from vre.core.tasks import TaskStatus

            tasks = self.task_loader(engagement_id, limit=200)
            counts = {status.value: 0 for status in TaskStatus}
            for task in tasks:
                counts[task.status.value] = counts.get(task.status.value, 0) + 1
            self.query_one("#tasks-overview", Static).update(
                f"{self._tr('Queue overview')} · {len(tasks)}\n"
                + "  ".join(
                    f"{self._tr(status)}: {count}"
                    for status, count in counts.items() if count
                )
            )
            filter_value = self.query_one("#tasks-status-filter", Select).value
            visible_tasks = [
                task for task in tasks
                if filter_value in (Select.NULL, "all")
                or task.status.value == str(filter_value)
            ]
            options = [
                (f"{task.task_type} · {task.target} · "
                 f"{self._tr(task.status.value)} · #{task.attempt}", task.task_id)
                for task in visible_tasks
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
                self.query_one("#tasks-apply", Button).disabled = True
        except (OSError, RuntimeError, ValueError) as exc:
            self._set_notice(f"{self._tr('Could not load Tasks')}: {exc}")

    def _show_task_details(self, task_id: str) -> None:
        task = self.task_getter(task_id)
        if task is None or task.engagement_id != self._active_engagement_id():
            self._set_notice(self._tr("Task is unavailable in the active Engagement."))
            return
        self.selected_task_id = task_id
        status = task.status.value
        action = task.action.value if hasattr(task.action, "value") else task.action
        detail_lines = [
            f"{task.task_type} · {self._tr(status)}",
            f"ID: {task.task_id}",
            f"Target: {task.target}",
            f"Tool: {task.tool_id}",
            f"Action: {action}",
            f"Attempt: {task.attempt}",
            f"Created by: {task.created_by}",
            f"{self._tr('Worker')}: {task.worker_id or '—'}",
            f"{self._tr('Lease expires')}: {task.lease_expires_at or '—'}",
            f"{self._tr('Heartbeat')}: {task.heartbeat_at or '—'}",
        ]
        if task.error:
            detail_lines.append(f"{self._tr('Error')}: {task.error}")
        detail_lines.extend([
            f"{self._tr('Started')}: {task.started_at or '—'}",
            f"{self._tr('Finished')}: {task.finished_at or '—'}",
            f"{self._tr('Updated')}: {task.updated_at}",
            f"{self._tr('Input')}: {task.input}",
        ])
        self.query_one("#tasks-detail", Static).update("\n".join(detail_lines))
        result_text = task.result if task.result is not None else "—"
        self.query_one("#tasks-result", Static).update(
            f"{self._tr('Task result')}\n{result_text}"
        )
        events = self.task_events_loader(task_id, limit=200)
        self.query_one("#tasks-events", Static).update("\n".join(
            f"#{event.event_id} · {event.created_at} · {event.event_type}\n"
            f"{event.from_status or '—'} → {event.to_status} · {event.actor}\n"
            f"{self._tr('Payload')}: {event.payload}"
            for event in events
        ) or self._tr("No task events."))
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
        }.get(task.status, [])
        action_select = self.query_one("#tasks-action", Select)
        self._set_select_options_preserving_value(
            action_select,
            [(self._tr(action.value), action.value) for action in allowed_actions],
        )
        self.query_one("#tasks-apply", Button).disabled = not allowed_actions
        artifacts = self.task_artifacts_loader(task_id)
        self.query_one("#tasks-artifacts", Static).update("\n".join(
            f"{item.get('name') or item.get('artifact_id')} · "
            f"{item.get('media_type') or '—'} · "
            f"{self._tr('Size')}: {item.get('size_bytes', '—')} bytes · "
            f"SHA-256 {item.get('sha256')} · "
            f"{item.get('created_at') or '—'} · {item.get('created_by') or '—'}"
            for item in artifacts
        ) or self._tr("No task artifacts."))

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
            self.task_transition(task_id, TaskAction(str(action_value)), actor=actor)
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
        select: Select, options: Sequence[tuple[str, str]]
    ) -> None:
        """Relabel a selector without silently changing the operator's selection."""
        selected = select.value
        normalized_options = list(options)
        values = {value for _, value in normalized_options}
        select.set_options(normalized_options)
        if selected in values:
            select.value = selected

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
        self.title = self._tr("APTT Operator Workspace")
        self.sub_title = self._tr("Assessment operations")
        labels = {
            "nav-dashboard": "Dashboard", "nav-stages": "Assessment stages",
            "nav-projects": "Projects",
            "nav-engagements": "Engagements", "nav-scope": "Scope",
            "nav-assets": "Assets & Evidence", "nav-findings": "Findings",
            "nav-planner": "Core Planner", "nav-tasks": "Tasks",
            "nav-tools": "Tools", "nav-reports": "Reports & History",
            "nav-settings": "Settings", "nav-recommendations": "Recommendations",
            "nav-inventory": "Container & Kubernetes", "nav-timeline": "Timeline",
            "nav-kb": "Knowledge Base", "nav-adapters": "Adapters",
            "nav-diagnostics": "Diagnostics", "nav-help": "Help & shortcuts",
            "planner-preview": "Preview plan", "planner-save": "Save plan",
            "planner-history-refresh": "Refresh history",
            "planner-handoff": "Create Task from ready plan",
            "planner-review-save": "Record artifact review",
            "tools-search-button": "Search", "tools-nmap-prepare": "Create Nmap Task",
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
            "finding-update": "Update finding",
            "recommendation-update": "Update recommendation",
            "dashboard-stages": "1 · Assessment stages",
            "stage-open": "Open stage workspace",
            "stage-open-planner": "Open selected operation in Core Planner",
            "project-new": "＋ New project",\n            "project-archive": "Archive active project",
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
        self.query_one("#settings-title", Label).update(self._tr("Settings"))
        self.query_one("#reports-title", Label).update(self._tr("Reports & History"))
        self.query_one("#timeline-title", Label).update(self._tr("Engagement Timeline"))
        self.query_one("#kb-title", Label).update(self._tr("Knowledge Base"))
        self.query_one("#adapters-title", Label).update(self._tr("Adapter management"))
        self.query_one("#diagnostics-title", Label).update(self._tr("Diagnostics & Backups"))
        self.query_one("#help-title", Label).update(self._tr("Help & keyboard shortcuts"))
        self.query_one("#planner-title", Label).update(self._tr("Core Planner"))
        self.query_one("#tools-title", Label).update(self._tr("Tools"))
        for widget_id, label in {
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
            "planner-handoff-confirm": "Type HANDOFF to create a Task (not execute it)",
            "planner-review-actor": "Reviewer",
            "planner-review-rationale": "Review rationale",
            "planner-review-confirm": "Type REVIEW to append an immutable review",
            "tools-search": "Search tool, ID, domain, action or platform",
            "tools-target": "Target IP address",
            "tools-actor": "Operator",
            "tools-create-confirm": "Type CREATE to submit through Scope/impact preflight",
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
        self.query_one("#language-label", Label).update(self._tr("Workspace language"))
        self.query_one("#settings-theme-label", Label).update(self._tr("Color theme"))
        self.query_one("#settings-output-label", Label).update(self._tr("Result density"))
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
            "asset-relationship-table": ("From", "Relationship", "To", "Source", "Confidence"),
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
        elif button_id == "nav-stages":
            self.action_show_stages()
        elif button_id == "stage-open":
            self._open_selected_stage_workspace()
        elif button_id == "stage-open-planner":
            self._open_selected_stage_operation()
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
        elif button_id == "tasks-apply":
            self._apply_task_action()
        elif button_id == "planner-preview":
            self._preview_operation_plan()
        elif button_id == "planner-save":
            self._preview_operation_plan(save=True)
        elif button_id == "planner-history-refresh":
            self._refresh_planner_history()
        elif button_id == "planner-handoff":
            self._handoff_operation_plan()
        elif button_id == "planner-review-save":
            self._save_operation_artifact_review()
        elif button_id == "tools-search-button":
            self._refresh_tools_catalog(self.query_one("#tools-search", Input).value)
        elif button_id == "tools-nmap-prepare":
            self._prepare_nmap_tool_task()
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
                "No Scope policy saved. Scoped decisions fail closed "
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

    def _refresh_assets(self) -> None:
        table = self.query_one("#asset-table", DataTable)
        table.clear()
        self.query_one("#asset-evidence-table", DataTable).clear()
        self.query_one("#asset-relationship-table", DataTable).clear()
        self.query_one("#evidence-report-table", DataTable).clear()
        self.query_one("#evidence-report-details", Static).update("")
        engagement_id = self._require_active_engagement()
        if engagement_id is None:
            self.query_one("#asset-details", Static).update(self._tr("No active Engagement"))
            self._refresh_asset_relationship_options([])
            return
        asset_items = list(self.asset_loader(engagement_id))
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
        if self.selected_asset_id:
            self._select_asset(self.selected_asset_id)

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
            return
        self.selected_asset_id = asset_id
        asset = asset_record["asset"]
        self.query_one("#asset-details", Static).update(
            f"{self._tr(asset.asset_type.replace('_', ' ').title())}: {asset.canonical_value}\n"
            f"{asset.display_name or '—'} · {asset_record['observation_count']} observations"
        )
        for observation in self.observation_loader(asset_id, engagement_id):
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
        if bool(file_value) == bool(pasted.strip()):
            self._set_notice(
                self._tr("Provide exactly one input source: a file path or pasted content.")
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
                source_name = "interactive paste"
            if len(raw_text) > MAX_SCAN_INPUT_CHARS:
                raise ValueError(f"input exceeds the {MAX_SCAN_INPUT_CHARS:,}-character limit")
            output_path = self.query_one("#analyze-output-path", Input).value.strip()
            destination = Path(output_path).expanduser() if output_path else None
            if destination is not None and destination.exists():
                raise FileExistsError(destination)
            engagement_id = self._active_engagement_id()
            store = self.query_one("#analyze-store", Select).value == "true"
            report_id, report = self.report_analyzer(
                raw_text,
                input_format=str(self.query_one("#analyze-format", Select).value),
                source_name=source_name,
                engagement_id=engagement_id,
                enrich=self.query_one("#analyze-enrich", Select).value == "true",
                store=store,
            )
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
