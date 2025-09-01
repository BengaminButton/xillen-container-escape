# XILLEN Container Escape

**Выход из контейнеров и анализ векторов атак**

Инструмент для анализа контейнерных сред, обнаружения возможных векторов выхода и оценки безопасности контейнерных развертываний.

## 🚀 Возможности

- **Детекция контейнеров**: Docker, LXC, Podman, Kubernetes
- **Анализ векторов выхода**: Привилегированный режим, capabilities, монтирование
- **Проверка безопасности**: Cgroup, сетевые namespace, устройства
- **Генерация отчетов**: JSON формат с детальным анализом
- **Мультиплатформенность**: Linux контейнеры, Windows containers

## 📋 Требования

- Python 3.7+
- Linux/Unix система (для большинства функций)
- psutil библиотека
- Доступ к /proc и /sys файловой системе

## 🛠️ Установка

1. Клонируйте репозиторий:
```bash
git clone https://github.com/BengaminButton/xillen-container-escape.git
cd xillen-container-escape
```

2. Установите зависимости:
```bash
pip install -r requirements.txt
```

3. Запустите:
```bash
python container_escape.py
```

## 📖 Использование

### Базовый анализ
```bash
python container_escape.py
```

### Программное использование
```python
from container_escape import ContainerEscape

escape = ContainerEscape()
escape.detect_container_environment()
escape.analyze_escape_vectors()
```

## 🔍 Детекция контейнеров

### Docker
- Проверка /.dockerenv файла
- Анализ cgroup информации
- Проверка hostname паттернов

### LXC
- Анализ cgroup меток
- Проверка переменных окружения
- Исследование /proc файловой системы

### Podman
- Детекция libpod cgroup
- Анализ специфичных маркеров
- Проверка конфигурации

### Kubernetes
- Проверка K8s переменных
- Анализ секретов и конфигов
- Исследование service account

## 🎯 Векторы выхода

### Привилегированный режим
- **Описание**: Контейнер запущен с --privileged
- **Угроза**: Полный доступ к host системе
- **Детекция**: Проверка /dev/disk, /proc/sys, capabilities

### Опасные capabilities
- **cap_sys_admin**: Административные привилегии
- **cap_sys_module**: Загрузка kernel модулей
- **cap_sys_ptrace**: Отладка процессов
- **cap_sys_rawio**: Прямой доступ к устройствам

### Монтирование файловых систем
- **Host директории**: /var/lib/docker, /proc, /sys
- **Угроза**: Доступ к host файловой системе
- **Детекция**: Анализ /proc/mounts

### Сетевые namespace
- **Host network mode**: Прямой доступ к host сети
- **Угроза**: Сканирование host сети
- **Детекция**: Проверка сетевых интерфейсов

### Cgroup escape
- **Write access**: Модификация cgroup конфигурации
- **Угроза**: Изменение ограничений ресурсов
- **Детекция**: Проверка прав доступа

## 📊 Примеры вывода

```
===============================================
    XILLEN Container Escape
    Анализ возможностей выхода из контейнеров
===============================================
Author: @Bengamin_Button
Team: @XillenAdapter

[+] Detecting container environment...
    [+] Docker container detected
    [+] Checking container indicators...
      ✓ cgroup_docker: True
      ✓ cgroup_lxc: False
      ✓ mounts_docker: True
      ✓ proc_docker: True
      ✓ devices_limited: True
      ✓ network_namespace: True

[+] Analyzing escape vectors...
    [!] PRIVILEGED_MODE: Container running in privileged mode (Severity: HIGH)
    [!] DANGEROUS_CAPABILITIES: Dangerous capabilities: cap_sys_admin (Severity: MEDIUM)
```

## 📁 Структура проекта

```
xillen-container-escape/
├── container_escape.py      # Основной скрипт
├── requirements.txt         # Зависимости Python
├── README.md               # Документация
└── container_escape_report.json # Отчеты (генерируются)
```

## 🚨 Безопасность

⚠️ **ВАЖНО**: Этот инструмент предназначен только для:
- Тестирования собственных контейнеров
- Аудита безопасности
- Образовательных целей
- Пентестинга с разрешения владельца

**НЕ ИСПОЛЬЗУЙТЕ** для:
- Несанкционированного доступа к чужим контейнерам
- Атак на production системы
- Любых незаконных действий

## 🔧 Настройка

### Добавление новых детекторов
```python
def is_custom_container(self):
    """Проверка на кастомный контейнер"""
    try:
        # Ваша логика детекции
        return True
    except Exception:
        return False

# Добавьте в detect_container_environment()
```

### Настройка уровней критичности
```python
# В analyze_escape_vectors() настройте severity
vectors.append({
    "type": "custom_vector",
    "description": "Custom escape vector",
    "severity": "HIGH",  # HIGH, MEDIUM, LOW
    "exploitation": "Exploitation method"
})
```

## 📈 Расширение функциональности

- **Windows containers**: Поддержка Windows Server containers
- **VM детекция**: Обнаружение виртуальных машин
- **Cloud platforms**: AWS ECS, Azure Container Instances
- **Runtime security**: Falco, OPA Gatekeeper интеграция
- **Automated remediation**: Автоматическое исправление уязвимостей

## 🐛 Устранение неполадок

### Ошибка доступа к /proc
```
[-] Error checking indicators: Permission denied
```
**Решение**: Запустите с правами root или в привилегированном контейнере

### Ошибка psutil
```
ModuleNotFoundError: No module named 'psutil'
```
**Решение**: Установите библиотеку: `pip install psutil`

### Ошибка subprocess
```
FileNotFoundError: [Errno 2] No such file or directory: 'capsh'
```
**Решение**: Установите libcap2-bin: `apt-get install libcap2-bin`

## 📞 Поддержка

- **Автор**: @Bengamin_Button
- **Команда**: @XillenAdapter
- **Сайт**: [https://xillenkillers.ru/](https://xillenkillers.ru/)
- **Telegram**: [https://t.me/XillenAdapter](https://t.me/XillenAdapter)

## 📄 Лицензия

Этот проект распространяется под лицензией MIT. См. файл LICENSE для подробностей.

## 🤝 Вклад в проект

Приветствуются:
- Новые детекторы контейнеров
- Дополнительные векторы выхода
- Улучшения безопасности
- Документация и примеры

## 📚 Дополнительные ресурсы

- [Docker Security](https://docs.docker.com/engine/security/)
- [Kubernetes Security](https://kubernetes.io/docs/concepts/security/)
- [Container Security](https://www.nccgroup.com/our-research/)
- [CVE Database](https://cve.mitre.org/)

## 🔬 Исследовательские возможности

### Анализ безопасности
- Оценка конфигурации контейнеров
- Тестирование границ изоляции
- Исследование новых векторов атак

### Тестирование защиты
- Проверка runtime security tools
- Анализ поведенческих детекторов
- Оценка эффективности песочниц

### Образовательные цели
- Понимание принципов контейнеризации
- Изучение техник безопасности
- Разработка контрмер

## 🚀 Практические применения

### DevOps Security
- CI/CD pipeline security
- Container image scanning
- Runtime security monitoring

### Cloud Security
- Multi-tenant isolation
- Service mesh security
- API gateway protection

### Incident Response
- Container forensics
- Malware analysis
- Threat hunting

---

**XILLEN Security Team** - Защита контейнерных сред
