# Мониторинг и реагирование на угрозы (Threat Monitor)

Скрипт на Python анализирует логи Suricata и проверяет подозрительные IP-адреса через VirusTotal API. При обнаружении угроз имитирует блокировку в firewall и отправляет уведомления в Telegram.

## Особенности

- Два режима работы: демонстрационный (без API-ключей, с локальной базой IP) и продакшен (с реальными API). Переключение автоматическое.
- Меры ИБ: валидация входных данных, безопасное хранение отчётов (права 600), логирование в threat_monitor.log.
- Цветной вывод в терминал с детализацией всех действий.

## Установка зависимостей

pip install requests pandas matplotlib

## Запуск (демо-режим, без ключей)

python threat_monitor.py

## Запуск (продакшен-режим)

1. Получите API-ключ на virustotal.com
2. Создайте бота в Telegram через @BotFather, узнайте chat_id через @userinfobot
3. Задайте переменные окружения:
   export VIRUSTOTAL_API_KEY='...'
   export TELEGRAM_BOT_TOKEN='...'
   export TELEGRAM_CHAT_ID='...'
4. python threat_monitor.py

## Результат работы

- Уведомления в Telegram (пример: tg_result.png)
- Отчёт: report.json
- График: threat_analysis.png
- Лог: threat_monitor.log
