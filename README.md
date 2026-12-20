# Мониторинг и реагирование на угрозы (Threat Monitor)

Скрипт на Python анализирует логи Suricata и проверяет подозрительные IP-адреса через VirusTotal API. При обнаружении угроз имитирует блокировку в firewall и отправляет детальные уведомления в Telegram.

**Установка зависимостей:**
pip install requests pandas matplotlib

**Настройка перед запуском:**
1. Получите бесплатный API-ключ на virustotal.com.
2. Создайте бота в Telegram через @BotFather и узнайте свой chat_id через @userinfobot.
3. Откройте файл threat_monitor.py и вставьте свои ключи в переменные VIRUSTOTAL_API_KEY, TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID.

**Запуск:**
python threat_monitor.py

**Результат работы:**
- Мгновенные уведомления в Telegram (пример см. в файле tg_result.png)
- Структурированный отчёт: report.json
- Визуализация данных: threat_analysis.png