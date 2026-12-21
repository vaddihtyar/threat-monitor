\# Мониторинг и реагирование на угрозы (Threat Monitor)



Скрипт на Python анализирует логи Suricata и проверяет подозрительные IP-адреса через VirusTotal API. При обнаружении угроз имитирует блокировку в firewall и отправляет уведомления в Telegram.



\*\*Особенности:\*\*

\- Два режима работы: демонстрационный (без API-ключей, с локальной базой IP) и продакшен (с реальными API). Переключение автоматическое.

\- Меры ИБ: валидация входных данных, безопасное хранение отчётов (права 600), логирование в threat\_monitor.log.

\- Цветной вывод в терминал с детализацией всех действий.



\*\*Установка зависимостей:\*\*

pip install requests pandas matplotlib



\*\*Запуск (демо-режим, без ключей):\*\*

python threat\_monitor.py



\*\*Запуск (продакшен-режим):\*\*

1\. Получите API-ключ на virustotal.com

2\. Создайте бота в Telegram через @BotFather, узнайте chat\_id через @userinfobot

3\. Задайте переменные окружения:

&#x20;  export VIRUSTOTAL\_API\_KEY='...'

&#x20;  export TELEGRAM\_BOT\_TOKEN='...'

&#x20;  export TELEGRAM\_CHAT\_ID='...'

4\. python threat\_monitor.py



\*\*Результат работы:\*\*

\- Уведомления в Telegram (пример: tg\_result.png)

\- Отчёт: report.json

\- График: threat\_analysis.png

\- Лог: threat\_monitor.log

