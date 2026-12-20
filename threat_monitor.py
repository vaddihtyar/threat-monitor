"""
Автоматизированный мониторинг и реагирование на угрозы.
Источники данных:
  1) Логи Suricata (реальный eve.json)
  2) VirusTotal API (проверка репутации IP)
Реагирование:
  - Отправка уведомлений в Telegram при обнаружении угроз
"""

import json
import os
import time
from collections import Counter
from datetime import datetime

import pandas as pd
import matplotlib.pyplot as plt
import requests

# ---------------- НАСТРОЙКИ ----------------
SURICATA_LOG = "logs/suricata.json"
REPORT_FILE = "report.json"
PLOT_FILE = "threat_analysis.png"

# API-ключ VirusTotal (замените на свой!)
VIRUSTOTAL_API_KEY = "ВАШ_VIRUSTOTAL_API_KEY"

# Telegram настройки (замените на свои!)
TELEGRAM_BOT_TOKEN = "ВАШ_TELEGRAM_BOT_TOKEN"
TELEGRAM_CHAT_ID = "ВАШ_TELEGRAM_CHAT_ID"

# Порог: если IP встретился в логах >= этого числа раз — считаем подозрительным
SUSPICIOUS_THRESHOLD = 2
# Задержка между запросами к VT (бесплатный лимит — 4 запроса/минуту)
VT_REQUEST_DELAY = 16  # секунд


# ---------------- TELEGRAM УВЕДОМЛЕНИЯ ----------------
def send_telegram_message(message: str) -> bool:
    """Отправка сообщения в Telegram."""
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = {
        "chat_id": TELEGRAM_CHAT_ID,
        "text": message,
        "parse_mode": "HTML"
    }

    try:
        resp = requests.post(url, data=data, timeout=10)
        resp.raise_for_status()
        print(f"    [✓] Уведомление отправлено в Telegram")
        return True
    except Exception as e:
        print(f"    [!] Ошибка отправки в Telegram: {e}")
        return False


# ---------------- ЭТАП 1. СБОР ДАННЫХ ----------------
def load_suricata_logs(path: str) -> pd.DataFrame:
    """Загрузка логов Suricata из JSON-файла."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Файл логов не найден: {path}")
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)
    df = pd.DataFrame(data)
    print(f"[+] Загружено событий Suricata: {len(df)}")
    return df


def check_ip_virustotal(ip: str) -> dict:
    """Проверка IP через VirusTotal API."""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": VIRUSTOTAL_API_KEY}

    try:
        resp = requests.get(url, headers=headers, timeout=15)
        resp.raise_for_status()
        data = resp.json()

        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        return {
            "ip": ip,
            "reputation": attributes.get("reputation", 0),
            "country": attributes.get("country", "Unknown"),
            "owner": attributes.get("as_owner", "Unknown"),
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
        }
    except requests.exceptions.HTTPError as e:
        print(f"    [!] HTTP ошибка для IP {ip}: {e}")
        return {"ip": ip, "error": str(e)}
    except Exception as e:
        print(f"    [!] Ошибка проверки IP {ip} в VirusTotal: {e}")
        return {"ip": ip, "error": str(e)}


def load_virustotal_data(ip_list: list) -> list:
    """Проверка списка IP через VirusTotal с учётом лимитов."""
    results = []
    total = len(ip_list)
    print(f"\n[+] Проверка {total} IP в VirusTotal...")

    for i, ip in enumerate(ip_list, 1):
        print(f"    [{i}/{total}] Проверка {ip}...")
        result = check_ip_virustotal(ip)
        results.append(result)

        # Задержка, чтобы не превысить лимит 4 запроса/минуту
        if i < total:
            time.sleep(VT_REQUEST_DELAY)

    print(f"[+] VirusTotal: проверено {len(results)} IP")
    return results


# ---------------- ЭТАП 2. АНАЛИЗ ДАННЫХ ----------------
def analyze_traffic(df_logs: pd.DataFrame) -> dict:
    """Поиск подозрительных IP по частоте в логах (поддержка реального формата eve.json)."""
    if df_logs.empty:
        return {"suspicious_ips": [], "events_by_severity": {}, "ip_frequency": {}}

    # Адаптация под реальный формат Suricata: severity и signature лежат внутри 'alert'
    if 'alert' in df_logs.columns:
        df_logs = df_logs.copy()
        df_logs['severity'] = df_logs['alert'].apply(
            lambda x: x.get('severity', 3) if isinstance(x, dict) else 3
        )
        df_logs['event'] = df_logs['alert'].apply(
            lambda x: x.get('signature', 'Unknown Event') if isinstance(x, dict) else 'Unknown Event'
        )

    # Считаем частоту IP-источников
    ip_counts = Counter(df_logs["src_ip"])

    # КРИТЕРИЙ УГРОЗЫ: IP встретился >= порога раз
    suspicious = [ip for ip, cnt in ip_counts.items() if cnt >= SUSPICIOUS_THRESHOLD]

    # Распределение по severity
    sev_counts = df_logs["severity"].value_counts().to_dict()

    return {
        "suspicious_ips": suspicious,
        "ip_frequency": {ip: cnt for ip, cnt in ip_counts.items()},
        "events_by_severity": {str(k): int(v) for k, v in sev_counts.items()},
    }


def analyze_virustotal(vt_results: list) -> dict:
    """Анализ результатов VirusTotal: поиск вредоносных IP."""
    if not vt_results:
        return {"malicious_ips": [], "reputation_stats": {}}

    # IP считается вредоносным, если хотя бы один детектор пометил его как malicious
    malicious = [v for v in vt_results
                 if v.get("malicious", 0) > 0 or v.get("reputation", 0) < -5]

    reputation_stats = {
        "clean": len([v for v in vt_results if v.get("reputation", 0) >= 0]),
        "suspicious": len([v for v in vt_results if -5 <= v.get("reputation", 0) < 0]),
        "malicious": len([v for v in vt_results if v.get("reputation", 0) < -5]),
    }

    return {"malicious_ips": malicious, "reputation_stats": reputation_stats}


# ---------------- ЭТАП 3. РЕАГИРОВАНИЕ ----------------
def respond_to_threats(traffic_analysis: dict, vt_analysis: dict) -> list:
    """Реагирование на угрозы: вывод в консоль + отправка в Telegram."""
    actions = []
    telegram_messages = []

    # ========== РЕАГИРОВАНИЕ №1: Подозрительные IP из логов ==========
    for ip in traffic_analysis.get("suspicious_ips", []):
        msg_console = f"[ALERT] Подозрительная активность с IP {ip} -> имитация блокировки в firewall"
        print(msg_console)

        msg_telegram = (
            f"🚨 <b>Подозрительная активность обнаружена</b>\n\n"
            f"📍 <b>IP:</b> {ip}\n"
            f"📊 <b>Источник:</b> Логи Suricata\n"
            f"🛡️ <b>Действие:</b> Имитация блокировки в firewall\n\n"
            f"⏰ <b>Время:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        telegram_messages.append(msg_telegram)

        actions.append({
            "type": "block_ip",
            "target": ip,
            "source": "suricata",
            "action": "blocked"
        })

    # ========== РЕАГИРОВАНИЕ №2: Вредоносные IP из VirusTotal ==========
    for v in vt_analysis.get("malicious_ips", []):
        msg_console = (
            f"[ALERT] Вредоносный IP {v['ip']} "
            f"(malicious={v.get('malicious', 0)}, reputation={v.get('reputation', 0)}) "
            f"-> уведомление администратору"
        )
        print(msg_console)

        msg_telegram = (
            f"🔴 <b>Вредоносный IP обнаружен</b>\n\n"
            f"📍 <b>IP:</b> {v['ip']}\n"
            f"🌍 <b>Страна:</b> {v.get('country', 'Unknown')}\n"
            f"🏢 <b>Владелец:</b> {v.get('owner', 'Unknown')}\n"
            f"☠️ <b>Malicious детекторов:</b> {v.get('malicious', 0)}\n"
            f"📉 <b>Репутация:</b> {v.get('reputation', 0)}\n"
            f"📊 <b>Источник:</b> VirusTotal API\n\n"
            f"⏰ <b>Время:</b> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        telegram_messages.append(msg_telegram)

        actions.append({
            "type": "notify",
            "target": v["ip"],
            "source": "virustotal",
            "action": "telegram_sent",
            "malicious_count": v.get("malicious", 0)
        })

    # ========== ОТПРАВКА СООБЩЕНИЙ В TELEGRAM ==========
    if telegram_messages:
        print(f"\n[+] Отправка {len(telegram_messages)} уведомлений в Telegram...")

        summary_msg = (
            f"📊 <b>Сводка по угрозам</b>\n\n"
            f"⚠️ Подозрительных IP: {len(traffic_analysis.get('suspicious_ips', []))}\n"
            f"🔴 Вредоносных IP: {len(vt_analysis.get('malicious_ips', []))}\n"
            f"🛡️ Действий выполнено: {len(actions)}\n\n"
            f"Подробности ниже 👇"
        )
        send_telegram_message(summary_msg)
        time.sleep(1)

        for msg in telegram_messages:
            send_telegram_message(msg)
            time.sleep(1)

        print(f"[✓] Все уведомления отправлены в Telegram")
    else:
        print("[OK] Угрозы не обнаружены.")
        send_telegram_message(
            f"✅ <b>Мониторинг завершён</b>\n\n"
            f"Угроз не обнаружено.\n"
            f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )

    return actions


# ---------------- ЭТАП 4. ОТЧЁТ И ГРАФИК ----------------
def save_report(traffic_analysis: dict, vt_analysis: dict, actions: list):
    """Сохранение итогового отчёта в JSON."""
    report = {
        "generated_at": datetime.now().isoformat(),
        "sources": ["Suricata logs (local)", "VirusTotal API"],
        "notifications": ["Telegram"],
        "traffic_analysis": traffic_analysis,
        "virustotal_analysis": vt_analysis,
        "response_actions": actions,
        "summary": {
            "suspicious_ips_count": len(traffic_analysis.get("suspicious_ips", [])),
            "malicious_ips_count": len(vt_analysis.get("malicious_ips", [])),
            "actions_taken": len(actions),
        },
    }
    with open(REPORT_FILE, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    print(f"[+] Отчёт сохранён: {REPORT_FILE}")
    return report


def build_plot(vt_results: list, traffic_analysis: dict):
    """Построение графика: топ IP и распределение severity."""
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Threat Analysis Report", fontsize=14, fontweight="bold")

    # Левый график — топ-5 IP по количеству событий
    ip_freq = traffic_analysis.get("ip_frequency", {})
    if ip_freq:
        top_ips = dict(Counter(ip_freq).most_common(5))
        axes[0].barh(list(top_ips.keys()), list(top_ips.values()), color="#1f77b4")
        axes[0].set_title("Топ-5 IP по количеству событий в логах")
        axes[0].set_xlabel("Количество событий")
        axes[0].invert_yaxis()
    else:
        axes[0].text(0.5, 0.5, "Нет данных по IP", ha="center", va="center")
        axes[0].set_title("Топ-5 IP по количеству событий")

    # Правый график — распределение событий по severity
    sev = traffic_analysis.get("events_by_severity", {})
    if sev:
        labels = [f"Severity {k}" for k in sorted(sev.keys())]
        values = [sev[k] for k in sorted(sev.keys())]
        colors = ["#d62728", "#ff7f0e", "#2ca02c"][:len(labels)]
        axes[1].bar(labels, values, color=colors)
        axes[1].set_title("События Suricata по уровню severity")
        axes[1].set_ylabel("Количество событий")
        for i, v in enumerate(values):
            axes[1].text(i, v + 0.2, str(v), ha="center", fontweight="bold")
    else:
        axes[1].text(0.5, 0.5, "Нет данных по severity", ha="center", va="center")
        axes[1].set_title("События Suricata по уровню severity")

    plt.tight_layout()
    plt.savefig(PLOT_FILE, dpi=150, bbox_inches="tight")
    print(f"[+] График сохранён: {PLOT_FILE}")
    plt.close()


# ---------------- ТОЧКА ВХОДА ----------------
def main():
    print("=" * 60)
    print("  THREAT MONITOR — запуск")
    print("=" * 60)

    if VIRUSTOTAL_API_KEY == "ВАШ_VIRUSTOTAL_API_KEY":
        print("[!] ВНИМАНИЕ: замените VIRUSTOTAL_API_KEY в коде на свой ключ!")
        return

    if TELEGRAM_BOT_TOKEN == "ВАШ_TELEGRAM_BOT_TOKEN" or TELEGRAM_CHAT_ID == "ВАШ_TELEGRAM_CHAT_ID":
        print("[!] ВНИМАНИЕ: замените TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID в коде!")
        return

    # 1. Сбор данных из логов
    df_logs = load_suricata_logs(SURICATA_LOG)

    # 2. Анализ трафика — находим подозрительные IP
    traffic_analysis = analyze_traffic(df_logs)
    suspicious_ips = traffic_analysis["suspicious_ips"]
    print(f"[+] Найдено подозрительных IP: {len(suspicious_ips)}")

    # 3. Сбор данных из VirusTotal
    if suspicious_ips:
        vt_results = load_virustotal_data(suspicious_ips[:3])  # топ-3 для экономии лимита
    else:
        print("[!] Подозрительных IP не найдено, проверяем все уникальные IP из логов")
        all_ips = list(df_logs["src_ip"].unique())[:3]
        vt_results = load_virustotal_data(all_ips)

    # 4. Анализ VirusTotal
    vt_analysis = analyze_virustotal(vt_results)

    # 5. Реагирование (включая отправку в Telegram)
    actions = respond_to_threats(traffic_analysis, vt_analysis)

    # 6. Отчёт и график
    save_report(traffic_analysis, vt_analysis, actions)
    build_plot(vt_results, traffic_analysis)

    print("=" * 60)
    print("  Готово. Проверьте Telegram!")
    print("=" * 60)


if __name__ == "__main__":
    main()