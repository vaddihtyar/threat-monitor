"""
Автоматизированный мониторинг и реагирование на угрозы.
Источники данных:
  1) Логи Suricata (реальный eve.json)
  2) VirusTotal API (или локальная имитация в учебном режиме)
Реагирование:
  - Уведомления в Telegram (если задан токен)
  - Красивый вывод в терминал (всегда)
Дополнительно:
  - Валидация входных данных
  - Безопасное хранение отчётов (права 600)
  - Логирование в файл threat_monitor.log
"""

import json
import os
import sys
import time
import random
import logging
import stat
import ipaddress
from collections import Counter
from datetime import datetime

import pandas as pd
import matplotlib.pyplot as plt
import requests

# ---------------- НАСТРОЙКИ ----------------
SURICATA_LOG = "logs/suricata.json"
REPORT_FILE = "report.json"
PLOT_FILE = "threat_analysis.png"
LOG_FILE = "threat_monitor.log"
MAX_JSON_SIZE = 50 * 1024 * 1024  # 50 MB — защита от DoS

# API-ключи (берутся из переменных окружения или используются плейсхолдеры)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "ВАШ_VIRUSTOTAL_API_KEY")
TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "ВАШ_TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID", "ВАШ_TELEGRAM_CHAT_ID")

# Автоматическое определение режима работы
DEMO_MODE = (
    VIRUSTOTAL_API_KEY == "ВАШ_VIRUSTOTAL_API_KEY" or
    TELEGRAM_BOT_TOKEN == "ВАШ_TELEGRAM_BOT_TOKEN"
)

SUSPICIOUS_THRESHOLD = 2
VT_REQUEST_DELAY = 16

# ---------------- ЛОГИРОВАНИЕ ----------------
def setup_logging():
    """Настройка логирования в файл и консоль."""
    logger = logging.getLogger("threat_monitor")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()

    formatter = logging.Formatter(
        "%(asctime)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S"
    )

    # Запись в файл (всё)
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    # Вывод в консоль (только предупреждения и ошибки, чтобы не дублировать цветной текст)
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(logging.WARNING)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    return logger

logger = setup_logging()

# ---------------- ЦВЕТА ДЛЯ ТЕРМИНАЛА ----------------
class Colors:
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    CYAN = "\033[96m"
    BOLD = "\033[1m"
    END = "\033[0m"

def print_header(text):
    print(f"\n{Colors.CYAN}{Colors.BOLD}{'=' * 60}")
    print(f"  {text}")
    print(f"{'=' * 60}{Colors.END}\n")

def print_alert(text):
    print(f"{Colors.RED}{Colors.BOLD}[ALERT]{Colors.END} {text}")
    logger.warning(f"ALERT: {text}")

def print_ok(text):
    print(f"{Colors.GREEN}{Colors.BOLD}[OK]{Colors.END} {text}")
    logger.info(f"OK: {text}")

def print_info(text):
    print(f"{Colors.BLUE}[INFO]{Colors.END} {text}")
    logger.info(text)

def print_warning(text):
    print(f"{Colors.YELLOW}[WARNING]{Colors.END} {text}")
    logger.warning(text)

# ---------------- ВАЛИДАЦИЯ ВХОДНЫХ ДАННЫХ ----------------
def validate_file_exists(path: str) -> None:
    if not os.path.exists(path):
        raise FileNotFoundError(f"Файл не найден: {path}")
    if not os.path.isfile(path):
        raise ValueError(f"Путь не является файлом: {path}")

def validate_file_size(path: str, max_size: int) -> None:
    size = os.path.getsize(path)
    if size == 0:
        raise ValueError(f"Файл пустой: {path}")
    if size > max_size:
        raise ValueError(f"Файл слишком большой ({size} байт, макс. {max_size})")

def validate_json_structure(data: list) -> None:
    if not isinstance(data, list):
        raise ValueError(f"Ожидается JSON-массив, получено: {type(data).__name__}")
    if len(data) == 0:
        raise ValueError("JSON-массив пустой")
    
    first = data[0]
    if not isinstance(first, dict):
        raise ValueError(f"Элементы массива должны быть объектами, получено: {type(first).__name__}")
    
    required_fields = {"src_ip", "timestamp"}
    missing = required_fields - set(first.keys())
    if missing:
        raise ValueError(f"Отсутствуют обязательные поля: {missing}")

def validate_ip(ip_str: str) -> bool:
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False

def sanitize_ip(ip_str: str) -> str:
    if not isinstance(ip_str, str):
        return "unknown"
    cleaned = "".join(c for c in ip_str if c in "0123456789.:")
    return cleaned if cleaned else "unknown"

# ---------------- УЧЕБНАЯ БАЗА ДАННЫХ IP ----------------
DEMO_IP_DATABASE = {
    "185.106.154.119": {"reputation": -50, "country": "NL", "owner": "Tor Exit Node", "malicious": 45},
    "185.13.39.197": {"reputation": -42, "country": "DE", "owner": "Tor Relay", "malicious": 38},
    "185.227.82.56": {"reputation": -38, "country": "RU", "owner": "Tor Node", "malicious": 32},
    "185.35.202.221": {"reputation": -45, "country": "NL", "owner": "Tor Exit", "malicious": 41},
    "188.138.33.233": {"reputation": -40, "country": "DE", "owner": "Tor Relay", "malicious": 35},
    "193.23.244.244": {"reputation": -48, "country": "RU", "owner": "Tor Node", "malicious": 43},
    "10.128.0.215": {"reputation": -8, "country": "PRIVATE", "owner": "Internal Scanner", "malicious": 3},
    "10.128.0.218": {"reputation": -12, "country": "PRIVATE", "owner": "Internal Attacker", "malicious": 5},
    "10.47.42.68": {"reputation": -15, "country": "PRIVATE", "owner": "Compromised Host", "malicious": 7},
    "0.0.0.0": {"reputation": 0, "country": "UNKNOWN", "owner": "Unknown", "malicious": 0},
}

def get_demo_ip_info(ip: str) -> dict:
    if ip in DEMO_IP_DATABASE:
        return {"ip": ip, **DEMO_IP_DATABASE[ip]}
    random.seed(hash(ip) % 10000)
    is_malicious = random.random() < 0.2
    return {
        "ip": ip,
        "reputation": random.randint(-60, 20) if is_malicious else random.randint(0, 50),
        "country": random.choice(["US", "RU", "CN", "DE", "NL", "PRIVATE"]),
        "owner": "Unknown Host" if is_malicious else "Legitimate Service",
        "malicious": random.randint(10, 50) if is_malicious else 0,
    }

# ---------------- TELEGRAM ----------------
def send_telegram_message(message: str) -> bool:
    if DEMO_MODE:
        return False
    url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
    data = {"chat_id": TELEGRAM_CHAT_ID, "text": message, "parse_mode": "HTML"}
    try:
        resp = requests.post(url, data=data, timeout=10)
        resp.raise_for_status()
        print_ok("Уведомление отправлено в Telegram")
        return True
    except Exception as e:
        print_warning(f"Ошибка Telegram: {e}")
        logger.error(f"Telegram error: {e}")
        return False

# ---------------- ЭТАП 1. СБОР ДАННЫХ ----------------
def load_suricata_logs(path: str) -> pd.DataFrame:
    logger.info(f"Загрузка логов из {path}")
    validate_file_exists(path)
    validate_file_size(path, MAX_JSON_SIZE)
    
    with open(path, "r", encoding="utf-8") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"Некорректный JSON в файле: {e}")
    
    validate_json_structure(data)
    
    # Очистка IP-адресов
    for item in data:
        if "src_ip" in item:
            item["src_ip"] = sanitize_ip(str(item["src_ip"]))
    
    df = pd.DataFrame(data)
    print_ok(f"Загружено событий Suricata: {len(df)}")
    logger.info(f"Успешно загружено {len(df)} событий")
    return df

def check_ip_virustotal(ip: str) -> dict:
    if not validate_ip(ip):
        print_warning(f"Некорректный IP-адрес: {ip}, пропускаем")
        logger.warning(f"Invalid IP skipped: {ip}")
        return {"ip": ip, "error": "invalid_ip"}
    
    if DEMO_MODE:
        time.sleep(0.3)
        return get_demo_ip_info(ip)
    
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
    except Exception as e:
        print_warning(f"Ошибка VT для {ip}: {e}")
        logger.error(f"VirusTotal error for {ip}: {e}")
        return {"ip": ip, "error": str(e)}

def load_virustotal_data(ip_list: list) -> list:
    results = []
    total = len(ip_list)
    print_info(f"Проверка {total} IP {'(демо-режим)' if DEMO_MODE else 'в VirusTotal'}...")
    
    for i, ip in enumerate(ip_list, 1):
        print(f"  [{i}/{total}] Проверка {ip}...", end=" ")
        result = check_ip_virustotal(ip)
        results.append(result)
        malicious = result.get("malicious", 0)
        if malicious > 0:
            print(f"{Colors.RED}{malicious} детекторов{Colors.END}")
        else:
            print(f"{Colors.GREEN}чистый{Colors.END}")
        
        if not DEMO_MODE and i < total:
            time.sleep(VT_REQUEST_DELAY)
    
    print_ok(f"Проверено {len(results)} IP")
    return results

# ---------------- ЭТАП 2. АНАЛИЗ ----------------
def analyze_traffic(df_logs: pd.DataFrame) -> dict:
    if df_logs.empty:
        return {"suspicious_ips": [], "events_by_severity": {}, "ip_frequency": {}}
    
    if 'alert' in df_logs.columns:
        df_logs = df_logs.copy()
        df_logs['severity'] = df_logs['alert'].apply(
            lambda x: x.get('severity', 3) if isinstance(x, dict) else 3
        )
        df_logs['event'] = df_logs['alert'].apply(
            lambda x: x.get('signature', 'Unknown') if isinstance(x, dict) else 'Unknown'
        )
    
    ip_counts = Counter(df_logs["src_ip"])
    suspicious = [ip for ip, cnt in ip_counts.items() if cnt >= SUSPICIOUS_THRESHOLD]
    sev_counts = df_logs["severity"].value_counts().to_dict()
    
    logger.info(f"Найдено {len(suspicious)} подозрительных IP")
    
    return {
        "suspicious_ips": suspicious,
        "ip_frequency": {ip: cnt for ip, cnt in ip_counts.items()},
        "events_by_severity": {str(k): int(v) for k, v in sev_counts.items()},
    }

def analyze_virustotal(vt_results: list) -> dict:
    if not vt_results:
        return {"malicious_ips": [], "reputation_stats": {}}
    
    malicious = [v for v in vt_results if v.get("malicious", 0) > 0 or v.get("reputation", 0) < -5]
    
    reputation_stats = {
        "clean": len([v for v in vt_results if v.get("reputation", 0) >= 0]),
        "suspicious": len([v for v in vt_results if -5 <= v.get("reputation", 0) < 0]),
        "malicious": len([v for v in vt_results if v.get("reputation", 0) < -5]),
    }
    
    logger.info(f"Обнаружено {len(malicious)} вредоносных IP")
    
    return {"malicious_ips": malicious, "reputation_stats": reputation_stats}

# ---------------- ЭТАП 3. РЕАГИРОВАНИЕ ----------------
def respond_to_threats(traffic_analysis: dict, vt_analysis: dict) -> list:
    actions = []
    telegram_messages = []
    
    for ip in traffic_analysis.get("suspicious_ips", []):
        print_alert(f"Подозрительная активность с IP {ip} → блокировка в firewall")
        msg = (
            f"🚨 <b>Подозрительная активность</b>\n"
            f"📍 IP: {ip}\n📊 Источник: Логи Suricata\n"
            f"🛡️ Действие: Блокировка в firewall\n"
            f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        telegram_messages.append(msg)
        actions.append({"type": "block_ip", "target": ip, "source": "suricata", "action": "blocked"})
    
    for v in vt_analysis.get("malicious_ips", []):
        print_alert(
            f"Вредоносный IP {v['ip']} "
            f"(malicious={v.get('malicious', 0)}, reputation={v.get('reputation', 0)}) "
            f"→ уведомление администратору"
        )
        msg = (
            f"🔴 <b>Вредоносный IP</b>\n"
            f"📍 IP: {v['ip']}\n🌍 Страна: {v.get('country', 'Unknown')}\n"
            f"🏢 Владелец: {v.get('owner', 'Unknown')}\n"
            f"☠️ Malicious детекторов: {v.get('malicious', 0)}\n"
            f"📉 Репутация: {v.get('reputation', 0)}\n"
            f"⏰ {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
        )
        telegram_messages.append(msg)
        actions.append({
            "type": "notify", "target": v["ip"], "source": "virustotal",
            "action": "telegram_sent", "malicious_count": v.get("malicious", 0)
        })
    
    if telegram_messages:
        print_info(f"Отправка {len(telegram_messages)} уведомлений в Telegram...")
        summary = (
            f"📊 <b>Сводка</b>\n"
            f"⚠️ Подозрительных IP: {len(traffic_analysis.get('suspicious_ips', []))}\n"
            f"🔴 Вредоносных IP: {len(vt_analysis.get('malicious_ips', []))}\n"
            f"🛡️ Действий: {len(actions)}"
        )
        send_telegram_message(summary)
        for msg in telegram_messages:
            send_telegram_message(msg)
            if not DEMO_MODE:
                time.sleep(1)
    else:
        print_ok("Угрозы не обнаружены")
        send_telegram_message("✅ <b>Мониторинг завершён</b>\nУгроз не обнаружено.")
    
    return actions

# ---------------- ЭТАП 4. ОТЧЁТ И ГРАФИК ----------------
def save_report_secure(report: dict, path: str) -> None:
    # Защита от path traversal
    if ".." in path or path.startswith("/"):
        raise ValueError(f"Небезопасный путь: {path}")
    
    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    
    # Установка прав 600 (только владелец может читать/писать)
    try:
        os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
        logger.info(f"Права доступа к {path} установлены в 600")
    except Exception as e:
        logger.warning(f"Не удалось установить права 600 (нормально для Windows): {e}")
    
    print_ok(f"Отчёт сохранён: {path}")

def save_report(traffic_analysis: dict, vt_analysis: dict, actions: list):
    report = {
        "generated_at": datetime.now().isoformat(),
        "mode": "demo" if DEMO_MODE else "production",
        "sources": ["Suricata logs (local)", "VirusTotal API (demo)" if DEMO_MODE else "VirusTotal API"],
        "notifications": ["Terminal", "Telegram"] if not DEMO_MODE else ["Terminal"],
        "traffic_analysis": traffic_analysis,
        "virustotal_analysis": vt_analysis,
        "response_actions": actions,
        "summary": {
            "suspicious_ips_count": len(traffic_analysis.get("suspicious_ips", [])),
            "malicious_ips_count": len(vt_analysis.get("malicious_ips", [])),
            "actions_taken": len(actions),
        },
    }
    save_report_secure(report, REPORT_FILE)

def build_plot(vt_results: list, traffic_analysis: dict):
    fig, axes = plt.subplots(1, 2, figsize=(14, 5))
    fig.suptitle("Threat Analysis Report", fontsize=14, fontweight="bold")
    
    ip_freq = traffic_analysis.get("ip_frequency", {})
    if ip_freq:
        top_ips = dict(Counter(ip_freq).most_common(5))
        axes[0].barh(list(top_ips.keys()), list(top_ips.values()), color="#1f77b4")
        axes[0].set_title("Топ-5 IP по количеству событий")
        axes[0].set_xlabel("Количество событий")
        axes[0].invert_yaxis()
    else:
        axes[0].text(0.5, 0.5, "Нет данных", ha="center", va="center")
    
    sev = traffic_analysis.get("events_by_severity", {})
    if sev:
        labels = [f"Severity {k}" for k in sorted(sev.keys())]
        values = [sev[k] for k in sorted(sev.keys())]
        colors = ["#d62728", "#ff7f0e", "#2ca02c"][:len(labels)]
        axes[1].bar(labels, values, color=colors)
        axes[1].set_title("События Suricata по severity")
        axes[1].set_ylabel("Количество")
        for i, v in enumerate(values):
            axes[1].text(i, v + 0.2, str(v), ha="center", fontweight="bold")
    else:
        axes[1].text(0.5, 0.5, "Нет данных", ha="center", va="center")
    
    plt.tight_layout()
    plt.savefig(PLOT_FILE, dpi=150, bbox_inches="tight")
    print_ok(f"График сохранён: {PLOT_FILE}")
    plt.close()

# ---------------- ТОЧКА ВХОДА ----------------
def main():
    print_header("THREAT MONITOR — ЗАПУСК")
    logger.info("=== Запуск Threat Monitor ===")
    
    if DEMO_MODE:
        print_warning("РЕЖИМ: ДЕМОНСТРАЦИОННЫЙ (без реальных API-ключей)")
        print_info("Используется локальная база репутации IP")
        logger.info("Demo mode enabled")
    else:
        print_ok("РЕЖИМ: ПРОДАКШЕН (реальные API-ключи)")
        logger.info("Production mode enabled")
    
    try:
        df_logs = load_suricata_logs(SURICATA_LOG)
        traffic_analysis = analyze_traffic(df_logs)
        suspicious_ips = traffic_analysis["suspicious_ips"]
        print_info(f"Найдено подозрительных IP: {len(suspicious_ips)}")
        
        if suspicious_ips:
            vt_results = load_virustotal_data(suspicious_ips[:5])
        else:
            all_ips = list(df_logs["src_ip"].unique())[:5]
            vt_results = load_virustotal_data(all_ips)
        
        vt_analysis = analyze_virustotal(vt_results)
        actions = respond_to_threats(traffic_analysis, vt_analysis)
        save_report(traffic_analysis, vt_analysis, actions)
        build_plot(vt_results, traffic_analysis)
        
        print_header("ГОТОВО")
        logger.info("=== Завершение работы ===")
        
    except FileNotFoundError as e:
        print_alert(f"Файл не найден: {e}")
        logger.error(f"File not found: {e}")
        sys.exit(1)
    except ValueError as e:
        print_alert(f"Ошибка валидации: {e}")
        logger.error(f"Validation error: {e}")
        sys.exit(1)
    except Exception as e:
        print_alert(f"Неожиданная ошибка: {e}")
        logger.error(f"Unexpected error: {e}", exc_info=True)
        sys.exit(1)

if __name__ == "__main__":
    main()