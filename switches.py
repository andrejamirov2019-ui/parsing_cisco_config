import os
import re
import json

CONF_DIR = "./confs"       # где лежат *-conf файлы
MAP_FILE = "./json/map.json"      # карта: имя → ip, location
OUTPUT_DIR = "./parsed"    # куда сохраняем отчёты
MERGED_FILE = "./parsed/all-switches.txt"  # общий файл со всеми свитчами

os.makedirs(OUTPUT_DIR, exist_ok=True)

# Загружаем карту
with open(MAP_FILE, "r", encoding="utf-8") as f:
    switch_map = json.load(f)


def shorten_interface(port: str) -> str:
    """Сокращаем имя интерфейса"""
    if port.lower().startswith("gigabit"):
        return port.replace("GigabitEthernet", "Gi")
    elif port.lower().startswith("fast"):
        return port.replace("FastEthernet", "Fa")
    elif port.lower().startswith("port-channel"):
        return port.replace("Port-channel", "Po").replace("port-channel", "Po")
    else:
        return port


def sort_key(port: str):
    """Ключ сортировки интерфейсов: Gi1/0/1 < Gi1/0/2 < Fa0/1 < Po1"""
    port = shorten_interface(port)
    match = re.match(r"([A-Za-z]+)([\d/]+)", port)
    if not match:
        return (port, 0)
    prefix, numbers = match.groups()
    nums = [int(x) for x in numbers.split("/") if x.isdigit()]
    return (prefix, *nums)


def format_table(rows, headers=("Порт", "VLAN")) -> list[str]:
    """Формируем таблицу с выравниванием"""
    col_widths = [
        max(len(str(row[i])) for row in rows + [headers])
        for i in range(len(headers))
    ]
    table = []
    header_row = "| " + " | ".join(
        headers[i].ljust(col_widths[i]) for i in range(len(headers))
    ) + " |"
    table.append(header_row)
    sep_row = "|" + "|".join("-" * (col_widths[i] + 2) for i in range(len(headers))) + "|"
    table.append(sep_row)
    for row in rows:
        table.append(
            "| " + " | ".join(
                str(row[i]).ljust(col_widths[i]) for i in range(len(headers))
            ) + " |"
        )
    return table


# список для итогового файла
merged_reports = []

# идём в порядке ключей map.json
for sw_name in switch_map.keys():
    conf_path = os.path.join(CONF_DIR, f"{sw_name}-conf")
    if not os.path.exists(conf_path):
        print(f"⚠️ Конфиг для {sw_name} не найден, пропускаю")
        continue

    ports = {}
    vlans_on_switch = set()
    current_intf = None

    with open(conf_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    for line in lines:
        line = line.strip()

        if line.startswith("interface "):
            current_intf = line.split("interface ")[1]
            continue

        if current_intf and "switchport access vlan" in line:
            vlan = line.split()[-1]
            ports[current_intf] = vlan
            vlans_on_switch.add(vlan)

        elif current_intf and "switchport mode trunk" in line:
            ports[current_intf] = "tr"

        elif current_intf and "switchport trunk allowed vlan" in line:
            vlan_list = line.split()[-1]
            ports[current_intf] = f"tr ({vlan_list})"
            vlans_on_switch.update(vlan_list.split(","))

        elif line.startswith("!"):
            current_intf = None

    # данные о свитче
    sw_info = switch_map.get(sw_name, {})
    ip = sw_info.get("ip", "Неизвестно")
    location = sw_info.get("location", "Неизвестно")

    # --- Формируем отчёт ---
    report = []
    report.append(f"# {sw_name}")
    report.append("")
    report.append("| Название | IP-адрес       |  Местонахождение   |")
    report.append("|----------|----------------|--------------------|")
    report.append(f"| {sw_name} | {ip} | {location} |")
    report.append("")

    # таблица портов
    rows = []
    for port in sorted(ports.keys(), key=sort_key):
        alias = shorten_interface(port)
        vlan = ports[port]
        rows.append((alias, vlan))

    report.append("## Порт-VLAN Маппинг:")
    report.extend(format_table(rows))
    report.append("")

    # VLANы
    report.append("## VLANы на коммутаторе:")
    report.append("VLANы на коммутаторе: " + ",".join(sorted(vlans_on_switch)))
    report.append("")

    # сохраняем отдельный файл
    out_file = os.path.join(OUTPUT_DIR, f"{sw_name}-parsed.txt")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write("\n".join(report))

    print(f"✅ Обработан {sw_name}, результат: {out_file}")

    # добавляем в общий список
    merged_reports.append("\n".join(report))
    merged_reports.append("\n" + "="*60 + "\n")


# сохраняем общий файл
with open(MERGED_FILE, "w", encoding="utf-8") as f:
    f.write("\n".join(merged_reports))

print(f"\n📄 Итоговый файл создан: {MERGED_FILE}")
