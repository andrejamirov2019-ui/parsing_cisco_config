import os
import re
import json

CONF_DIR = "./confs"
MAP_FILE = "./json/core_map.json"
OUTPUT_DIR = "./core-parsed"
MERGED_FILE = "./core-parsed/core-all.txt"

os.makedirs(OUTPUT_DIR, exist_ok=True)

with open(MAP_FILE, "r", encoding="utf-8") as f:
    switch_map = json.load(f)


# -------------------- УТИЛИТЫ --------------------

def shorten_interface(port: str) -> str:
    p = port or ""
    pl = p.lower()
    if pl.startswith("gigabit"):
        return p.replace("GigabitEthernet", "Gi")
    elif pl.startswith("fast"):
        return p.replace("FastEthernet", "Fa")
    elif pl.startswith("port-channel"):
        # нормализуем оба варианта регистра
        return p.replace("Port-channel", "Po").replace("port-channel", "Po")
    else:
        return p


def sort_key(port: str):
    """
    Универсальная сортировка:
      - Po по номеру: Po1 < Po2
      - Gi/Fa любой глубины: Gi1/0/1 < Gi1/0/2 < Gi1/1 < Gi2/0/1 ...
      - Иначе — лексикографически
    """
    port = shorten_interface(port)

    # Port-channel
    m_po = re.match(r"Po(\d+)$", port)
    if m_po:
        return ("Po", int(m_po.group(1)))

    # GigabitEthernet (любой глубины)
    m_gi = re.match(r"Gi([\d/]+)$", port)
    if m_gi:
        parts = tuple(int(x) for x in m_gi.group(1).split("/"))
        return ("Gi",) + parts

    # FastEthernet (любой глубины)
    m_fa = re.match(r"Fa([\d/]+)$", port)
    if m_fa:
        parts = tuple(int(x) for x in m_fa.group(1).split("/"))
        return ("Fa",) + parts

    # fallback
    return (port,)


def format_table(rows, headers=("Интерфейс", "VLAN/Режим", "Описание", "Port-Channel")):
    if not rows:
        return ["_(пусто)_"]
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


def format_po_table(po_info: dict):
    """Таблица по агрегатам: PoX, VLAN/режим, Описание, Участники."""
    headers = ("Port-Channel", "VLAN/Режим", "Описание", "Участники")
    rows = []
    for po_name in sorted(po_info.keys(), key=sort_key):
        info = po_info[po_name]
        vlan = info.get("vlan") or "?"
        desc = info.get("desc") or "-"
        members = info.get("members") or []
        members_sorted = sorted([shorten_interface(m) for m in members], key=sort_key)
        rows.append((
            po_name,
            vlan,
            desc,
            ", ".join(members_sorted) if members_sorted else "-"
        ))
    return format_table(rows, headers=headers)


# ---- Чтение путей конфигов из карты (гибко: строка/список, разные ключи) ----

CONFIG_KEYS = ("config", "config_path", "conf", "path", "file")

def _as_list(value):
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]

def _resolve_one(path_str: str) -> str:
    """Превращаем относительный путь в путь относительно CONF_DIR."""
    if not path_str:
        return ""
    p = path_str.strip()
    if not p:
        return ""
    if not os.path.isabs(p):
        p = os.path.join(CONF_DIR, p)
    return os.path.normpath(p)

def resolve_config_paths(sw_name: str, sw_info: dict):
    """
    Возвращает список существующих файлов конфигов для свитча.

    Логика:
      1) Берём значения из config/config_path/conf/path/file (строка или список)
      2) Резолвим в CONF_DIR, фильтруем по exists
      3) Если пусто — пробуем ./confs/<sw_name>.txt, затем .cfg
      4) Если всё ещё пусто — используем legacy ./confs/input.txt (если есть)
    """
    candidates = []
    for k in CONFIG_KEYS:
        if k in sw_info:
            candidates.extend(_as_list(sw_info.get(k)))

    resolved = []
    for c in candidates:
        p = _resolve_one(str(c))
        if p and os.path.exists(p):
            resolved.append(p)

    if not resolved:
        guess_txt = os.path.join(CONF_DIR, f"{sw_name}.txt")
        guess_cfg = os.path.join(CONF_DIR, f"{sw_name}.cfg")
        if os.path.exists(guess_txt):
            resolved.append(guess_txt)
        elif os.path.exists(guess_cfg):
            resolved.append(guess_cfg)

    if not resolved:
        legacy = os.path.join(CONF_DIR, "input.txt")
        if os.path.exists(legacy):
            print(f"⚠️ [{sw_name}] В карте не указан(ы) конфиг(и), использую fallback: {legacy}")
            resolved.append(legacy)
        else:
            print(f"❌ [{sw_name}] Не найден ни один конфиг. Пропускаю.")
    else:
        print(f"🔎 [{sw_name}] Конфиги: {', '.join(resolved)}")

    return resolved


# -------------------- ОСНОВНОЙ ЦИКЛ --------------------

merged_reports = []

for sw_name, sw_info in switch_map.items():
    conf_paths = resolve_config_paths(sw_name, sw_info)
    if not conf_paths:
        continue

    ports = {}         # Gi/Fa: {'vlan','desc','po'}
    portchannels = {}  # Po:    {'vlan','desc','members': []}

    # читаем и парсим последовательно все конфиги
    for conf_path in conf_paths:
        try:
            with open(conf_path, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except Exception as e:
            print(f"⚠️ [{sw_name}] Не удалось прочитать {conf_path}: {e}")
            continue

        current_intf = None
        current_kind = None  # 'gi' | 'fa' | 'po' | None

        for raw in lines:
            line = raw.strip()

            # Вход в секцию интерфейса
            if line.startswith("interface "):
                current_intf = line.split("interface ", 1)[1].strip()

                if current_intf.startswith("GigabitEthernet"):
                    current_kind = "gi"
                    ports.setdefault(current_intf, {"vlan": "?", "desc": "", "po": ""})

                elif current_intf.startswith("FastEthernet"):
                    current_kind = "fa"
                    ports.setdefault(current_intf, {"vlan": "?", "desc": "", "po": ""})

                elif current_intf.startswith("Port-channel") or current_intf.startswith("port-channel"):
                    current_kind = "po"
                    m = re.search(r"[Pp]ort-channel(\d+)", current_intf)
                    po_name = f"Po{m.group(1)}" if m else shorten_interface(current_intf)
                    portchannels.setdefault(po_name, {"vlan": "?", "desc": "", "members": []})
                    current_intf = po_name  # нормализуем имя

                else:
                    current_kind = None
                continue

            # Выход из секции
            if line.startswith("!"):
                current_intf = None
                current_kind = None
                continue

            if not current_intf or not current_kind:
                continue

            # Описание
            if line.startswith("description "):
                desc = line.replace("description ", "", 1)
                if current_kind in ("gi", "fa"):
                    ports[current_intf]["desc"] = desc
                else:
                    portchannels[current_intf]["desc"] = desc
                continue

            # VLAN/Trunk
            if "switchport access vlan" in line:
                vlan = line.split()[-1]
                if current_kind in ("gi", "fa"):
                    ports[current_intf]["vlan"] = vlan
                else:
                    portchannels[current_intf]["vlan"] = vlan
                continue

            if "switchport mode trunk" in line:
                if current_kind in ("gi", "fa"):
                    ports[current_intf]["vlan"] = "tr"
                else:
                    portchannels[current_intf]["vlan"] = "tr"
                continue

            if "switchport trunk allowed vlan" in line:
                vlan_list = line.split()[-1]
                if current_kind in ("gi", "fa"):
                    ports[current_intf]["vlan"] = f"tr ({vlan_list})"
                else:
                    portchannels[current_intf]["vlan"] = f"tr ({vlan_list})"
                continue

            # Привязка физических портов к Po
            if current_kind in ("gi", "fa") and line.startswith("channel-group"):
                m = re.search(r"channel-group\s+(\d+)", line)
                if m:
                    po_num = m.group(1)
                    po_name = f"Po{po_num}"
                    ports[current_intf]["po"] = po_name
                    portchannels.setdefault(po_name, {"vlan": "?", "desc": "", "members": []})
                    if current_intf not in portchannels[po_name]["members"]:
                        portchannels[po_name]["members"].append(current_intf)
                continue

    # --- Информация о свитче
    ip = sw_info.get("ip", "Неизвестно")
    location = sw_info.get("location", "Неизвестно")

    # --- Формирование отчёта по свитчу
    report = []
    report.append(f"# {sw_name}")
    report.append("")
    report.append("| Название | IP-адрес     | Местонахождение |")
    report.append("|----------|--------------|-----------------|")
    report.append(f"| {sw_name} | {ip} | {location} |")
    report.append("")

    # Таблица по всем Gi/Fa c визуальными разделителями между стеками (GiX/...)
    rows = []
    last_stack = None
    for port in sorted(ports.keys(), key=sort_key):
        alias = shorten_interface(port)
        vlan = ports[port]["vlan"]
        desc = ports[port]["desc"] or "-"
        po = ports[port]["po"] or "-"

        # stack-id только для Gi: первая цифра после 'Gi'
        stack_id = None
        m_stack = re.match(r"Gi(\d+)/", alias)
        if m_stack:
            stack_id = m_stack.group(1)

        # если начался новый стек — вставим «черту» (строка-делимитер в первой колонке)
        if last_stack is not None and stack_id and stack_id != last_stack:
            rows.append(("-" * 20, "", "", ""))  # визуальная черта
        rows.append((alias, vlan, desc, po))
        if stack_id is not None:
            last_stack = stack_id

    report.append("## GigabitEthernet интерфейсы:")
    report.extend(format_table(rows))

    # Сводка по агрегатам Po
    if portchannels:
        report.append("")
        report.append("## Port-Channel (суммарно):")
        report.extend(format_po_table(portchannels))

    # Сохранить отчёт по свитчу
    out_file = os.path.join(OUTPUT_DIR, f"{sw_name}-parsed.txt")
    with open(out_file, "w", encoding="utf-8") as f:
        f.write("\n".join(report))
    print(f"✅ Обработан {sw_name}, результат: {out_file}")

    # Для общего файла
    merged_reports.append("\n".join(report))
    merged_reports.append("\n" + "=" * 60 + "\n")

# --- Общий сводный файл
with open(MERGED_FILE, "w", encoding="utf-8") as f:
    f.write("\n".join(merged_reports))

print(f"\n📄 Итоговый файл создан: {MERGED_FILE}")
