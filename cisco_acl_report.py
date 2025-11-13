
import re
import sys
import ipaddress
import argparse
from pathlib import Path
from typing import Dict, List, Set, Optional
import csv


# YAML опционально (для types.yaml / wiki_map.yaml)
try:
    import yaml  # type: ignore
except Exception:
    yaml = None
import json

# ===================== REGEX =====================

# Object-groups
RE_OBJ_GROUP_START = re.compile(r'^object-group\s+ip\s+address\s+(\S+)\s*$', re.IGNORECASE)
RE_HOST_INFO = re.compile(r'^\s*host-info\s+(\d{1,3}(?:\.\d{1,3}){3})\s*$', re.IGNORECASE)

# SVI (Vlan interfaces) + ACL binding
RE_INTERFACE_VLAN_START = re.compile(r'^interface\s+Vlan\s*?(\d+)\s*$', re.IGNORECASE)
RE_IP_ADDR_MASK = re.compile(
    r'^\s*ip\s+address\s+(\d{1,3}(?:\.\d{1,3}){3})\s+(\d{1,3}(?:\.\d{1,3}){3})\s*(secondary)?\s*$',
    re.IGNORECASE,
)
RE_IP_ADDR_CIDR = re.compile(
    r'^\s*ip\s+address\s+(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})\s*(secondary)?\s*$',
    re.IGNORECASE,
)
RE_IP_ACCESS_GROUP = re.compile(r'^\s*ip\s+access-group\s+(\S+)\s+(in|out)\s*$', re.IGNORECASE)
RE_GLOBAL_ACCESS_GROUP = re.compile(
    r'^\s*access-group\s+(\S+)\s+(in|out)\s+interface\s+Vlan\s*?(\d+)\s*$', re.IGNORECASE
)

# ACLs (named + classic)
RE_ACL_NAMED_START = re.compile(r'^\s*ip\s+access-list\s+(extended|standard)\s+(\S+)\s*$', re.IGNORECASE)
RE_ACL_NAMED_LINE = re.compile(r'^\s*(remark|permit|deny|evaluate|dynamic|time-range|object-group|sequence|log|no)\b.*$', re.IGNORECASE)
RE_ACL_NUMBERED = re.compile(r'^\s*access-list\s+(\S+)\s+(.+)$', re.IGNORECASE)

# Port-channels (IOS/NX-OS варианты)
RE_INTERFACE_PO_START = re.compile(r'^interface\s+port-?channel\s*([0-9]+)\s*$', re.IGNORECASE)
RE_TRUNK_ALLOWED = re.compile(r'^\s*switchport\s+trunk\s+allowed\s+vlan\s+(.+?)\s*$', re.IGNORECASE)
RE_TRUNK_MODE = re.compile(r'^\s*switchport\s+mode\s+(trunk|access)\s*$', re.IGNORECASE)
RE_TRUNK_NATIVE = re.compile(r'^\s*switchport\s+trunk\s+native\s+vlan\s+(\d+)\s*$', re.IGNORECASE)
RE_ACCESS_VLAN = re.compile(r'^\s*switchport\s+access\s+vlan\s+(\d+)\s*$', re.IGNORECASE)
RE_DESCRIPTION = re.compile(r'^\s*description\s+(.+?)\s*$', re.IGNORECASE)

# Physical members
RE_INTERFACE_PHY_START = re.compile(
    r'^interface\s+((?:GigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|FastEthernet|Ethernet)\S*)\s*$',
    re.IGNORECASE
)
RE_CHANNEL_GROUP = re.compile(r'^\s*channel-group\s+(\d+)(?:\s+mode\s+(\S+))?\s*$', re.IGNORECASE)
RE_CHANNEL_PROTOCOL = re.compile(r'^\s*channel-protocol\s+(\S+)\s*$', re.IGNORECASE)

# ===================== HELPERS =====================


def load_types_map(path: Path):
    text = path.read_text(encoding='utf-8')
    if path.suffix.lower() in ('.yaml', '.yml'):
        if yaml is None:
            raise RuntimeError("Нужен PyYAML (pip install pyyaml) или используйте JSON (types.json).")
        data = yaml.safe_load(text)
    else:
        data = json.loads(text)

    types_map = {}
    if isinstance(data, dict):
        for tname, cidrs in data.items():
            nets = [ipaddress.ip_network(c, strict=False) for c in cidrs]
            types_map[str(tname)] = nets
    elif isinstance(data, list):
        for item in data:
            tname = str(item['type'])
            cidr = ipaddress.ip_network(str(item['cidr']), strict=False)
            types_map.setdefault(tname, []).append(cidr)
    else:
        raise ValueError("Неподдерживаемый формат types файла.")
    return types_map

def network_from_mask(ip_str: str, mask_str: str) -> ipaddress.IPv4Network:
    prefix = ipaddress.IPv4Network(f'0.0.0.0/{mask_str}').prefixlen
    return ipaddress.ip_network(f'{ip_str}/{prefix}', strict=False)

def network_from_cidr(ip_str: str, prefix: str | int) -> ipaddress.IPv4Network:
    return ipaddress.ip_network(f'{ip_str}/{int(prefix)}', strict=False)

def match_type_for_network(net: ipaddress.IPv4Network, types_map: dict) -> str:
    for tname, nets in types_map.items():
        for n in nets:
            if net.subnet_of(n) or n.subnet_of(net):
                return tname
    return "unknown"

def parse_vlan_list(expr: str, base: Optional[Set[int]] = None) -> (Optional[Set[int]], Optional[bool]):
    """
    Парсит выражение из 'switchport trunk allowed vlan ...'
    Возвращает (набор VLAN, all_flag). all_flag=True, если встречено 'all'.
    Поддерживает: '10,20,30-32', префиксы 'add', 'remove', 'none', 'all'.
    """
    expr = expr.strip().lower()
    if expr == 'all':
        return None, True
    if 'none' in expr:
        return set(), False

    # remove/add/base
    tokens = expr.split()
    mode = 'base'
    rest = expr
    if tokens[0] in ('add', 'remove'):
        mode = tokens[0]
        rest = expr[len(tokens[0]):].strip()

    def expand(part: str) -> Set[int]:
        s: Set[int] = set()
        for p in part.split(','):
            p = p.strip()
            if not p:
                continue
            if '-' in p:
                a, b = p.split('-', 1)
                if a.isdigit() and b.isdigit():
                    a, b = int(a), int(b)
                    if a <= b:
                        s.update(range(a, b + 1))
            elif p.isdigit():
                s.add(int(p))
        return s

    vlans = expand(rest)
    if mode == 'base' or base is None:
        return vlans, False
    if mode == 'add':
        return (set(base) | vlans), False
    if mode == 'remove':
        return (set(base) - vlans), False
    return vlans, False

def compress_vlans(vset: Set[int]) -> str:
    """Сжать множество VLAN в строку вида 1-3,5,7"""
    if not vset:
        return ""
    lst = sorted(vset)
    ranges = []
    start = prev = lst[0]
    for v in lst[1:]:
        if v == prev + 1:
            prev = v
            continue
        # закрываем предыдущий диапазон
        if start == prev:
            ranges.append(str(start))
        else:
            ranges.append(f"{start}-{prev}")
        start = prev = v
    # хвост
    if start == prev:
        ranges.append(str(start))
    else:
        ranges.append(f"{start}-{prev}")
    return ",".join(ranges)

# ===================== PARSERS =====================

def parse_object_groups(lines: List[str]) -> Dict[str, List[str]]:
    groups: Dict[str, List[str]] = {}
    i = 0
    while i < len(lines):
        m = RE_OBJ_GROUP_START.match(lines[i])
        if m:
            name = m.group(1)
            i += 1
            ips: List[str] = []
            while i < len(lines):
                line = lines[i]
                if line.startswith(' ') or line.startswith('\t'):
                    m2 = RE_HOST_INFO.match(line)
                    if m2:
                        ips.append(m2.group(1))
                    i += 1
                else:
                    break
            groups[name] = ips
            continue
        i += 1
    return groups

def parse_acls(lines: List[str]) -> Dict[str, List[str]]:
    acls: Dict[str, List[str]] = {}
    i = 0
    # named ACL blocks
    while i < len(lines):
        m = RE_ACL_NAMED_START.match(lines[i])
        if m:
            acl_name = m.group(2)
            i += 1
            body: List[str] = []
            while i < len(lines):
                line = lines[i]
                if RE_ACL_NAMED_START.match(line) or (not line.startswith(' ') and not line.startswith('\t')):
                    break
                if RE_ACL_NAMED_LINE.match(line):
                    body.append(line.strip())
                i += 1
            acls[acl_name] = body
            continue
        i += 1

    # classic numbered ACL lines
    for line in lines:
        m = RE_ACL_NUMBERED.match(line)
        if m:
            acl_name = m.group(1)
            rest = m.group(2).strip()
            acls.setdefault(acl_name, []).append(rest)
    return acls

def parse_global_access_groups(lines: List[str]) -> Dict[str, Dict[str, str]]:
    mapping: dict[str, dict[str, str]] = {}
    for line in lines:
        m = RE_GLOBAL_ACCESS_GROUP.match(line)
        if m:
            acl, direction, vlan = m.group(1), m.group(2).lower(), m.group(3)
            mapping.setdefault(vlan, {})
            mapping[vlan][direction] = acl
    return mapping

def parse_interfaces_vlan(lines: List[str], global_acl_map) -> List[dict]:
    interfaces: List[dict] = []
    i = 0
    while i < len(lines):
        m = RE_INTERFACE_VLAN_START.match(lines[i])
        if not m:
            i += 1
            continue

        vlan = m.group(1)
        i += 1

        primary_ip = None
        primary_net = None
        acl_in = None
        acl_out = None

        while i < len(lines):
            line = lines[i]
            if RE_INTERFACE_VLAN_START.match(line) or RE_INTERFACE_PO_START.match(line) or RE_INTERFACE_PHY_START.match(line) or (line and not line.startswith(' ') and not line.startswith('\t')):
                break

            m1 = RE_IP_ADDR_MASK.match(line)
            if m1 and primary_ip is None:
                ip_s, mask_s, sec = m1.group(1), m1.group(2), m1.group(3)
                if not sec:
                    primary_ip = ip_s
                    primary_net = network_from_mask(ip_s, mask_s)

            m2 = RE_IP_ADDR_CIDR.match(line)
            if m2 and primary_ip is None:
                ip_s, plen_s, sec = m2.group(1), m2.group(2), m2.group(3)
                if not sec:
                    primary_ip = ip_s
                    primary_net = network_from_cidr(ip_s, plen_s)

            m3 = RE_IP_ACCESS_GROUP.match(line)
            if m3:
                name, direction = m3.group(1), m3.group(2).lower()
                if direction == 'in':
                    acl_in = name
                else:
                    acl_out = name

            i += 1

        if vlan in global_acl_map:
            acl_in = acl_in or global_acl_map[vlan].get('in')
            acl_out = acl_out or global_acl_map[vlan].get('out')

        if primary_ip and primary_net:
            interfaces.append({
                'vlan': vlan,
                'ip': primary_ip,
                'network': primary_net,
                'acl_in': acl_in,
                'acl_out': acl_out,
            })
    return interfaces

def parse_port_channels(lines: List[str]) -> Dict[str, dict]:
    """
    Собираем параметры Port-channelN из их интерфейсных блоков.
    Возвращаем dict: 'N' -> { name, description, mode, allowed_vlans(set|None если all), allowed_all(bool),
                               native_vlan(int|None), access_vlan(int|None), raw_lines(list[str]) }
    """
    po: Dict[str, dict] = {}
    i = 0
    while i < len(lines):
        m = RE_INTERFACE_PO_START.match(lines[i])
        if not m:
            i += 1
            continue

        po_id = m.group(1)  # '1'
        name = f"Port-channel{po_id}"
        i += 1

        desc = None
        mode = None
        allowed: Optional[Set[int]] = None
        allowed_all = False
        native = None
        access = None
        raw: List[str] = []

        while i < len(lines):
            line = lines[i]
            if RE_INTERFACE_PO_START.match(line) or RE_INTERFACE_VLAN_START.match(line) or RE_INTERFACE_PHY_START.match(line) or (line and not line.startswith(' ') and not line.startswith('\t')):
                break

            raw.append(line.rstrip())

            dm = RE_DESCRIPTION.match(line)
            if dm:
                desc = dm.group(1)

            mm = RE_TRUNK_MODE.match(line)
            if mm:
                mode = mm.group(1).lower()

            am = RE_TRUNK_ALLOWED.match(line)
            if am:
                allowed, all_flag = parse_vlan_list(am.group(1), base=allowed)
                allowed_all = allowed_all or bool(all_flag)

            nm = RE_TRUNK_NATIVE.match(line)
            if nm:
                native = int(nm.group(1))

            avm = RE_ACCESS_VLAN.match(line)
            if avm:
                access = int(avm.group(1))

            i += 1

        po[po_id] = {
            'name': name,
            'description': desc,
            'mode': mode,
            'allowed_vlans': allowed,   # None если не задано, set() если пусто, или множество VLAN
            'allowed_all': allowed_all, # True если встречали 'all'
            'native_vlan': native,
            'access_vlan': access,
            'raw_lines': raw,
        }
    return po



def parse_channel_members(lines: List[str]) -> Dict[str, List[dict]]:
    """
    Ищем физические интерфейсы с channel-group N.
    Возвращаем dict: 'N' -> [ { intf, bundle_mode, protocol, descr } ]
    """
    members: Dict[str, List[dict]] = {}
    i = 0
    while i < len(lines):
        m = RE_INTERFACE_PHY_START.match(lines[i])
        if not m:
            i += 1
            continue

        intf = m.group(1)
        i += 1

        ch_id = None
        bundle_mode = None
        proto = None
        descr = None

        while i < len(lines):
            line = lines[i]
            if RE_INTERFACE_PHY_START.match(line) or RE_INTERFACE_VLAN_START.match(line) or RE_INTERFACE_PO_START.match(line) or (line and not line.startswith(' ') and not line.startswith('\t')):
                break

            dm = RE_DESCRIPTION.match(line)
            if dm:
                descr = dm.group(1)

            cm = RE_CHANNEL_GROUP.match(line)
            if cm:
                ch_id = cm.group(1)
                if cm.group(2):
                    bundle_mode = cm.group(2).lower()

            pm = RE_CHANNEL_PROTOCOL.match(line)
            if pm:
                proto = pm.group(1).lower()

            i += 1

        if ch_id:
            members.setdefault(ch_id, []).append({
                'intf': intf,
                'bundle_mode': bundle_mode,
                'protocol': proto,
                'descr': descr,
            })

    # Упорядочим участников по имени интерфейса
    for k in members:
        members[k].sort(key=lambda x: x['intf'])
    return members

# ===================== WRITERS =====================

def write_object_groups(groups: dict, out_dir: Path):
    """
    Каждый object-group в отдельном код-блоке ```
    """
    out_path = out_dir / 'object_groups.txt'
    with out_path.open('w', encoding='utf-8') as f:
        for name, ips in sorted(groups.items()):
            f.write("```\n")
            f.write(f"object-group ip address {name}\n")
            for ip in ips:
                f.write(f"  host-info {ip}\n")
            f.write("```\n\n")

def format_acl_block(acl_name: str, acl_body: List[str]) -> str:
    """
    Делим ACL по КАЖДОЙ строке 'remark ...'.
    Перед ремаркой закрываем код-блок (```), после — новый открываем при первой обычной строке.
    Слово 'remark' в заголовке сохраняем.
    """
    out: list[str] = []

    if not acl_body:
        out.append(f"#### remark {acl_name}")
        out.append("```")
        out.append(f'! (ACL "{acl_name}" не найден в конфиге)')
        out.append("```")
        return "\n".join(out)

    block_open = False
    for line in acl_body:
        stripped = line.strip()
        is_remark = stripped.lower().startswith("remark")
        if is_remark:
            if block_open:
                out.append("```")
                block_open = False
            out.append(f"#### {stripped}")
            continue

        if not block_open:
            out.append("```")
            block_open = True
        out.append(line)

    if block_open:
        out.append("```")

    return "\n".join(out)

def group_interfaces_by_type(interfaces, types_map):
    buckets: dict[str, list[dict]] = {}
    for iface in interfaces:
        tname = match_type_for_network(iface['network'], types_map)
        buckets.setdefault(tname, []).append(iface)
    for tname in buckets:
        buckets[tname].sort(key=lambda x: (int(x['vlan']), int(x['network'].network_address)))
    return buckets

def write_type_reports(interfaces, acls, types_map, out_root: Path):
    """
    Один файл на тип: <type>.md; внутри — секции по подсетям/VLAN с ACL (remark-блоки).
    """
    buckets = group_interfaces_by_type(interfaces, types_map)
    if not buckets:
        return

    out_root.mkdir(parents=True, exist_ok=True)

    for tname, ifaces in buckets.items():
        acl_dir = out_root / "acl"
        acl_dir.mkdir(parents=True, exist_ok=True)
        
        fname = f"{tname.lower()}.md"
        out_path = acl_dir / fname
        
        parts: List[str] = []
        parts.append(f"# {tname} — отчёт по VLAN/подсетям\n")

        # TOC
        parts.append("## Содержание")
        for iface in ifaces:
            net = iface['network']
            parts.append(f"- [Vlan{iface['vlan']} — {net.with_prefixlen}](#vlan{iface['vlan']}-{str(net.network_address)}-{net.prefixlen})")
        parts.append("")

        for iface in ifaces:
            net = iface['network']
            anchor = f"vlan{iface['vlan']}-{str(net.network_address)}-{net.prefixlen}"
            parts.append(f"---\n")
            #parts.append(f"## <a id=\"{anchor}\"></a>Vlan{iface['vlan']} — {net.with_prefixlen}")
            parts.append(f"# {iface['ip']}")
            parts.append("\n## IN")
            if iface['acl_in']:
                parts.append(f"`ip access-list extended {iface['acl_in']}`")
                parts.append(format_acl_block(iface['acl_in'], acls.get(iface['acl_in'], [])))
            else:
                parts.append("_no inbound ACL_")
            parts.append("\n## OUT")
            if iface['acl_out']:
                parts.append(f"`ip access-list extended {iface['acl_out']}`")
                parts.append(format_acl_block(iface['acl_out'], acls.get(iface['acl_out'], [])))
            else:
                parts.append("_no outbound ACL_")
            parts.append("")

        out_path.write_text("\n".join(parts), encoding='utf-8')

def write_portchannels_report(portchannels: Dict[str, dict], members: Dict[str, List[dict]], out_root: Path):
    """
    Генерим out/portchannels.md с разделами по каждому Port-channel.
    """
    if not portchannels and not members:
        return
    path = out_root / "portchannels.md"
    parts: List[str] = []
    parts.append("# Port-Channels — сводка\n")
    # TOC
    ids = sorted(set(portchannels.keys()) | set(members.keys()), key=lambda x: int(x))
    parts.append("## Содержание")
    for pid in ids:
        parts.append(f"- [Port-channel{pid}](#port-channel{pid})")
    parts.append("")

    for pid in ids:
        po = portchannels.get(pid, {
            'name': f"Port-channel{pid}",
            'description': None,
            'mode': None,
            'allowed_vlans': None,
            'allowed_all': False,
            'native_vlan': None,
            'access_vlan': None,
            'raw_lines': []
        })
        mem = members.get(pid, [])

        parts.append(f"---\n")
        parts.append(f"## <a id=\"port-channel{pid}\"></a>{po['name']}")
        if po['description']:
            parts.append(f"- **Description:** {po['description']}")
        else:
            parts.append(f"- **Description:** —")

        # Режим/вланы
        if po['mode'] == 'trunk':
            if po['allowed_all']:
                allowed_str = "all"
            elif po['allowed_vlans'] is None:
                allowed_str = "(не указан)"
            else:
                allowed_str = compress_vlans(po['allowed_vlans']) or "(пусто)"
            native = f"{po['native_vlan']}" if po['native_vlan'] is not None else "—"
            parts.append(f"- **Switchport:** trunk; **allowed VLANs:** {allowed_str}; **native VLAN:** {native}")
        elif po['mode'] == 'access':
            acc = f"{po['access_vlan']}" if po['access_vlan'] is not None else "(не указан)"
            parts.append(f"- **Switchport:** access; **access VLAN:** {acc}")
        else:
            parts.append(f"- **Switchport:** (режим не указан)")

        # Участники
        if mem:
            parts.append("- **Members:**")
            for m in mem:
                bm = m['bundle_mode'] or "—"
                pr = m['protocol'] or "—"
                dd = f" — {m['descr']}" if m['descr'] else ""
                parts.append(f"  - `{m['intf']}` — mode: **{bm}**, proto: **{pr}**{dd}")
        else:
            parts.append("- **Members:** —")

        # Код-блок с конфигом самого Port-channel
        if po['raw_lines']:
            parts.append("\n```")
            parts.append(f"interface {po['name']}")
            parts.extend(po['raw_lines'])
            parts.append("```")
        parts.append("")

    path.write_text("\n".join(parts), encoding='utf-8')

def write_all_vlans_md(interfaces, out_path):
    lines = ["# VLAN SVI — сводка\n"]
    for itf in sorted(interfaces, key=lambda x: int(x['vlan'])):
        net = itf['network'].with_prefixlen
        lines.append(f"### Vlan{itf['vlan']} — {net}")
        lines.append(f"- IP интерфейса: **{itf['ip']}**")
        lines.append("- IN")
        lines.append(f"  - {('ip access-group ' + itf['acl_in'] + ' in') if itf['acl_in'] else '_no inbound ACL_'}")
        lines.append("- OUT")
        lines.append(f"  - {('ip access-group ' + itf['acl_out'] + ' out') if itf['acl_out'] else '_no outbound ACL_'}")
        lines.append("")
    Path(out_path).write_text("\n".join(lines), encoding="utf-8")


# ===================== MAIN =====================

def main():
    ap = argparse.ArgumentParser(
        description="Cisco ACL/VLAN/OBJ-GROUP/PortChannel отчётный парсер (one-file-per-type + portchannels)"
    )
    # Дефолты под твой сценарий:
    ap.add_argument("--config", default="./confs/input.txt", help="Путь к конфигу Cisco (текст). По умолчанию: core.cfg")
    ap.add_argument("--types", default="./json/types.json", help="Путь к types.(json|yaml). По умолчанию: авто (types.json -> types.yaml -> types.yml)")
    ap.add_argument("--out", default="audit_cernel", help="Каталог для результатов. По умолчанию: out")
    ap.add_argument("--debug", dest="debug", action="store_true", default=True, help="Вкл. подробный вывод (по умолчанию ВКЛ)")
    ap.add_argument("--no-debug", dest="debug", action="store_false", help="Выкл. подробный вывод")
    args = ap.parse_args()

    # autodetect types file
    if args.types is None:
        for cand in ("types.json", "types.yaml", "types.yml"):
            if Path(cand).exists():
                args.types = cand
                break
        if args.types is None:
            raise FileNotFoundError("Не найден файл типов. Создайте types.json (или types.yaml/ types.yml) или укажите --types путь явно.")

    cfg_path = Path(args.config)
    types_path = Path(args.types)
    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    lines = [l.rstrip("\n\r") for l in cfg_path.read_text(encoding='utf-8', errors='ignore').splitlines()]

    # Parse all
    obj_groups = parse_object_groups(lines)
    acls = parse_acls(lines)
    global_acl_map = parse_global_access_groups(lines)
    vlan_ifaces = parse_interfaces_vlan(lines, global_acl_map)
    types_map = load_types_map(types_path)
    portchannels = parse_port_channels(lines)
    members = parse_channel_members(lines)

    # Write reports
    write_object_groups(obj_groups, out_dir)
    write_type_reports(vlan_ifaces, acls, types_map, out_dir)
    write_portchannels_report(portchannels, members, out_dir)
    write_all_vlans_md(vlan_ifaces, out_dir / "vlans.md")
    # Stats
    print(f"[OK] object-groups: {len(obj_groups)}")
    print(f"[OK] ACLs total: {len(acls)} (named+numbered)")
    print(f"[OK] Global access-group bindings (VLANs): {len(global_acl_map)}")
    print(f"[OK] Interfaces with IP (SVI): {len(vlan_ifaces)}")
    print(f"[OK] Port-channels: {len(portchannels)}")
    mem_total = sum(len(v) for v in members.values())
    print(f"[OK] Channel members: {mem_total} (across {len(members)} Port-channels)")
    print(f"[OK] Output: {out_dir.resolve()}")

    if args.debug:
        svlans = ", ".join(sorted({i['vlan'] for i in vlan_ifaces})) or "-"
        print(f"[DBG] VLANs parsed: {svlans}")
        miss_in = [i for i in vlan_ifaces if not i['acl_in']]
        miss_out = [i for i in vlan_ifaces if not i['acl_out']]
        print(f"[DBG] VLANs missing IN ACL: {', '.join(i['vlan'] for i in miss_in) or '-'}")
        print(f"[DBG] VLANs missing OUT ACL: {', '.join(i['vlan'] for i in miss_out) or '-'}")
        print(f"[DBG] PO IDs: {', '.join(sorted(portchannels.keys(), key=lambda x: int(x))) or '-'}")

if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"[ERROR] {e}", file=sys.stderr)
        sys.exit(1)
