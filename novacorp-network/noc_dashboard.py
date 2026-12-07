#!/usr/bin/env python3
"""
NovaCorp NOC - panel web de monitoreo de la red (solo lectura).

Corre en PC-ANSIBLE, dentro del repositorio novacorp-network:

    python3 noc_dashboard.py                 # http://<IP de PC-ANSIBLE>:8088
    python3 noc_dashboard.py --port 9000 --interval 20

Qué muestra:
  - Topología con el estado en vivo de cada equipo y enlace.
  - Inventario: modelo, sistema, versión, serie, uptime, CPU y memoria.
  - Tráfico por equipo e interfaz (calculado con los contadores de bytes).
  - Logs de todos los equipos (buffer local de cada uno).
  - Qué está configurado en cada equipo (host_vars) y el estado de OSPF, EIGRP y BGP.
  - Running-config de cada equipo, con contraseñas y claves ocultas.
  - Alertas en vivo (equipos, enlaces y vecinos OSPF/EIGRP/BGP que caen o vuelven).
  - Pruebas (07_verify.yml), detección de cambios manuales (01-06 en --check --diff) y respaldos (08_backup.yml).
  - Historial de respaldos con comparación, ping/traceroute, ruta del tráfico, direccionamiento y revisión de seguridad.

Seguridad:
  - En los equipos solo ejecuta comandos "show" / "print" / "export" / "ping" / "traceroute".
    Los playbooks que lanza son 07_verify (solo lectura), 01-06 con --check (no aplica nada)
    y 08_backup (solo lee y guarda archivos en backups/). Nunca cambia configuración.
  - Las credenciales salen del Vault de Ansible (group_vars/all/vault.yml + ~/.vault_pass).
  - La página pide usuario y contraseña (HTTP Basic). Usuario "noc"; la contraseña se toma de
    NOVACORP_WEB_PASS, si no de ~/.noc_web_pass, y si no existe se genera y se guarda ahí (permiso 600).
  - Mantiene una sola sesión SSH por equipo y la reutiliza, para no llenar los logs de logins.

Solo usa librerías que ya trae Ansible (paramiko, PyYAML, jinja2) y la librería estándar.
"""
import argparse
import ast
import base64
import collections
import concurrent.futures
import configparser
import difflib
import ipaddress
import shutil
import struct
import subprocess
import hmac
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import paramiko
import yaml

try:
    import jinja2
except ImportError:  # pragma: no cover
    jinja2 = None

REPO = Path(__file__).resolve().parent
STATE_DIR = Path(os.path.expanduser("~/.novacorp_noc"))  # eventos y resultados (fuera del repositorio)
PASS_FILE = Path(os.path.expanduser("~/.noc_web_pass"))

# ----------------------------------------------------------------------------
# Topología (posiciones en el dibujo y enlaces físicos/lógicos conocidos)
# ----------------------------------------------------------------------------
POSITIONS = {
    "ISP-A": (300, 70), "ISP-B": (800, 70),
    "EDGE1": (300, 190), "EDGE2": (800, 190),
    "SW-CORE": (550, 310),
    "HQ-R1": (250, 430), "HQ-R2": (550, 430), "BR1": (870, 520),
    "SW-HQ1": (250, 570), "SW-HQ2": (550, 570), "SW-BR": (870, 650),
    "PC-ANSIBLE": (150, 665), "SRV-NTP": (550, 680),
}
EXTERNAL = {
    "ISP-A": {"kind": "isp", "ip": "198.51.100.1", "role": "Proveedor A · AS 65001 (Equipo 1, no administrado)"},
    "ISP-B": {"kind": "isp", "ip": "198.51.100.2", "role": "Proveedor B · AS 65002 (Equipo 1, no administrado)"},
    "PC-ANSIBLE": {"kind": "host", "ip": "10.1.99.10", "role": "Servidor de automatización (este panel)"},
    "SRV-NTP": {"kind": "host", "ip": "10.2.30.10", "role": "Servidor NTP / Syslog"},
}
# a, interfaz de a, b, interfaz de b, etiqueta, tipo
LINKS = [
    ("EDGE1", "ether1", "ISP-A", "", "eBGP · IXP 198.51.100.0/24", "wan"),
    ("EDGE2", "ether1", "ISP-B", "", "eBGP · IXP 198.51.100.0/24", "wan"),
    ("EDGE1", "ether2", "SW-CORE", "Gi1/0/1", "VLAN 100 · OSPF área 0", "lan"),
    ("EDGE2", "ether2", "SW-CORE", "Gi1/0/2", "VLAN 100 · OSPF área 0", "lan"),
    ("HQ-R1", "Gi0/0/0", "SW-CORE", "Gi1/0/3", "VLAN 100 · OSPF área 0", "lan"),
    ("HQ-R2", "Gi0/0/0", "SW-CORE", "Gi1/0/4", "VLAN 100 · OSPF área 0", "lan"),
    ("HQ-R1", "Gi0/0/1", "SW-HQ1", "Gi1/0/1", "Troncal 802.1Q · 10,20,99", "trunk"),
    ("HQ-R2", "Gi0/0/1", "SW-HQ2", "Gi1/0/1", "Troncal 802.1Q · 30,40,70,99", "trunk"),
    ("SW-HQ2", "Gi1/0/4", "BR1", "Gi0/0", "VLAN 70 · EIGRP 100", "lan"),
    ("BR1", "Gi0/1", "SW-BR", "Fa0/1", "Troncal 802.1Q · 50,60,99", "trunk"),
    ("SW-HQ1", "Gi1/0/2", "PC-ANSIBLE", "", "VLAN 99 gestión", "lan"),
    ("SW-HQ2", "Gi1/0/2", "SRV-NTP", "", "VLAN 30 servidores", "lan"),
    ("EDGE1", "Loopback0", "EDGE2", "Loopback0", "iBGP por Loopback", "logical"),
]
ZONES = [
    {"label": "IXP · 198.51.100.0/24", "x": 180, "y": 30, "w": 740, "h": 80, "lx": 550, "ly": 75, "a": "middle"},
    {"label": "Backbone · OSPF área 0 · VLAN 100", "x": 150, "y": 150, "w": 800, "h": 305, "lx": 938, "ly": 445, "a": "end"},
    {"label": "OSPF área 1 · 10.1.0.0/16", "x": 60, "y": 520, "w": 330, "h": 190, "lx": 72, "ly": 538, "a": "start"},
    {"label": "OSPF área 2 · 10.2.0.0/16", "x": 410, "y": 520, "w": 290, "h": 190, "lx": 422, "ly": 538, "a": "start"},
    {"label": "EIGRP AS 100 · sucursal 10.3.0.0/16", "x": 730, "y": 465, "w": 290, "h": 235, "lx": 742, "ly": 483, "a": "start"},
]
# Relaciones de protocolo y cómo se comprueban en vivo: (equipo que mira, tipo, id del vecino)
RELATIONS = [
    {"proto": "OSPF", "a": "HQ-R1", "b": "HQ-R2", "detail": "Área 0 · DR 10.255.0.3 / BDR 10.255.0.4", "check": ("HQ-R1", "ospf", "10.255.0.4")},
    {"proto": "OSPF", "a": "HQ-R1", "b": "EDGE1", "detail": "Área 0 · EDGE prioridad 0 (DROTHER)", "check": ("HQ-R1", "ospf", "10.255.0.1")},
    {"proto": "OSPF", "a": "HQ-R1", "b": "EDGE2", "detail": "Área 0 · EDGE prioridad 0 (DROTHER)", "check": ("HQ-R1", "ospf", "10.255.0.2")},
    {"proto": "OSPF", "a": "HQ-R2", "b": "EDGE1", "detail": "Área 0", "check": ("HQ-R2", "ospf", "10.255.0.1")},
    {"proto": "OSPF", "a": "HQ-R2", "b": "EDGE2", "detail": "Área 0", "check": ("HQ-R2", "ospf", "10.255.0.2")},
    {"proto": "OSPF", "a": "EDGE1", "b": "EDGE2", "detail": "Área 0 · 2-Way entre DROTHER (normal)", "check": ("EDGE1", "ospf", "10.255.0.2")},
    {"proto": "EIGRP", "a": "HQ-R2", "b": "BR1", "detail": "AS 100 · VLAN 70 · 10.9.2.0/30", "check": ("HQ-R2", "eigrp", "10.9.2.2")},
    {"proto": "Redistribución", "a": "HQ-R2", "b": "BR1", "detail": "OSPF ⇄ EIGRP con tags 100/200 (route-maps)", "check": ("HQ-R2", "eigrp", "10.9.2.2")},
    {"proto": "iBGP", "a": "EDGE1", "b": "EDGE2", "detail": "AS 65100 · Loopbacks · MD5 · next-hop self", "check": ("EDGE1", "bgp", "EDGE2-iBGP")},
    {"proto": "eBGP", "a": "EDGE1", "b": "ISP-A", "detail": "AS 65001 · local-pref 200 · MD5", "check": ("EDGE1", "bgp", "ISP-A")},
    {"proto": "eBGP", "a": "EDGE2", "b": "ISP-B", "detail": "AS 65002 · prepend ×3 · MD5", "check": ("EDGE2", "bgp", "ISP-B")},
]

# ----------------------------------------------------------------------------
# Lectura del repositorio Ansible
# ----------------------------------------------------------------------------
def load_yaml(path):
    try:
        return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    except FileNotFoundError:
        return {}


def render_jinja_strings(obj):
    """host_vars puede traer expresiones Jinja (por ejemplo unused_ports); se evalúan aquí."""
    if isinstance(obj, dict):
        return {k: render_jinja_strings(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [render_jinja_strings(v) for v in obj]
    if isinstance(obj, str) and "{{" in obj and jinja2 is not None:
        try:
            out = jinja2.Environment().from_string(obj).render()
            try:
                return ast.literal_eval(out)
            except (ValueError, SyntaxError):
                return out
        except Exception:
            return obj
    return obj


def load_inventory():
    inv = load_yaml(REPO / "inventory.yml")
    hosts, groups = {}, collections.defaultdict(set)

    def walk(node, path):
        node = node or {}
        for h, hv in (node.get("hosts") or {}).items():
            hosts.setdefault(h, dict(hv or {}))
            for g in path:
                groups[h].add(g)
        for g, child in (node.get("children") or {}).items():
            walk(child, path + [g])

    walk(inv.get("all", {}), [])
    for h in hosts:
        hosts[h]["groups"] = sorted(groups[h])
    return hosts


def first_comment(path):
    try:
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.startswith("#"):
                return line.lstrip("# ").strip()
    except FileNotFoundError:
        pass
    return ""


def load_vault():
    """Descifra group_vars/all/vault.yml con la clave de ~/.vault_pass (o la de ansible.cfg)."""
    from ansible.parsing.vault import VaultLib, VaultSecret

    cfg = configparser.ConfigParser()
    cfg.read(REPO / "ansible.cfg")
    pass_file = os.path.expanduser(cfg.get("defaults", "vault_password_file", fallback="~/.vault_pass"))
    pw = Path(pass_file).read_text(encoding="utf-8").strip().encode()
    data = (REPO / "group_vars" / "all" / "vault.yml").read_bytes()
    plain = VaultLib([("default", VaultSecret(pw))]).decrypt(data)
    return yaml.safe_load(plain) or {}


# ----------------------------------------------------------------------------
# Conexiones SSH (una sesión persistente por equipo)
# ----------------------------------------------------------------------------
class CiscoSession:
    PROMPT0 = re.compile(r"[\w.\-()]+[>#]\s*$")

    def __init__(self, host, user, password, enable):
        self.host, self.user, self.password, self.enable = host, user, password, enable
        self.client = self.shell = None
        self.prompt = None

    def _read_until(self, test, timeout):
        buf, end = "", time.time() + timeout
        while time.time() < end:
            if self.shell.recv_ready():
                buf += self.shell.recv(65535).decode("utf-8", "replace")
                if test(buf):
                    return buf
            else:
                if self.shell.closed:
                    raise ConnectionError("sesión cerrada por el equipo")
                time.sleep(0.04)
        raise TimeoutError(f"sin respuesta de {self.host}")

    def connect(self):
        self.close()
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())  # igual que host_key_checking=False
        c.connect(self.host, username=self.user, password=self.password, timeout=10, banner_timeout=20,
                  auth_timeout=20, look_for_keys=False, allow_agent=False)
        self.client = c
        self.shell = c.invoke_shell(width=400, height=2000)
        out = self._read_until(lambda b: self.PROMPT0.search(b.rstrip() + " ") is not None
                               or b.rstrip().endswith(("#", ">")), 20)
        last = out.rstrip().splitlines()[-1].strip()
        if last.endswith(">"):
            self.shell.send("enable\n")
            self._read_until(lambda b: "assword" in b, 10)
            self.shell.send(self.enable + "\n")
            out = self._read_until(lambda b: b.rstrip().endswith("#"), 10)
            last = out.rstrip().splitlines()[-1].strip()
        self.prompt = last
        for cmd in ("terminal length 0", "terminal width 0"):
            self._send(cmd, 15)

    def _send(self, cmd, timeout):
        self.shell.send(cmd + "\n")
        out = self._read_until(lambda b: b.rstrip().endswith(self.prompt), timeout)
        out = out.replace("\r", "")
        lines = out.split("\n")
        if lines and cmd in lines[0]:
            lines = lines[1:]
        if lines and lines[-1].strip() == self.prompt:
            lines = lines[:-1]
        return "\n".join(lines).strip("\n")

    def run(self, cmds, timeout=60):
        if self.shell is None or self.shell.closed:
            self.connect()
        return [self._send(c, timeout) for c in cmds]

    def close(self):
        try:
            if self.client:
                self.client.close()
        except Exception:
            pass
        self.client = self.shell = None


class RouterOSSession:
    def __init__(self, host, user, password):
        self.host, self.user, self.password = host, user, password
        self.client = None

    def connect(self):
        self.close()
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(self.host, username=self.user, password=self.password, timeout=10, banner_timeout=20,
                  auth_timeout=20, look_for_keys=False, allow_agent=False)
        self.client = c

    def run(self, cmds, timeout=60):
        if self.client is None or not self.client.get_transport() or not self.client.get_transport().is_active():
            self.connect()
        out = []
        for cmd in cmds:
            _, so, se = self.client.exec_command(cmd, timeout=timeout)
            txt = so.read().decode("utf-8", "replace") + se.read().decode("utf-8", "replace")
            out.append(txt.replace("\r", "").strip("\n"))
        return out

    def close(self):
        try:
            if self.client:
                self.client.close()
        except Exception:
            pass
        self.client = None


# ----------------------------------------------------------------------------
# Comandos y parsers
# ----------------------------------------------------------------------------
ROS_IFACES = (':foreach i in=[/interface find] do={:put ([/interface get $i name] . "|" . '
              '[/interface get $i rx-byte] . "|" . [/interface get $i tx-byte] . "|" . '
              '[/interface get $i running] . "|" . [/interface get $i disabled] . "|" . '
              '[/interface get $i type] . "|" . [/interface get $i comment])}')
ROS_LOGS = (':foreach i in=[/log find] do={:put ([/log get $i time] . "|" . '
            '[:tostr [/log get $i topics]] . "|" . [/log get $i message])}')
ROS_BGP = (':foreach i in=[/routing bgp peer find] do={:put ([/routing bgp peer get $i name] . "|" . '
           '[/routing bgp peer get $i remote-address] . "|" . [/routing bgp peer get $i remote-as] . "|" . '
           '[/routing bgp peer get $i state] . "|" . [/routing bgp peer get $i prefix-count] . "|" . '
           '[/routing bgp peer get $i uptime])}')
ROS_OSPF = (':foreach i in=[/routing ospf neighbor find] do={:put ([/routing ospf neighbor get $i router-id] . "|" . '
            '[/routing ospf neighbor get $i address] . "|" . [/routing ospf neighbor get $i state] . "|" . '
            '[/routing ospf neighbor get $i interface])}')

SHORT_IF = [("TenGigabitEthernet", "Te"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"),
            ("Port-channel", "Po"), ("Loopback", "Lo")]


def short_if(name):
    for long, short in SHORT_IF:
        if name.startswith(long):
            return short + name[len(long):]
    return name


def is_physical(name, kind="cisco", rtype=""):
    if kind == "ros":
        return rtype == "ether"
    n = short_if(name)
    return n[:2] in ("Gi", "Fa", "Te") and "." not in n


def parse_show_interfaces(txt):
    res = {}
    blocks = re.split(r"\n(?=\S+ is (?:up|down|administratively down))", "\n" + txt)
    for b in blocks:
        m = re.match(r"\s*(\S+) is (up|down|administratively down), line protocol is (\w+)", b)
        if not m:
            continue
        name = m.group(1)
        d = {"name": short_if(name), "admin": "down" if "administratively" in m.group(2) else "up",
             "oper": "up" if m.group(2) == "up" and m.group(3) == "up" else "down"}
        g = re.search(r"Description: (.*)", b)
        d["desc"] = g.group(1).strip() if g else ""
        g = re.search(r"input rate (\d+) bits/sec", b)
        d["in_rate5"] = int(g.group(1)) if g else 0
        g = re.search(r"output rate (\d+) bits/sec", b)
        d["out_rate5"] = int(g.group(1)) if g else 0
        g = re.search(r"(\d+) packets input, (\d+) bytes", b)
        d["rx_bytes"] = int(g.group(2)) if g else None
        g = re.search(r"(\d+) packets output, (\d+) bytes", b)
        d["tx_bytes"] = int(g.group(2)) if g else None
        g = re.search(r"Internet address is (\S+)", b)
        d["ip"] = g.group(1) if g else ""
        g = re.search(r"BW (\d+) Kbit", b)
        d["bw"] = int(g.group(1)) * 1000 if g else 0
        d["physical"] = is_physical(name)
        res[d["name"]] = d
    return res


def parse_ros_ifaces(txt):
    res = {}
    for line in txt.splitlines():
        p = line.split("|")
        if len(p) < 6:
            continue
        name, rx, tx, running, disabled, rtype = p[:6]
        comment = p[6] if len(p) > 6 else ""
        try:
            rx, tx = int(rx), int(tx)
        except ValueError:
            rx = tx = None
        res[name] = {"name": name, "admin": "down" if disabled == "true" else "up",
                     "oper": "up" if running == "true" else "down", "desc": comment,
                     "rx_bytes": rx, "tx_bytes": tx, "in_rate5": 0, "out_rate5": 0, "ip": "",
                     "bw": 1_000_000_000 if rtype == "ether" else 0, "physical": rtype == "ether", "type": rtype}
    return res


def parse_kv(txt):
    d = {}
    for line in txt.splitlines():
        m = re.match(r"\s*([\w\-]+):\s*(.*)$", line)
        if m:
            d[m.group(1)] = m.group(2).strip()
    return d


def parse_cisco_version(txt):
    d = {}
    g = re.search(r"Version ([^\s,]+)", txt)
    d["version"] = g.group(1) if g else ""
    if "IOS XE" in txt or "IOS-XE" in txt:
        d["os"] = "Cisco IOS XE"
    else:
        d["os"] = "Cisco IOS"
    g = re.search(r"(\S+) uptime is (.+)", txt)
    d["uptime"] = g.group(2).strip() if g else ""
    g = (re.search(r"Model [Nn]umber\s*:\s*(\S+)", txt) or re.search(r"^cisco (\S+) .*(?:processor|bytes of memory)", txt, re.M | re.I))
    d["model"] = g.group(1) if g else ""
    g = re.search(r"System [Ss]erial [Nn]umber\s*:\s*(\S+)", txt) or re.search(r"Processor board ID (\S+)", txt)
    d["serial"] = g.group(1) if g else ""
    g = re.search(r"System image file is \"([^\"]+)\"", txt)
    d["image"] = g.group(1) if g else ""
    return d


def parse_cisco_logs(txt):
    out = []
    started = "Log Buffer" not in txt
    for line in txt.splitlines():
        if "Log Buffer" in line:
            started = True
            continue
        if not started or "%" not in line:
            continue
        m = re.match(r"^\s*[*.]?(?:\d+:\s*)?(.*?):\s*%([\w\-]+)-(\d)-([\w\-]+):\s*(.*)$", line)
        if m:
            out.append({"time": m.group(1).strip(), "facility": m.group(2), "sev": int(m.group(3)),
                        "mnemonic": m.group(4), "msg": m.group(5).strip()})
    return out[-150:]


def parse_ros_logs(txt):
    out = []
    for line in txt.splitlines():
        p = line.split("|", 2)
        if len(p) < 3:
            continue
        topics = p[1]
        sev = 3 if "error" in topics or "critical" in topics else 4 if "warning" in topics else 6
        out.append({"time": p[0], "facility": topics.replace(";", ","), "sev": sev, "mnemonic": "", "msg": p[2]})
    return out[-150:]


def parse_ospf_neighbors(txt):
    out = []
    for line in txt.splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\S+)\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)", line)
        if m:
            out.append({"id": m.group(1), "pri": m.group(2), "state": m.group(3), "addr": m.group(4), "iface": m.group(5)})
    return out


def parse_eigrp_neighbors(txt):
    out = []
    for line in txt.splitlines():
        m = re.match(r"^\s*\d+\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+\d+\s+(\S+)", line)
        if m:
            out.append({"id": m.group(1), "addr": m.group(1), "iface": m.group(2), "state": "UP " + m.group(3)})
    return out


def parse_ros_table(txt, keys):
    out = []
    for line in txt.splitlines():
        p = line.split("|")
        if len(p) >= len(keys):
            out.append(dict(zip(keys, p)))
    return out


SECRET_RE = [
    (re.compile(r"^(\s*(?:username \S+ .*?)?(?:secret|password)\s+(?:\d+\s+)?)\S+.*$", re.M), r"\1<oculto>"),
    (re.compile(r"^(\s*enable (?:secret|password)\s+(?:\d+\s+)?)\S+.*$", re.M), r"\1<oculto>"),
    (re.compile(r"^(\s*neighbor \S+ password\s+(?:\d+\s+)?)\S+.*$", re.M), r"\1<oculto>"),
    (re.compile(r"^(\s*snmp-server (?:user|community)\s+)\S+.*$", re.M), r"\1<oculto>"),
    (re.compile(r"^(\s*key-string\s+(?:\d+\s+)?)\S+.*$", re.M), r"\1<oculto>"),
    (re.compile(r"((?:tcp-md5-key|password|authentication-password|encryption-password|secret)=)(\"[^\"]*\"|\S+)"), r"\1<oculto>"),
]


def sanitize(txt):
    for rx, rep in SECRET_RE:
        txt = rx.sub(rep, txt)
    return txt


MONTHS = {m: i for i, m in enumerate(["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"], 1)}


def log_key(t):
    """Clave para ordenar logs de Cisco ("Dec  5 02:14:41.740") y RouterOS ("dec/05 02:10:59" o "02:10:59")."""
    t = t.strip().lower().lstrip("*.")
    m = re.match(r"([a-z]{3})[\s/]+(\d+)\s+(\d+):(\d+):(\d+)", t)
    if m:
        return (MONTHS.get(m.group(1), 0), int(m.group(2)), int(m.group(3)), int(m.group(4)), int(m.group(5)))
    m = re.match(r"(\d+):(\d+):(\d+)", t)
    if m:
        now = time.localtime()
        return (now.tm_mon, now.tm_mday, int(m.group(1)), int(m.group(2)), int(m.group(3)))
    return (0, 0, 0, 0, 0)


# ----------------------------------------------------------------------------
# Equipos y recolección
# ----------------------------------------------------------------------------
HISTORY = 120  # puntos por serie (120 × intervalo)


def rsa_bits(show_ip_ssh):
    """Tamaño de la llave RSA a partir de la llave pública que muestra 'show ip ssh'."""
    m = re.search(r"ssh-rsa ([A-Za-z0-9+/=\s]+)", show_ip_ssh)
    if not m:
        return 0
    try:
        blob = base64.b64decode("".join(m.group(1).split()) + "==")
        pos, parts = 0, []
        for _ in range(3):
            n = struct.unpack(">I", blob[pos:pos + 4])[0]
            parts.append(blob[pos + 4:pos + 4 + n])
            pos += 4 + n
        return int.from_bytes(parts[2], "big").bit_length()
    except Exception:
        return 0


VOLATILE = re.compile(r"^(! Last configuration change|! NVRAM config last updated|Current configuration :|Building configuration|"
                      r"ntp clock-period|# \w{3}/\d\d/\d{4}|# software id|# model =|# serial number)")


SENSITIVE_ATTR = re.compile(r" (authentication-password|encryption-password|tcp-md5-key|password|secret)=\S+")


def clean_config(txt):
    """Configuración comparable: sin secretos (ni siquiera ocultos) y sin líneas que cambian solas."""
    return [SENSITIVE_ATTR.sub("", l.rstrip()) for l in sanitize(txt).replace("\r", "").splitlines()
            if not VOLATILE.match(l.strip())]


class Events:
    """Alertas: se guardan en ~/.novacorp_noc/events.jsonl para que sobrevivan a un reinicio."""

    def __init__(self):
        STATE_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.file = STATE_DIR / "events.jsonl"
        self.lock = threading.Condition()  # notify_all() despierta a las páginas abiertas (SSE)
        self.tick = 0
        self.items = collections.deque(maxlen=1000)
        self.next_id = 1
        if self.file.exists():
            lines = self.file.read_text(encoding="utf-8").splitlines()[-1000:]
            for line in lines:
                try:
                    e = json.loads(line)
                    self.items.append(e)
                    self.next_id = max(self.next_id, e["id"] + 1)
                except Exception:
                    pass
            self.file.write_text("".join(json.dumps(e, ensure_ascii=False) + "\n" for e in self.items), encoding="utf-8")

    def add(self, level, device, msg, kind="estado"):
        with self.lock:
            e = {"id": self.next_id, "ts": int(time.time()), "level": level, "device": device, "msg": msg, "kind": kind}
            self.next_id += 1
            self.items.append(e)
            with open(self.file, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(e, ensure_ascii=False) + "\n")
            self.lock.notify_all()
        return e

    def poke(self):
        """Algo cambió en el estado (aunque no sea alerta): avisa a las páginas."""
        with self.lock:
            self.tick += 1
            self.lock.notify_all()

    def since(self, i, limit=400):
        return [e for e in self.items if e["id"] > i][-limit:]


class Jobs:
    """Ejecuta playbooks de Ansible en segundo plano y lee sus resultados (callback ansible.posix.jsonl)."""

    KINDS = {
        "verify": ("Pruebas automáticas", ["playbooks/07_verify.yml"]),
        "drift": ("Cambios manuales (--check --diff)",
                  ["--check", "--diff"] + [f"playbooks/0{i}_{n}.yml" for i, n in
                                           [(1, "base"), (2, "l2"), (3, "ospf"), (4, "eigrp"), (5, "bgp_nat"), (6, "services")]]),
        "backup": ("Respaldo de configuraciones", ["playbooks/08_backup.yml"]),
    }

    def __init__(self, events):
        self.events = events
        self.lock = threading.Lock()
        self.current = None
        self.last = {}
        for k in self.KINDS:
            f = STATE_DIR / f"job_{k}.json"
            if f.exists():
                try:
                    self.last[k] = json.loads(f.read_text(encoding="utf-8"))
                except Exception:
                    pass

    def summary(self):
        out = {}
        for k in self.KINDS:
            j = self.last.get(k)
            if j:
                out[k] = {x: j.get(x) for x in ("status", "started", "ended", "play", "task", "ntasks", "title")}
                out[k]["tests_ok"] = sum(1 for t in j.get("tests", []) if t["ok"])
                out[k]["tests_total"] = len(j.get("tests", []))
                out[k]["hosts_changed"] = sum(1 for v in j.get("changes", {}).values() if v)
        return out

    def start(self, kind):
        if kind not in self.KINDS:
            raise ValueError("tarea desconocida")
        with self.lock:
            if self.current and self.current["status"] == "running":
                raise RuntimeError(f"Ya hay una tarea en curso: {self.current['title']}")
            title, args = self.KINDS[kind]
            job = {"kind": kind, "title": title, "status": "running", "started": int(time.time()), "ended": None,
                   "play": "", "task": "", "ntasks": 0, "tests": [], "changes": {}, "failures": [], "stats": {},
                   "stderr": "", "cmd": "ansible-playbook " + " ".join(args)}
            self.current = job
            self.last[kind] = job
        threading.Thread(target=self._run, args=(job, args), daemon=True).start()
        return job

    def _run(self, job, args):
        env = dict(os.environ, ANSIBLE_STDOUT_CALLBACK="ansible.posix.jsonl", ANSIBLE_NOCOLOR="1",
                   ANSIBLE_FORCE_COLOR="0", ANSIBLE_DEPRECATION_WARNINGS="False", ANSIBLE_RETRY_FILES_ENABLED="False")
        exe = shutil.which("ansible-playbook") or "ansible-playbook"
        try:
            proc = subprocess.Popen([exe] + args, cwd=REPO, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    text=True, encoding="utf-8", errors="replace")
            err_lines = collections.deque(maxlen=40)
            threading.Thread(target=lambda: [err_lines.append(l.rstrip()) for l in proc.stderr], daemon=True).start()
            for line in proc.stdout:
                try:
                    ev = json.loads(line)
                except ValueError:
                    continue
                self._event(job, ev)
            rc = proc.wait()
            job["stderr"] = "\n".join(err_lines)
            st = job["stats"]
            bad = any(v.get("failures") or v.get("unreachable") for v in st.values())
            job["status"] = "ok" if rc == 0 and not bad else "failed"
            job["rc"] = rc
        except Exception as e:
            job["status"] = "failed"
            job["stderr"] = f"{type(e).__name__}: {e}"
        job["ended"] = int(time.time())
        (STATE_DIR / f"job_{job['kind']}.json").write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
        if job["kind"] == "verify":
            ok = sum(1 for t in job["tests"] if t["ok"])
            self.events.add("ok" if ok == len(job["tests"]) and job["tests"] else "warning", "Ansible",
                            f"Pruebas terminadas: {ok}/{len(job['tests'])} correctas", "ansible")
        elif job["kind"] == "drift":
            n = sum(1 for v in job["changes"].values() if v)
            self.events.add("ok" if n == 0 else "warning", "Ansible",
                            "Sin cambios manuales: la red coincide con el repositorio" if n == 0 else
                            f"Cambios manuales detectados en {n} equipo(s)", "ansible")
        else:
            self.events.add("ok" if job["status"] == "ok" else "warning", "Ansible",
                            "Respaldo completado" if job["status"] == "ok" else "El respaldo terminó con errores", "ansible")

    def _event(self, job, ev):
        name = ev.get("_event", "")
        if name == "v2_playbook_on_play_start":
            job["play"] = (ev.get("play") or {}).get("name", "")
        elif name in ("v2_playbook_on_task_start", "v2_playbook_on_handler_task_start"):
            job["task"] = (ev.get("task") or {}).get("name", "")
            job["ntasks"] += 1
        elif name.startswith("v2_runner_on_") and not name.startswith("v2_runner_on_start"):
            task = (ev.get("task") or {}).get("name", "")
            for host, res in (ev.get("hosts") or {}).items():
                action = str(res.get("action", ""))
                failed = bool(res.get("failed")) or name in ("v2_runner_on_failed", "v2_runner_on_unreachable")
                if action.endswith("assert"):
                    job["tests"].append({"play": job["play"], "task": task, "host": host, "ok": not failed,
                                         "msg": str(res.get("msg", ""))[:400]})
                elif failed and name != "v2_runner_on_skipped":
                    job["failures"].append({"play": job["play"], "task": task, "host": host,
                                            "msg": sanitize(str(res.get("msg", "")))[:500]})
                internal = action.split(".")[-1] in ("template", "copy", "file", "set_fact", "debug", "tempfile", "stat")
                if job["kind"] == "drift" and res.get("changed") and name == "v2_runner_on_ok" and not internal:
                    lines = []
                    for k in ("updates", "commands"):
                        if isinstance(res.get(k), list):
                            lines += [str(x) for x in res[k]]
                            break
                    for r in res.get("results", []) if isinstance(res.get("results"), list) else []:
                        if r.get("changed"):
                            it = r.get("item")
                            desc = it.get("desc") if isinstance(it, dict) else None
                            lines.append(desc or (it if isinstance(it, str) else json.dumps(it, ensure_ascii=False))[:200])
                    if isinstance(res.get("diff"), dict) and res["diff"].get("prepared"):
                        lines += str(res["diff"]["prepared"]).splitlines()
                    if res.get("_ansible_no_log") or res.get("censored"):
                        lines = ["(contenido oculto: la tarea maneja contraseñas o claves)"]
                    job["changes"].setdefault(host, []).append({"play": job["play"], "task": task,
                                                                "lines": [sanitize(l) for l in lines][:200]})
                else:
                    job["changes"].setdefault(host, job["changes"].get(host, []))
        elif name == "v2_playbook_on_stats":
            job["stats"] = ev.get("stats", {})




class Device:
    def __init__(self, name, hv, inv, creds):
        self.name = name
        self.ip = inv.get("ansible_host", "")
        self.groups = inv.get("groups", [])
        self.kind = "ros" if "edge" in self.groups else "cisco"
        self.dtype = "switch" if "switches" in self.groups else "router"
        self.hv = hv
        self.role = first_comment(REPO / "host_vars" / f"{name}.yml")
        if self.kind == "ros":
            self.sess = RouterOSSession(self.ip, "admin+cet511w4098h", creds.get("vault_routeros_password", ""))
        else:
            self.sess = CiscoSession(self.ip, "admin", creds.get("vault_admin_password", ""),
                                     creds.get("vault_enable_secret", ""))
        self.lock = threading.Lock()
        self.status, self.error, self.last_ok, self.latency = "desconocido", "", 0, None
        self.ifaces, self._prev = {}, {}
        self.hist = collections.defaultdict(lambda: collections.deque(maxlen=HISTORY))
        self.total = collections.deque(maxlen=HISTORY)
        self.info, self.logs, self.proto = {}, [], {}
        self.details, self.details_ts = None, 0
        self.ros_ips = {}
        self._seen_logs, self._logs_primed = set(), False
        self.ping_fail, self.ping_ever, self.ping_ms = 0, False, None

    # -- ejecución con reconexión
    def run(self, cmds, timeout=60, wait=True):
        if not self.lock.acquire(blocking=wait):
            return None  # la sesión está ocupada (otra consulta larga); se intenta en la siguiente vuelta
        try:
            try:
                return self.sess.run(cmds, timeout)
            except Exception:
                self.sess.close()
                return self.sess.run(cmds, timeout)
        finally:
            self.lock.release()

    # -- ping (no abre sesión ni deja logs en el equipo)
    def ping(self):
        t0 = time.time()
        ok = subprocess.run(["ping", "-c", "1", "-W", "1", "-q", self.ip], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL).returncode == 0
        if ok:
            self.ping_fail, self.ping_ever, self.ping_ms = 0, True, round((time.time() - t0) * 1000)
            return True
        self.ping_fail += 1
        if self.ping_ever and self.ping_fail >= 2 and self.status == "up":
            self.status, self.error = "down", "No responde a ping (2 intentos seguidos)"
            self.sess.close()
        return False

    # -- estado rápido: solo up/down de interfaces y vecinos de protocolo (cada pocos segundos)
    def poll_status(self):
        if self.status == "down" and self.ping_ever and self.ping_fail:
            return  # sigue sin ping: no gastar tiempo en SSH
        t0 = time.time()
        try:
            if self.kind == "ros":
                out = self.run([ROS_IFACES, ROS_BGP, ROS_OSPF], 20, wait=False)
                if out is None:
                    return
                for n, f in parse_ros_ifaces(out[0]).items():
                    if n in self.ifaces:
                        self.ifaces[n]["oper"], self.ifaces[n]["admin"] = f["oper"], f["admin"]
                self.proto = {"bgp": parse_ros_table(out[1], ["name", "addr", "asn", "state", "prefixes", "uptime"]),
                              "ospf": parse_ros_table(out[2], ["id", "addr", "state", "iface"])}
            else:
                cmds = ["show interfaces | include line protocol"]
                if self.dtype == "router":
                    cmds += ["show ip ospf neighbor", "show ip eigrp neighbors"]
                out = self.run(cmds, 20, wait=False)
                if out is None:
                    return
                for m in re.finditer(r"^(\S+) is (up|down|administratively down), line protocol is (\w+)", out[0], re.M):
                    f = self.ifaces.get(short_if(m.group(1)))
                    if f is not None:
                        f["admin"] = "down" if "administratively" in m.group(2) else "up"
                        f["oper"] = "up" if m.group(2) == "up" and m.group(3) == "up" else "down"
                if self.dtype == "router":
                    self.proto = {"ospf": parse_ospf_neighbors(out[1]), "eigrp": parse_eigrp_neighbors(out[2])}
            now = time.time()
            self.latency = round((now - t0) * 1000)
            if self.ifaces:  # el primer muestreo completo lo hace poll_fast
                self.status, self.error, self.last_ok = "up", "", now
        except Exception as e:
            self.status, self.error = "down", f"{type(e).__name__}: {e}"

    # -- encuesta rápida: interfaces y tráfico
    def poll_fast(self):
        t0 = time.time()
        try:
            if self.status == "down" and self.ping_ever and self.ping_fail:
                return
            if self.kind == "ros":
                out = self.run([ROS_IFACES, ROS_BGP, ROS_OSPF])
                ifs = parse_ros_ifaces(out[0])
                for n, ip in self.ros_ips.items():
                    if n in ifs:
                        ifs[n]["ip"] = ip
                self.proto = {"bgp": parse_ros_table(out[1], ["name", "addr", "asn", "state", "prefixes", "uptime"]),
                              "ospf": parse_ros_table(out[2], ["id", "addr", "state", "iface"])}
            elif self.dtype == "router":
                out = self.run(["show interfaces", "show ip ospf neighbor", "show ip eigrp neighbors"], 90)
                ifs = parse_show_interfaces(out[0])
                self.proto = {"ospf": parse_ospf_neighbors(out[1]), "eigrp": parse_eigrp_neighbors(out[2])}
            else:
                ifs = parse_show_interfaces(self.run(["show interfaces"], 90)[0])
            now = time.time()
            tot_in = tot_out = 0
            for n, d in ifs.items():
                prev = self._prev.get(n)
                rin = rout = None
                if prev and d["rx_bytes"] is not None and prev[1] is not None:
                    dt = now - prev[0]
                    if dt > 0 and d["rx_bytes"] >= prev[1] and d["tx_bytes"] >= prev[2]:
                        rin = (d["rx_bytes"] - prev[1]) * 8 / dt
                        rout = (d["tx_bytes"] - prev[2]) * 8 / dt
                if rin is None:
                    rin, rout = (float(d["in_rate5"]), float(d["out_rate5"])) if prev is None else (0.0, 0.0)
                d["in_bps"], d["out_bps"] = round(rin), round(rout)
                self._prev[n] = (now, d["rx_bytes"], d["tx_bytes"])
                self.hist[n].append((int(now), d["in_bps"], d["out_bps"]))
                if d["physical"]:
                    tot_in += rin
                    tot_out += rout
            self.total.append((int(now), round(tot_in), round(tot_out)))
            self.ifaces = ifs
            self.status, self.error, self.last_ok = "up", "", now
        except Exception as e:  # equipo caído o sin acceso
            self.status, self.error = "down", f"{type(e).__name__}: {e}"

    # -- encuesta lenta: versión, recursos, logs y vecinos de protocolo
    def poll_slow(self):
        """Devuelve los logs nuevos de severidad 0-3 (para las alertas)."""
        try:
            if self.kind == "ros":
                res, rb, logs, bgp, ospf, ips = self.run(["/system resource print", "/system routerboard print",
                                                          ROS_LOGS, ROS_BGP, ROS_OSPF, "/ip address print terse"])
                r, b = parse_kv(res), parse_kv(rb)
                try:
                    mem = 100 - round(100 * self._bytes(r.get("free-memory")) / self._bytes(r.get("total-memory")))
                except Exception:
                    mem = None
                self.info = {"os": "MikroTik RouterOS", "version": r.get("version", ""), "uptime": r.get("uptime", ""),
                             "model": b.get("model", r.get("board-name", "")), "serial": b.get("serial-number", ""),
                             "cpu": r.get("cpu-load", "").replace("%", ""), "mem": mem,
                             "arch": r.get("architecture-name", "")}
                self.logs = parse_ros_logs(logs)
                for line in ips.splitlines():
                    m = re.search(r"address=(\S+).*interface=(\S+)", line)
                    if m:
                        self.ros_ips[m.group(2)] = m.group(1)
                        if m.group(2) in self.ifaces:
                            self.ifaces[m.group(2)]["ip"] = m.group(1)
            else:
                cmds = ["show version", "show logging", "show processes cpu | include CPU utilization",
                        "show processes memory | include Processor"]
                out = self.run(cmds, 60)
                info = parse_cisco_version(out[0])
                g = re.search(r"five seconds: (\d+)%", out[2])
                info["cpu"] = g.group(1) if g else ""
                g = re.search(r"Total:\s*(\d+)\s+Used:\s*(\d+)", out[3])
                info["mem"] = round(100 * int(g.group(2)) / int(g.group(1))) if g else None
                self.info = info
                self.logs = parse_cisco_logs(out[1])
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"
            return []
        new = []
        for l in self.logs:
            key = (l["time"], l["msg"])
            if key not in self._seen_logs:
                self._seen_logs.add(key)
                if self._logs_primed and l["sev"] <= 3:
                    new.append(l)
        self._logs_primed = True
        return new

    # -- búsqueda de ruta hacia un destino (para "Ruta del tráfico")
    def route_lookup(self, dst):
        if self.kind == "ros":
            txt = self.run(["/ip route print terse where active=yes"])[0]
            best, best_len, best_line = None, -1, ""
            for line in txt.splitlines():
                m = re.search(r"dst-address=(\S+)", line)
                if not m:
                    continue
                try:
                    net = ipaddress.ip_network(m.group(1), strict=False)
                except ValueError:
                    continue
                if dst in net and net.prefixlen > best_len:
                    best, best_len, best_line = net, net.prefixlen, line
            if best is None:
                return {"route": "", "text": "Sin ruta", "nexthop": None, "iface": "", "attached": False, "drop": True}
            flags = (re.match(r"\s*\d+\s+([A-Za-z]+)\s", best_line) or re.match(r"()", "")).group(1)
            gw = (re.search(r"gateway=(\S+)", best_line) or re.match(r"()", "")).group(1)
            via = (re.search(r"reachable via\s+(\S+)", best_line) or re.match(r"()", "")).group(1)
            is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", gw))
            drop = "B" in flags or "type=blackhole" in best_line
            return {"route": str(best), "text": re.sub(r"\s+", " ", best_line.strip()),
                    "nexthop": gw if is_ip and not drop else None, "iface": via or ("" if is_ip else gw),
                    "attached": ("C" in flags) and not drop, "drop": drop}
        cef, rt = self.run([f"show ip cef {dst}", f"show ip route {dst}"], 30)
        m = re.search(r"nexthop (\d+\.\d+\.\d+\.\d+) (\S+)", cef) or re.search(r"via (\d+\.\d+\.\d+\.\d+), (\S+)", cef)
        route = (re.match(r"\s*(\d+\.\d+\.\d+\.\d+/\d+)", cef) or re.match(r"()", "")).group(1)
        text = "\n".join(l for l in rt.splitlines() if l.strip())[:900]
        if m:
            return {"route": route, "text": text, "nexthop": m.group(1), "iface": short_if(m.group(2).rstrip(",")),
                    "attached": False, "drop": False}
        a = re.search(r"attached to (\S+)", cef) or re.search(r"directly connected(?: via)? (\S+)", cef)
        if a:
            return {"route": route, "text": text, "nexthop": None, "iface": short_if(a.group(1).rstrip(",")),
                    "attached": True, "drop": False}
        if "receive" in cef:
            return {"route": route, "text": text, "nexthop": None, "iface": "", "attached": True, "drop": False, "local": True}
        return {"route": route, "text": text or cef, "nexthop": None, "iface": "", "attached": False, "drop": True}

    # -- ping / traceroute (Diagnóstico)
    def diag(self, kind, target, source=""):
        ip = str(ipaddress.ip_address(target))  # valida: solo una IP, nada más
        src = ""
        if source:
            if self.kind == "ros":
                src = " src-address=" + str(ipaddress.ip_address(source))
            else:
                if source not in self.ifaces:
                    raise ValueError("interfaz de origen desconocida")
                src = " source " + source
        if self.kind == "ros":
            cmd = f"/ping {ip} count=5{src}" if kind == "ping" else f"/tool traceroute {ip} count=1 max-hops=15{src}"
        else:
            cmd = f"ping {ip} repeat 5{src}" if kind == "ping" else f"traceroute {ip} numeric timeout 1 probe 1 ttl 1 15{src}"
        t0 = time.time()
        out = self.run([cmd], 150)[0]
        return {"cmd": cmd, "output": out, "ms": round((time.time() - t0) * 1000)}

    # -- revisión de seguridad
    def audit(self, gv):
        checks = []

        def add(name, ok, detail=""):
            checks.append({"name": name, "ok": ok, "detail": detail})

        if self.kind == "ros":
            cfg, svcs, md5 = self.run(["/export terse hide-sensitive",
                                       ':foreach s in=[/ip service find] do={:put ([/ip service get $s name]."|".[/ip service get $s disabled]."|".[:tostr [/ip service get $s address]])}',
                                       ':put [:len [/routing bgp peer find where tcp-md5-key!=""]]'], 120)
            sv = {}
            for line in svcs.splitlines():
                parts = line.strip().split("|")
                if len(parts) == 3:
                    sv[parts[0]] = (parts[1] == "true", parts[2])
            for svc in ("telnet", "ftp", "www", "www-ssl", "api", "api-ssl"):
                ok = sv.get(svc, (False, ""))[0]
                add(f"Servicio {svc} apagado", ok, "" if ok else "sigue habilitado")
            mg = gv.get("mgmt_prefix", "10.1.99.0/24")
            ssh_addr = sv.get("ssh", (False, ""))[1]
            add("SSH limitado a la red de gestión", mg in ssh_addr, ssh_addr.replace(";", ", ") or "sin restricción")
            add("SSH con cifrado fuerte", "strong-crypto=yes" in cfg)
            wd, wa = sv.get("winbox", (False, ""))
            extra = [a for a in re.split(r"[;,]", wa) if a and a != mg]
            lab = " (acceso de laboratorio, edge_lab_access)" if any("192.168.88." in a for a in extra) else ""
            add("Winbox apagado o solo desde gestión", bool(wd or (wa and not extra)),
                "" if wd or not extra else "abierto a " + ", ".join(extra) + lab)
            add("Firewall input con drop all", re.search(r"chain=input comment=\"IN: drop all\"|chain=input action=drop comment=\"IN: drop all\"", cfg) is not None)
            add("Firewall forward con drop all", "FWD: drop all" in cfg)
            add("Comunidad SNMP public deshabilitada", re.search(r"/snmp community set \[ find default=yes \].*read-access=no", cfg) is not None)
            add("SNMPv3 cifrado (authPriv)", re.search(r"/snmp community add .*security=private", cfg) is not None)
            add("Bandwidth-test apagado", "/tool bandwidth-server set enabled=no" in cfg)
            add("MAC server solo en MGMT", "/tool mac-server set allowed-interface-list=MGMT" in cfg)
            add("NTP hacia " + gv.get("ntp_server", ""), gv.get("ntp_server", "-") in cfg)
            add("Syslog remoto", "target=remote" in cfg)
            npeer = cfg.count("/routing bgp peer add")
            nmd5 = int(md5.strip()) if md5.strip().isdigit() else 0
            add("MD5 en todas las sesiones BGP", npeer > 0 and nmd5 >= npeer, f"{nmd5}/{npeer} sesiones con clave")
        else:
            cfg, ssh = self.run(["show running-config", "show ip ssh"], 120)
            blocks = collections.defaultdict(str)
            curb = None
            for line in cfg.splitlines():
                if line and not line.startswith(" "):
                    curb = line.strip()
                elif curb:
                    blocks[curb] += line + "\n"
            add("SSH versión 2", "ip ssh version 2" in cfg or "SSH Enabled - version 2.0" in ssh)
            bits = rsa_bits(ssh)
            add("Llave RSA de 2048 bits o más", bits >= 2048 if bits else None, f"{bits} bits" if bits else "no se pudo leer")
            add("service password-encryption", "\nservice password-encryption" in cfg)
            add("enable secret (no enable password)", "enable secret" in cfg and "\nenable password" not in cfg)
            add("Usuario local con secret", re.search(r"^username \S+ .*secret", cfg, re.M) is not None)
            add("Banner MOTD", "banner motd" in cfg)
            add("Sin búsqueda DNS", re.search(r"no ip domain[ -]lookup", cfg) is not None)
            add("Servidor HTTP apagado", "no ip http server" in cfg or re.search(r"^ip http server", cfg, re.M) is None,
                "ip http server activo" if re.search(r"^ip http server", cfg, re.M) else "")
            vty = [b for k, b in blocks.items() if k.startswith("line vty")]
            add("VTY solo SSH", bool(vty) and all("transport input ssh" in b for b in vty), f"{len(vty)} bloques de líneas VTY")
            add("ACL VTY-SSH en todas las VTY", bool(vty) and all("access-class VTY-SSH in" in b for b in vty))
            add("login local en las VTY", bool(vty) and all("login local" in b for b in vty))
            add("ACL VTY-SSH definida", "ip access-list standard VTY-SSH" in cfg)
            add("SNMPv3 authPriv", re.search(r"snmp-server group \S+ v3 priv", cfg) is not None)
            add("Sin comunidades SNMP v1/v2c", re.search(r"^snmp-server community", cfg, re.M) is None)
            add("NTP hacia " + gv.get("ntp_server", ""), f"ntp server {gv.get('ntp_server')}" in cfg)
            add("Syslog remoto", f"logging host {gv.get('syslog_server')}" in cfg)
            hv = self.hv
            if hv.get("trunk_ports"):
                bad = [p["name"] for p in hv["trunk_ports"] if "switchport trunk native vlan 999" not in blocks.get(f"interface {p['name']}", "")]
                add("Troncales con VLAN nativa 999", not bad, ", ".join(bad))
            if hv.get("user_ports"):
                bad = [p["name"] for p in hv["user_ports"] if "spanning-tree bpduguard enable" not in blocks.get(f"interface {p['name']}", "")]
                add("BPDU Guard en puertos de usuario", not bad, ", ".join(bad))
                bad = [p["name"] for p in hv["user_ports"] if "switchport port-security\n" not in blocks.get(f"interface {p['name']}", "") + "\n"]
                add("Port-security en puertos de usuario", not bad, ", ".join(bad))
            if isinstance(hv.get("unused_ports"), list):
                bad = [x for x in hv["unused_ports"] if " shutdown" not in blocks.get(f"interface {x}", "")]
                add("Puertos sin uso apagados", not bad, f"{len(hv['unused_ports']) - len(bad)}/{len(hv['unused_ports'])} apagados")
            if any(i.get("native") for i in hv.get("interfaces", [])):
                add("Subinterfaz nativa 999 sin IP", "encapsulation dot1Q 999 native" in cfg)
        okc = [c for c in checks if c["ok"] is not None]
        score = round(100 * sum(1 for c in okc if c["ok"]) / len(okc)) if okc else 0
        return {"score": score, "checks": checks}

    @staticmethod
    def _bytes(s):
        m = re.match(r"([\d.]+)\s*(KiB|MiB|GiB|B)?", s or "")
        mult = {"KiB": 1024, "MiB": 1024 ** 2, "GiB": 1024 ** 3}.get(m.group(2), 1)
        return float(m.group(1)) * mult

    # -- detalle bajo demanda (pestañas del equipo)
    def get_details(self, refresh=False):
        if self.details and not refresh and time.time() - self.details_ts < 120:
            return self.details
        if self.kind == "ros":
            sections = [("Direcciones IP", "/ip address print"), ("Rutas", "/ip route print"),
                        ("Vecinos OSPF", "/routing ospf neighbor print"), ("Interfaces OSPF", "/routing ospf interface print"),
                        ("Pares BGP", "/routing bgp peer print status"), ("Anuncios BGP", "/routing bgp advertisements print"),
                        ("Filtros BGP", "/routing filter print"), ("NAT", "/ip firewall nat print stats"),
                        ("Firewall", "/ip firewall filter print stats"), ("Servicios", "/ip service print"),
                        ("NTP", "/system ntp client print"), ("SNMP", "/snmp print")]
            cfg_cmd = "/export terse hide-sensitive"
        else:
            common = [("Interfaces", "show ip interface brief"), ("Vecinos CDP", "show cdp neighbors"),
                      ("NTP", "show ntp associations"), ("SNMP", "show snmp group"), ("Usuarios conectados", "show users")]
            if self.dtype == "router":
                sections = common + [("Tabla de rutas", "show ip route"), ("Protocolos", "show ip protocols"),
                                     ("Vecinos OSPF", "show ip ospf neighbor"), ("Interfaces OSPF", "show ip ospf interface brief"),
                                     ("Vecinos EIGRP", "show ip eigrp neighbors"), ("Topología EIGRP", "show ip eigrp topology"),
                                     ("ACL", "show access-lists"), ("Route-maps", "show route-map"),
                                     ("DHCP", "show ip dhcp pool"), ("QoS", "show policy-map interface")]
            else:
                sections = common + [("VLAN", "show vlan brief"), ("Troncales", "show interfaces trunk"),
                                     ("Spanning-tree", "show spanning-tree summary"), ("Raíz STP", "show spanning-tree root"),
                                     ("Puertos", "show interfaces status"), ("Port-security", "show port-security"),
                                     ("Tabla MAC", "show mac address-table"), ("ACL", "show access-lists")]
            cfg_cmd = "show running-config"
        outs = self.run([c for _, c in sections] + [cfg_cmd], 120)
        self.details = {"sections": [{"title": t, "cmd": c, "out": sanitize(o)} for (t, c), o in zip(sections, outs[:-1])],
                        "config": sanitize(outs[-1]), "ts": int(time.time())}
        self.details_ts = time.time()
        return self.details

    # -- lo que está configurado según host_vars
    def features(self, gv):
        hv, f = self.hv, []
        if "ospf" in hv:
            areas = sorted({str(n["area"]) for n in hv["ospf"].get("networks", [])})
            pr = list((hv.get("dr_priority") or {}).values())
            f.append({"k": "OSPF", "v": f"Proceso {hv['ospf'].get('process', 1)} · áreas {', '.join(areas)}"
                                         + (f" · prioridad {pr[0]}" if pr else "")
                                         + (" · resumen " + ", ".join(r["net"] + "/16" for r in hv["ospf"].get("area_ranges", [])) if hv["ospf"].get("area_ranges") else "")})
            if hv["ospf"].get("redistribute"):
                f.append({"k": "Redistribución", "v": "; ".join(hv["ospf"]["redistribute"] + hv.get("eigrp", {}).get("redistribute", []))})
        if self.kind == "ros":
            f.append({"k": "OSPF", "v": f"Área 0 · prioridad 0 · default E1 métrica {hv.get('ospf_default_metric')}"})
        if "eigrp" in hv:
            nets = ", ".join(n["net"] for n in hv["eigrp"].get("networks", []))
            f.append({"k": "EIGRP", "v": f"AS {hv['eigrp']['asn']} · redes {nets}"
                                          + (" · resumen 10.3.0.0/16" if hv["eigrp"].get("summaries") else "")})
        if "bgp_peer" in hv:
            p = hv["bgp_peer"]
            f.append({"k": "BGP", "v": f"AS {gv.get('bgp_asn')} · eBGP {p['name']} (AS {p['asn']}) · iBGP {hv['ibgp_peer']['name']} · "
                                        f"anuncia {gv.get('public_block')} + {hv.get('own_prefix')} · {hv['in_policy']['comment']} · {hv['out_aggregate']['comment']}"})
            f.append({"k": "NAT", "v": f"srcnat 10.0.0.0/8 → pool {hv.get('nat_pool')}"})
            f.append({"k": "Firewall", "v": "input y forward con drop all; SSH/SNMP solo desde 10.1.99.0/24"})
        if hv.get("route_maps"):
            f.append({"k": "Route-maps", "v": ", ".join(sorted({r["name"] for r in hv["route_maps"]}))})
        if hv.get("switch_vlans"):
            f.append({"k": "VLAN", "v": ", ".join(f"{v['vlan_id']} {v['name']}" for v in hv["switch_vlans"])})
        if hv.get("stp_root_vlans"):
            f.append({"k": "STP", "v": f"Rapid-PVST · raíz de VLAN {hv['stp_root_vlans']} (prioridad {hv.get('stp_root_priority')})"})
        if hv.get("trunk_ports"):
            f.append({"k": "Troncales", "v": "; ".join(f"{p['name']} ({p['allowed']}, nativa 999)" for p in hv["trunk_ports"])})
        if hv.get("user_ports"):
            f.append({"k": "Port-security", "v": "; ".join(f"{p['name']} VLAN {p['vlan']}" for p in hv["user_ports"])
                                                  + " · máx 2 MAC, sticky, restrict, PortFast + BPDU Guard"})
        if hv.get("unused_ports"):
            n = len(hv["unused_ports"]) if isinstance(hv["unused_ports"], list) else "varios"
            f.append({"k": "Puertos sin uso", "v": f"{n} puertos apagados (PUERTO_SIN_USO)"})
        if hv.get("dhcp"):
            f.append({"k": "DHCP", "v": ", ".join(f"{p['name']} {p['network']}" for p in hv["dhcp"]["pools"])})
        if hv.get("qos_config"):
            f.append({"k": "QoS", "v": "policy-map BR_HACIA_HQ · 10 % prioridad a SSH/SNMP"})
        if hv.get("extra_acls"):
            f.append({"k": "ACL", "v": ", ".join(a["name"] for a in hv["extra_acls"])})
        if hv.get("static_routes"):
            f.append({"k": "Estáticas", "v": "; ".join(hv["static_routes"])})
        snmp = gv.get("snmp", {})
        f.append({"k": "Gestión", "v": f"NTP/Syslog {gv.get('ntp_server')} · SNMPv3 {snmp.get('user')} authPriv · SSH solo desde {gv.get('mgmt_prefix')}"})
        return f

    def summary(self, gv):
        ifs = {}
        for n, d in self.ifaces.items():
            ifs[n] = {k: d.get(k) for k in ("name", "admin", "oper", "desc", "ip", "in_bps", "out_bps", "bw", "physical")}
        last = self.total[-1] if self.total else (0, 0, 0)
        return {"name": self.name, "ip": self.ip, "kind": self.kind, "type": self.dtype, "groups": self.groups,
                "role": self.role, "status": self.status, "error": self.error, "last_ok": int(self.last_ok),
                "latency": self.latency, "info": self.info, "ifaces": ifs, "in_bps": last[1], "out_bps": last[2],
                "total": list(self.total), "proto": self.proto, "features": self.features(gv),
                "log_counts": {"err": sum(1 for l in self.logs if l["sev"] <= 3),
                               "warn": sum(1 for l in self.logs if l["sev"] == 4)}}


class Monitor:
    def __init__(self, interval):
        self.interval = interval
        self.gv = load_yaml(REPO / "group_vars" / "all" / "main.yml")
        inv = load_inventory()
        creds = load_vault()
        self.devices = {}
        for name, iv in inv.items():
            hv = render_jinja_strings(load_yaml(REPO / "host_vars" / f"{name}.yml"))
            self.devices[name] = Device(name, hv, iv, creds)
        del creds
        self.pool = concurrent.futures.ThreadPoolExecutor(max_workers=max(4, len(self.devices) * 2))
        self.started = time.time()
        self.cycle = 0
        self.events = Events()
        self.jobs = Jobs(self.events)
        self._snap = None
        self._snap_lock = threading.Lock()
        self.status_every, self.ping_every = 2, 2
        self.fast_pool = concurrent.futures.ThreadPoolExecutor(max_workers=len(self.devices) * 2)
        self.audit_cache, self.audit_lock = None, threading.Lock()
        self._build_ip_maps()

    def start(self):
        threading.Thread(target=self.loop, daemon=True).start()
        threading.Thread(target=self.ping_loop, daemon=True).start()
        threading.Thread(target=self.status_loop, daemon=True).start()

    def ping_loop(self):
        """Cada 2 s: ping a todos. Un equipo que no responde 2 veces seguidas se marca caído (~4 s)."""
        while True:
            t0 = time.time()
            try:
                was = {n: d.status for n, d in self.devices.items()}
                res = dict(zip(self.devices, self.fast_pool.map(lambda d: d.ping(), self.devices.values())))
                for n, d in self.devices.items():
                    if res[n] and was[n] == "down":
                        self.fast_pool.submit(self._revive, d)  # volvió el ping: confirmar por SSH ya
                self.detect_changes()
            except Exception as e:
                print("error en ping:", e, file=sys.stderr)
            time.sleep(max(0.2, self.ping_every - (time.time() - t0)))

    def _revive(self, d):
        d.ping_fail = 0
        d.poll_fast()
        self.detect_changes()

    def status_loop(self):
        """Cada 3 s: up/down de interfaces y vecinos OSPF/EIGRP/BGP por la sesión SSH ya abierta."""
        while True:
            t0 = time.time()
            try:
                list(self.fast_pool.map(lambda d: d.poll_status(), [d for d in self.devices.values() if d.ifaces]))
                self.status_ms = round((time.time() - t0) * 1000)
                self.detect_changes()
            except Exception as e:
                print("error en estado:", e, file=sys.stderr)
            time.sleep(max(0.5, self.status_every - (time.time() - t0)))

    def loop(self):
        while True:
            t0 = time.time()
            try:
                list(self.pool.map(lambda d: d.poll_fast(), self.devices.values()))
                self.detect_changes()
                if self.cycle % max(1, round(120 / self.interval)) == 0:
                    ups = [d for d in self.devices.values() if d.status == "up"]
                    for d, new in zip(ups, self.pool.map(lambda d: d.poll_slow(), ups)):
                        for l in new or []:
                            self.events.add("warning", d.name, f"Log {l['facility']}-{l['sev']}-{l['mnemonic']}: {l['msg']}"[:300], "log")
                if self.cycle % max(1, round(900 / self.interval)) == 1:
                    self.pool.submit(self.run_audit)
            except Exception as e:  # nunca detener el ciclo de muestreo
                print("error en el ciclo:", e, file=sys.stderr)
            self.cycle += 1
            time.sleep(max(1, self.interval - (time.time() - t0)))

    # -- alertas: compara el estado actual con el del ciclo anterior
    def snapshot(self):
        snap = {"dev": {}, "if": {}, "rel": {}}
        for n, d in self.devices.items():
            snap["dev"][n] = d.status
            if d.status == "up":
                for i, f in d.ifaces.items():
                    if f.get("physical") and f.get("admin") == "up":
                        snap["if"][(n, i)] = (f["oper"], f.get("desc", ""))
        for r in self.relations():
            snap["rel"][(r["proto"], r["a"], r["b"])] = (r["ok"], r["state"])
        return snap

    def detect_changes(self):
        with self._snap_lock:
            self._detect_changes()

    def _detect_changes(self):
        new = self.snapshot()
        old, self._snap = self._snap, new
        if old is None:
            return
        if old != new:
            self.events.poke()
        for n, st in new["dev"].items():
            was = old["dev"].get(n)
            if was == "up" and st == "down":
                self.events.add("critical", n, f"{n} dejó de responder ({self.devices[n].error[:120]})")
            elif was == "down" and st == "up":
                self.events.add("ok", n, f"{n} volvió a responder")
        for k, (oper, desc) in new["if"].items():
            prev = old["if"].get(k)
            if prev and prev[0] != oper:
                lvl = "ok" if oper == "up" else "critical"
                self.events.add(lvl, k[0], f"Interfaz {k[1]}{' (' + desc + ')' if desc else ''} {'subió' if oper == 'up' else 'bajó'}")
        for k, (ok, state) in new["rel"].items():
            prev = old["rel"].get(k)
            if prev and prev[0] is not None and ok is not None and prev[0] != ok:
                lvl = "ok" if ok else "critical"
                self.events.add(lvl, k[1], f"{k[0]} {k[1]} ⇄ {k[2]} {'se restableció' if ok else 'cayó'} (estado: {state})", "protocolo")

    # -- direccionamiento a partir de host_vars
    def _build_ip_maps(self):
        self.subnets, self.ip_owner = [], {}
        for n, d in self.devices.items():
            hv = d.hv
            items = []
            for i in hv.get("interfaces", []):
                if i.get("ip"):
                    items.append((i["name"], i["ip"].replace(" ", "/"), i.get("dot1q"), i.get("description", ""), i.get("acl_in", "")))
            if d.kind == "ros":
                items += [("Loopback0", f"{hv.get('router_id')}/32", None, "Loopback0 / router-id", ""),
                          ("ether1", hv.get("ixp_address", ""), None, "IXP (proveedor)", ""),
                          ("ether2", hv.get("backbone_address", ""), None, "Backbone VLAN 100", "")]
            if hv.get("mgmt_svi"):
                m = hv["mgmt_svi"]
                items.append((m["name"], m["ip"].replace(" ", "/"), None, m.get("description", ""), ""))
            for name, ipm, vlan, desc, acl in items:
                try:
                    ipi = ipaddress.ip_interface(ipm)
                except ValueError:
                    continue
                iname = name if d.kind == "ros" else short_if(name)
                self.ip_owner[ipi.ip] = (n, iname)
                self.subnets.append({"device": n, "iface": iname, "ip": str(ipi.ip), "net": ipi.network,
                                     "vlan": vlan, "desc": desc, "acl": acl, "dtype": d.dtype})
        for n, e in EXTERNAL.items():
            self.ip_owner.setdefault(ipaddress.ip_address(e["ip"]), (n, ""))

    def trunk_switch(self, dev, iface):
        parent = short_if(iface).split(".")[0]
        for a, ai, b, bi, lab, kind in LINKS:
            if a == dev and ai == parent and b in self.devices:
                return b
            if b == dev and bi == parent and a in self.devices:
                return a
        return None

    def addressing(self):
        rows = []
        vlan_names = {}
        for d in self.devices.values():
            for v in d.hv.get("switch_vlans", []):
                vlan_names[(d.name, v["vlan_id"])] = v["name"]
        dhcp = {}
        for d in self.devices.values():
            for p in (d.hv.get("dhcp") or {}).get("pools", []):
                dhcp[str(ipaddress.ip_network(p["network"].replace(" ", "/"), strict=False))] = p["name"]
        for s in self.subnets:
            d = self.devices[s["device"]]
            f = d.ifaces.get(s["iface"]) or {}
            sw = self.trunk_switch(s["device"], s["iface"]) if s["vlan"] else None
            kind = ("Loopback" if s["net"].prefixlen == 32 else "Gestión de switch" if s["dtype"] == "switch"
                    else "VLAN" if s["vlan"] else "Enlace")
            rows.append({"device": s["device"], "iface": s["iface"], "vlan": s["vlan"] or "",
                         "name": vlan_names.get((sw, s["vlan"]), "") if sw else "", "desc": s["desc"],
                         "network": str(s["net"]), "ip": s["ip"], "kind": kind, "switch": sw or "",
                         "oper": f.get("oper", ""), "dhcp": dhcp.get(str(s["net"]), ""), "acl": s["acl"]})
        public = [{"what": "Bloque público de NovaCorp", "value": self.gv.get("public_block", ""), "where": "Anunciado por EDGE1 y EDGE2"}]
        for n in ("EDGE1", "EDGE2"):
            hv = self.devices[n].hv if n in self.devices else {}
            if hv:
                public.append({"what": f"/25 propio de {n}", "value": hv.get("own_prefix", ""), "where": f"Anunciado solo por {n}"})
                public.append({"what": f"Pool NAT de {n}", "value": hv.get("nat_pool", ""), "where": "srcnat 10.0.0.0/8 → IXP"})
                public.append({"what": f"IXP de {n}", "value": hv.get("ixp_address", ""), "where": f"eBGP con {hv.get('bgp_peer', {}).get('name', '')}"})
        return {"rows": rows, "public": public}

    # -- ruta del tráfico: salto por salto con la tabla de rutas real
    def phys_path(self, a, b):
        adj = collections.defaultdict(list)
        for x, xi, y, yi, lab, kind in LINKS:
            if kind != "logical":
                adj[x].append(y)
                adj[y].append(x)
        prev, q = {a: None}, collections.deque([a])
        while q:
            u = q.popleft()
            if u == b:
                break
            for v in adj[u]:
                if v not in prev:
                    prev[v] = u
                    q.append(v)
        if b not in prev:
            return [a, b]
        path, u = [], b
        while u is not None:
            path.append(u)
            u = prev[u]
        return path[::-1]

    def where_is(self, ip):
        """Router que atiende una IP y el switch/host por donde entra."""
        owner = self.ip_owner.get(ip)
        host = owner[0] if owner and owner[0] in EXTERNAL else None
        if owner and owner[0] in self.devices:
            d = self.devices[owner[0]]
            if d.dtype == "switch":
                gw = ipaddress.ip_address(d.hv.get("default_gateway", "0.0.0.0"))
                o2 = self.ip_owner.get(gw)
                return (o2[0] if o2 else None), owner[0], None
            return owner[0], None, None
        best = None
        for s in self.subnets:
            if s["dtype"] == "router" and s["net"].prefixlen < 32 and ip in s["net"]:
                if best is None or s["net"].prefixlen > best["net"].prefixlen:
                    best = s
        if not best:
            return None, None, host
        return best["device"], self.trunk_switch(best["device"], best["iface"]) if best["vlan"] else None, host

    def trace(self, src, dst):
        s, t = ipaddress.ip_address(src), ipaddress.ip_address(dst)
        r0, sw0, h0 = self.where_is(s)
        if not r0:
            raise ValueError("No sé qué router atiende la IP de origen (usa una IP de una VLAN o de un equipo).")
        hops, visited, cur = [], set(), r0
        end_note = ""
        for _ in range(12):
            if cur in visited:
                end_note = "Bucle de enrutamiento detectado"
                break
            visited.add(cur)
            res = self.devices[cur].route_lookup(t)
            hops.append({"device": cur, **res})
            if res.get("drop"):
                end_note = "El router descarta el paquete (sin ruta o ruta a Null0/blackhole)"
                break
            if res.get("attached") or res.get("local"):
                end_note = "Destino conectado directamente a " + cur
                break
            nh = ipaddress.ip_address(res["nexthop"])
            owner = self.ip_owner.get(nh)
            if owner and owner[0] in self.devices:
                cur = owner[0]
                continue
            if owner and owner[0] in EXTERNAL:
                hops.append({"device": owner[0], "route": "", "text": EXTERNAL[owner[0]]["role"], "nexthop": None,
                             "iface": "", "attached": False, "drop": False, "external": True})
                end_note = f"Sale a Internet por {owner[0]}"
            else:
                end_note = f"Siguiente salto {nh} fuera de la red administrada"
            break
        # camino físico (incluye switches) para dibujarlo
        nodes = []
        if h0:
            nodes.append(h0)
        if sw0:
            nodes.append(sw0)
        l3 = [h["device"] for h in hops]
        seq = nodes + l3
        last = hops[-1] if hops else {}
        if last.get("attached") and not last.get("local"):
            sw = self.trunk_switch(last["device"], last.get("iface", ""))
            if sw:
                seq.append(sw)
            t_owner = self.ip_owner.get(t)
            if t_owner and t_owner[0] in EXTERNAL:
                seq.append(t_owner[0])
        full = []
        for x in seq:
            if not full:
                full.append(x)
            elif x != full[-1]:
                if x in EXTERNAL and x.startswith("ISP") and full[-1] in ("EDGE1", "EDGE2"):
                    full.append(x)  # ambos EDGE comparten el segmento del IXP
                else:
                    full += self.phys_path(full[-1], x)[1:]
        links = [[full[i], full[i + 1]] for i in range(len(full) - 1)]
        return {"src": str(s), "dst": str(t), "hops": hops, "nodes": full, "links": links, "note": end_note,
                "first": r0, "src_switch": sw0}

    # -- revisión de seguridad
    def run_audit(self):
        with self.audit_lock:
            res = {}
            ups = [d for d in self.devices.values() if d.status == "up"]

            def one(d):
                try:
                    return d.name, d.audit(self.gv)
                except Exception as e:
                    return d.name, {"score": 0, "checks": [], "error": f"{type(e).__name__}: {e}"}

            for name, r in self.pool.map(one, ups):
                res[name] = r
            self.audit_cache = {"ts": int(time.time()), "devices": res}
            return self.audit_cache

    # -- respaldos
    def backups(self):
        base = REPO / "backups"
        dates = sorted([p.name for p in base.iterdir() if p.is_dir()], reverse=True) if base.exists() else []
        files = {d: sorted(f.stem for f in (base / d).iterdir() if f.suffix in (".cfg", ".rsc")) for d in dates}
        return {"dates": dates, "files": files}

    def backup_text(self, device, which):
        if which == "actual":
            d = self.devices[device]
            return d.get_details(refresh=True)["config"]
        if not re.match(r"^\d{4}-\d{2}-\d{2}$", which):
            raise ValueError("fecha inválida")
        for ext in (".cfg", ".rsc"):
            f = REPO / "backups" / which / f"{device}{ext}"
            if f.exists():
                return f.read_text(encoding="utf-8", errors="replace")
        raise FileNotFoundError(f"No hay respaldo de {device} del {which}")

    def backup_diff(self, device, a, b):
        if device not in self.devices:
            raise ValueError("equipo desconocido")
        ta, tb = clean_config(self.backup_text(device, a)), clean_config(self.backup_text(device, b))
        lines = list(difflib.unified_diff(ta, tb, fromfile=f"{device} {a}", tofile=f"{device} {b}", n=3, lineterm=""))
        add = sum(1 for l in lines if l.startswith("+") and not l.startswith("+++"))
        rem = sum(1 for l in lines if l.startswith("-") and not l.startswith("---"))
        return {"lines": lines, "added": add, "removed": rem, "a": a, "b": b, "device": device}

    def relations(self):
        out = []
        for r in RELATIONS:
            dev, kind, peer = r["check"]
            d = self.devices.get(dev)
            state, ok = "sin datos", None
            if d and d.proto.get(kind) is not None:
                ok = False
                state = "no encontrado"
                for n in d.proto.get(kind, []):
                    if peer in (n.get("id"), n.get("name"), n.get("addr")):
                        state = n.get("state", "")
                        s = state.lower()
                        ok = ("full" in s or "2-way" in s or "2way" in s or "established" in s or s.startswith("up"))
                        break
            out.append({**{k: v for k, v in r.items() if k != "check"}, "state": state, "ok": ok})
        return out

    def state(self):
        devs = {n: d.summary(self.gv) for n, d in self.devices.items()}
        return {"ts": int(time.time()), "interval": self.interval, "devices": devs, "relations": self.relations(),
                "external": EXTERNAL, "positions": POSITIONS, "links": LINKS, "zones": ZONES,
                "events": list(self.events.items)[-60:], "event_max": self.events.next_id - 1,
                "detect": {"ping": self.ping_every, "status": self.status_every, "status_ms": getattr(self, "status_ms", None)},
                "jobs": self.jobs.summary(), "job_running": bool(self.jobs.current and self.jobs.current["status"] == "running"),
                "audit_score": (round(sum(v["score"] for v in self.audit_cache["devices"].values()) /
                                      max(1, len(self.audit_cache["devices"]))) if self.audit_cache else None)}

    def logs(self):
        out = []
        for d in self.devices.values():
            for l in d.logs:
                out.append({**l, "device": d.name})
        out.sort(key=lambda l: log_key(l["time"]), reverse=True)  # más recientes primero
        return out


# ----------------------------------------------------------------------------
# Servidor web
# ----------------------------------------------------------------------------
MON = None
WEB_USER, WEB_PASS = "noc", ""


class Handler(BaseHTTPRequestHandler):
    server_version = "NovaCorpNOC/1.0"

    def log_message(self, fmt, *args):  # silencioso
        pass

    def _auth(self):
        h = self.headers.get("Authorization", "")
        if h.startswith("Basic "):
            try:
                u, _, p = base64.b64decode(h[6:]).decode().partition(":")
                if hmac.compare_digest(u, WEB_USER) and hmac.compare_digest(p, WEB_PASS):
                    return True
            except Exception:
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="NovaCorp NOC"')
        self.end_headers()
        return False

    def _send(self, body, ctype="application/json", code=200):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not self._auth():
            return
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/":
                self._send(PAGE, "text/html")
            elif u.path == "/api/state":
                self._send(json.dumps(MON.state()))
            elif u.path == "/api/logs":
                self._send(json.dumps(MON.logs()))
            elif u.path.startswith("/api/history/"):
                d = MON.devices.get(u.path.split("/")[-1])
                if not d:
                    return self._send('{"error":"no existe"}', code=404)
                self._send(json.dumps({n: list(h) for n, h in d.hist.items()}))
            elif u.path == "/api/stream":
                return self.stream()
            elif u.path == "/api/events":
                self._send(json.dumps(MON.events.since(int(q.get("since", ["0"])[0] or 0))))
            elif u.path.startswith("/api/jobs/"):
                k = u.path.split("/")[-1]
                self._send(json.dumps(MON.jobs.last.get(k) or {}))
            elif u.path == "/api/addressing":
                self._send(json.dumps(MON.addressing()))
            elif u.path == "/api/path":
                self._send(json.dumps(MON.trace(q.get("src", [""])[0], q.get("dst", [""])[0])))
            elif u.path == "/api/audit":
                if "refresh" in q or MON.audit_cache is None:
                    MON.run_audit()
                self._send(json.dumps(MON.audit_cache))
            elif u.path == "/api/backups":
                self._send(json.dumps(MON.backups()))
            elif u.path == "/api/backup_diff":
                self._send(json.dumps(MON.backup_diff(q.get("device", [""])[0], q.get("a", [""])[0], q.get("b", [""])[0])))
            elif u.path.startswith("/api/device/"):
                d = MON.devices.get(u.path.split("/")[-1])
                if not d:
                    return self._send('{"error":"no existe"}', code=404)
                det = d.get_details(refresh="refresh" in q)
                self._send(json.dumps({**det, "hostvars": yaml.safe_dump(d.hv, allow_unicode=True, sort_keys=False)}))
            else:
                self._send('{"error":"no encontrado"}', code=404)
        except (ValueError, FileNotFoundError) as e:
            self._send(json.dumps({"error": str(e)}), code=400)
        except Exception as e:
            self._send(json.dumps({"error": f"{type(e).__name__}: {e}"}), code=500)

    def stream(self):
        """Mantiene la conexión abierta y empuja cada alerta o cambio de estado al instante."""
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        ev = MON.events
        last_id, last_tick = ev.next_id - 1, ev.tick
        try:
            self.wfile.write(b"retry: 2000\n\n")
            self.wfile.flush()
            while True:
                with ev.lock:
                    ev.lock.wait(timeout=15)
                    new = [e for e in ev.items if e["id"] > last_id]
                    tick = ev.tick
                msg = ""
                for e in new:
                    msg += "event: ev\ndata: " + json.dumps(e, ensure_ascii=False) + "\n\n"
                    last_id = e["id"]
                if tick != last_tick or new:
                    last_tick = tick
                    msg += "event: change\ndata: {}\n\n"
                if not msg:
                    msg = ": sigo aqui\n\n"  # mantiene viva la conexión
                self.wfile.write(msg.encode("utf-8"))
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def do_POST(self):
        if not self._auth():
            return
        # Protección CSRF: un sitio ajeno no puede mandar este encabezado sin permiso del navegador
        if self.headers.get("X-NOC") != "1":
            return self._send('{"error":"falta el encabezado X-NOC"}', code=403)
        u = urlparse(self.path)
        try:
            n = min(int(self.headers.get("Content-Length", "0") or 0), 10000)
            body = json.loads(self.rfile.read(n) or b"{}")
            if u.path.startswith("/api/jobs/"):
                job = MON.jobs.start(u.path.split("/")[-1])
                self._send(json.dumps({"ok": True, "started": job["started"]}))
            elif u.path == "/api/diag":
                d = MON.devices.get(body.get("device", ""))
                if not d:
                    raise ValueError("equipo desconocido")
                if body.get("kind") not in ("ping", "traceroute"):
                    raise ValueError("solo ping o traceroute")
                self._send(json.dumps(d.diag(body["kind"], body.get("target", ""), body.get("source", ""))))
            else:
                self._send('{"error":"no encontrado"}', code=404)
        except RuntimeError as e:
            self._send(json.dumps({"error": str(e)}), code=409)
        except (ValueError, FileNotFoundError) as e:
            self._send(json.dumps({"error": str(e)}), code=400)
        except Exception as e:
            self._send(json.dumps({"error": f"{type(e).__name__}: {e}"}), code=500)


PAGE = r"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>NovaCorp NOC</title>
<style>
:root{--bg:#0a1020;--panel:#111a2e;--panel2:#16213a;--line:#24324f;--ink:#e6edf7;--mut:#8a9bb8;--acc:#2dd4bf;--blue:#60a5fa;
--ok:#34d399;--warn:#fbbf24;--err:#f87171;--vio:#a78bfa}
*{box-sizing:border-box}html,body{margin:0;height:100%;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",Inter,system-ui,sans-serif}
a{color:var(--acc)}
.app{display:grid;grid-template-columns:230px 1fr;height:100vh}
aside{background:#0c1426;border-right:1px solid var(--line);padding:18px 14px;display:flex;flex-direction:column;gap:6px}
.brand{display:flex;gap:10px;align-items:center;margin:0 6px 18px}.brand .logo{width:34px;height:34px;border-radius:9px;background:linear-gradient(135deg,var(--acc),var(--blue));display:grid;place-items:center;font-weight:800;color:#06202a}
.brand b{display:block;font-size:15px}.brand span{font-size:11.5px;color:var(--mut)}
.nav button{all:unset;display:flex;gap:10px;align-items:center;padding:9px 12px;border-radius:8px;color:var(--mut);cursor:pointer;font-weight:600}
.nav button:hover{background:var(--panel)}.nav button.on{background:var(--panel2);color:var(--ink);box-shadow:inset 3px 0 0 var(--acc)}
.nav svg{width:18px;height:18px;stroke:currentColor;fill:none;stroke-width:1.8}
aside .foot{margin-top:auto;font-size:11.5px;color:var(--mut);padding:0 6px}
main{overflow:auto;padding:22px 26px}
header{display:flex;align-items:center;gap:14px;margin-bottom:18px}header h1{font-size:20px;margin:0}
header .sub{color:var(--mut);font-size:12.5px}.spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:6px;padding:3px 10px;border-radius:99px;font-size:12px;font-weight:600;background:var(--panel2);border:1px solid var(--line)}
.dot{width:8px;height:8px;border-radius:50%;display:inline-block}.up{background:var(--ok)}.down{background:var(--err)}.unk{background:var(--mut)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:14px 16px}.kpi .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.kpi .v{font-size:24px;font-weight:700;margin-top:4px}.kpi .s{color:var(--mut);font-size:12px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px;margin-bottom:16px}
.card h2{font-size:15px;margin:0 0 12px;display:flex;align-items:center;gap:8px}
table{width:100%;border-collapse:collapse;font-size:13px}th{text-align:left;color:var(--mut);font-weight:600;font-size:11.5px;text-transform:uppercase;letter-spacing:.05em;padding:8px;border-bottom:1px solid var(--line)}
td{padding:8px;border-bottom:1px solid #1b2742;vertical-align:top}tr.click{cursor:pointer}tr.click:hover td{background:#152038}
.mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:12.5px}
.tag{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11.5px;font-weight:600;background:#1c2a47;color:#bcd0ee;margin:1px 3px 1px 0}
.t-OSPF{background:#123a4a;color:#7ee0f5}.t-EIGRP{background:#3a2a12;color:#f5c27e}.t-BGP,.t-eBGP,.t-iBGP{background:#2c1f4a;color:#c4b0ff}
.t-Redistribución{background:#3a1f2e;color:#ffb0cf}.t-NAT{background:#183a2a;color:#8ff0bd}
.sev0,.sev1,.sev2,.sev3{background:#4a1d1d;color:#ffb4b4}.sev4{background:#4a3a12;color:#ffd98a}.sev5{background:#123a4a;color:#9fe3f5}.sev6,.sev7{background:#1c2a47;color:#bcd0ee}
#topo{width:100%;height:auto;background:radial-gradient(circle at 50% 0,#13203a,#0b1222);border-radius:12px;border:1px solid var(--line)}
.node{cursor:pointer}.node:hover rect{stroke:var(--acc)}
.grid2{display:grid;grid-template-columns:2fr 1fr;gap:16px}@media(max-width:1200px){.grid2{grid-template-columns:1fr}}
.small{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px}
.mini{background:var(--panel2);border:1px solid var(--line);border-radius:10px;padding:12px;cursor:pointer}.mini:hover{border-color:var(--acc)}
.mini .h{display:flex;justify-content:space-between;align-items:center;font-weight:700}.mini .r{color:var(--mut);font-size:12px}
.chart{width:100%;height:auto;display:block}.spark{width:100%;height:46px}
input,select{background:var(--panel2);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 10px;font:inherit}
.btn{all:unset;cursor:pointer;background:var(--panel2);border:1px solid var(--line);padding:6px 12px;border-radius:8px;font-weight:600;font-size:13px}.btn:hover{border-color:var(--acc)}
.drawer{position:fixed;top:0;right:0;width:min(980px,92vw);height:100vh;background:#0d1528;border-left:1px solid var(--line);transform:translateX(100%);transition:transform .25s;z-index:20;display:flex;flex-direction:column;box-shadow:-20px 0 40px #0008}
.drawer.open{transform:none}.drawer .top{padding:18px 22px;border-bottom:1px solid var(--line);display:flex;gap:12px;align-items:center}
.drawer .top h2{margin:0;font-size:19px}.drawer .body{overflow:auto;padding:18px 22px;flex:1}
.tabs{display:flex;gap:4px;padding:0 22px;border-bottom:1px solid var(--line);flex-wrap:wrap}.tabs button{all:unset;cursor:pointer;padding:10px 12px;color:var(--mut);font-weight:600;border-bottom:2px solid transparent}
.tabs button.on{color:var(--ink);border-color:var(--acc)}
pre{background:#0a1122;border:1px solid var(--line);border-radius:10px;padding:12px;overflow:auto;max-height:520px;margin:0 0 14px;font:12.3px/1.45 "Cascadia Mono",Consolas,monospace;color:#cfe0f5}
.kv{display:grid;grid-template-columns:160px 1fr;gap:6px 14px;font-size:13.5px}.kv div:nth-child(odd){color:var(--mut)}
.bar{height:6px;border-radius:4px;background:#1c2a47;overflow:hidden;margin-top:6px}.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--acc),var(--blue))}
.muted{color:var(--mut)}.err{color:var(--err)}.ok{color:var(--ok)}
.legend{display:flex;gap:14px;flex-wrap:wrap;font-size:12px;color:var(--mut);margin-top:8px}.legend i{display:inline-block;width:18px;height:3px;vertical-align:middle;margin-right:5px}
.spin{display:inline-block;width:14px;height:14px;border:2px solid var(--line);border-top-color:var(--acc);border-radius:50%;animation:s 1s linear infinite;vertical-align:-2px}@keyframes s{to{transform:rotate(360deg)}}
.nav .grp{font-size:10.5px;text-transform:uppercase;letter-spacing:.09em;color:#5d6f90;margin:12px 12px 4px;font-weight:700}
.nav .badge{margin-left:auto;background:var(--err);color:#fff;border-radius:99px;font-size:11px;padding:0 7px;line-height:18px}
aside{overflow:auto}
#toasts{position:fixed;right:18px;bottom:18px;display:flex;flex-direction:column;gap:8px;z-index:40;max-width:420px}
.toast{background:#101a30;border:1px solid var(--line);border-left:4px solid var(--blue);border-radius:10px;padding:10px 14px;box-shadow:0 8px 30px #0009;font-size:13px;animation:tin .25s}
@keyframes tin{from{transform:translateY(12px);opacity:0}}
.lv-critical{border-left-color:var(--err)!important}.lv-warning{border-left-color:var(--warn)!important}.lv-ok{border-left-color:var(--ok)!important}
.ev{display:grid;grid-template-columns:92px 120px 1fr;gap:10px;padding:9px 10px;border-bottom:1px solid #1b2742;align-items:center}
.ev .lvl{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 8px;border-radius:6px;text-align:center}
.L-critical{background:#4a1d1d;color:#ffb4b4}.L-warning{background:#4a3a12;color:#ffd98a}.L-ok{background:#123a2a;color:#8ff0bd}.L-info{background:#1c2a47;color:#bcd0ee}
.btn.pri{background:linear-gradient(135deg,#14b8a6,#2563eb);border-color:transparent;color:#fff}.btn[disabled]{opacity:.5;pointer-events:none}
.row{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:12px}
.prog{height:8px;border-radius:5px;background:#1c2a47;overflow:hidden}.prog i{display:block;height:100%;background:linear-gradient(90deg,var(--acc),var(--blue));animation:pr 1.4s ease-in-out infinite;width:40%}
@keyframes pr{0%{margin-left:-40%}100%{margin-left:100%}}
.diff{max-height:none}.diff .a{color:#8ff0bd;background:#0f2e22}.diff .d{color:#ffb4b4;background:#341818}.diff .h{color:#7ee0f5}
.chk{display:flex;gap:8px;padding:5px 0;border-bottom:1px solid #1b2742;font-size:13px}.chk .i{width:18px;text-align:center;font-weight:800}
.score{font-size:26px;font-weight:800}
.hop{display:inline-grid;place-items:center;width:22px;height:22px;border-radius:50%;background:#fb923c;color:#1a0d00;font-weight:800;font-size:12px}
.scrim{position:fixed;inset:0;background:#0007;opacity:0;pointer-events:none;transition:.2s;z-index:10}.scrim.on{opacity:1;pointer-events:auto}
</style></head><body>
<div class="app">
<aside>
  <div class="brand"><div class="logo">N</div><div><b>NovaCorp NOC</b><span>Monitoreo de la red</span></div></div>
  <nav class="nav" id="nav"></nav>
  <div class="foot" id="foot">Conectando…</div>
</aside>
<main>
  <header><div><h1 id="title">Topología</h1><div class="sub" id="subtitle"></div></div><div class="spacer"></div>
  <span class="pill"><span class="dot up"></span><span id="cnt-up">0</span> en línea</span>
  <span class="pill"><span class="dot down"></span><span id="cnt-down">0</span> sin respuesta</span>
  <span class="pill muted" id="updated">—</span></header>
  <section id="view"></section>
</main></div>
<div id="toasts"></div>
<div class="scrim" id="scrim" onclick="closeDrawer()"></div>
<div class="drawer" id="drawer"><div class="top"><span class="dot" id="d-dot"></span><div><h2 id="d-name"></h2><div class="muted" id="d-role"></div></div>
<div class="spacer"></div><button class="btn" onclick="loadDetails(true)">Actualizar</button><button class="btn" onclick="closeDrawer()">Cerrar</button></div>
<div class="tabs" id="d-tabs"></div><div class="body" id="d-body"></div></div>
<script>
const ICONS={topo:'<path d="M12 3v6M5 15v-3h14v3M5 15a2 2 0 1 0 0 4a2 2 0 0 0 0-4zM19 15a2 2 0 1 0 0 4a2 2 0 0 0 0-4zM12 3a2 2 0 1 0 0 .1"/><rect x="9" y="7" width="6" height="4" rx="1"/>',
inv:'<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>',
traf:'<path d="M3 17l5-6 4 4 8-9"/><path d="M14 6h6v6"/>',logs:'<path d="M5 4h14v16H5z"/><path d="M8 8h8M8 12h8M8 16h5"/>',
cfg:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>'};
Object.assign(ICONS,{alert:'<path d="M12 3l9 16H3z"/><path d="M12 10v4M12 17h.01"/>',
addr:'<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M9 9v11"/>',
path:'<circle cx="5" cy="18" r="2"/><circle cx="19" cy="6" r="2"/><path d="M7 18h6a3 3 0 0 0 0-6h-2a3 3 0 0 1 0-6h6"/>',
diag:'<path d="M3 12h4l3-8 4 16 3-8h4"/>',sec:'<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/>',
tests:'<path d="M9 3h6M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3"/>',drift:'<path d="M4 7h11M4 12h7M4 17h11"/><path d="M17 10l3 2-3 2"/>',
bak:'<path d="M4 7c0-2 16-2 16 0v10c0 2-16 2-16 0z"/><path d="M4 7c0 2 16 2 16 0M4 12c0 2 16 2 16 0"/>'});
const VIEWS=[['topo','Topología','Cómo está conectado todo, en vivo','Monitoreo'],['inv','Inventario','Equipos, modelos, versiones y estado','Monitoreo'],
['traf','Tráfico','Tráfico por equipo e interfaz','Monitoreo'],['alert','Alertas','Línea de tiempo: equipos, enlaces y vecinos que caen o vuelven','Monitoreo'],
['logs','Logs','Eventos de todos los equipos','Monitoreo'],
['cfg','Configuración','Qué está configurado en cada equipo y con quién','Red'],['addr','Direccionamiento','Redes, VLAN e IPs con su estado en vivo','Red'],
['path','Ruta del tráfico','Por dónde viaja un paquete, según las tablas de rutas reales','Red'],['diag','Diagnóstico','Ping y traceroute desde cualquier equipo','Red'],
['sec','Seguridad','Revisión del endurecimiento de cada equipo','Red'],
['tests','Pruebas','07_verify.yml: pruebas automáticas de la red','Automatización'],['drift','Cambios manuales','01-06 en --check --diff: ¿alguien cambió algo a mano?','Automatización'],
['bak','Respaldos','Historial de respaldos y comparación','Automatización']];
let S=null,LOGS=[],view='topo',cur=null,curTab='res',DET=null,logFilter={dev:'',sev:'',q:''};
let LASTEV=null,EVALL=null,evFilter='',ADDR=null,addrQ='',PATH=null,DIAGH=[],AUDIT=null,BAKS=null,BDIFF=null,JOB={},jobTimer=null;
const $=s=>document.querySelector(s);const esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
function bps(v){v=+v||0;if(v>=1e9)return(v/1e9).toFixed(2)+' Gb/s';if(v>=1e6)return(v/1e6).toFixed(2)+' Mb/s';if(v>=1e3)return(v/1e3).toFixed(1)+' kb/s';return Math.round(v)+' b/s'}
function ago(t){if(!t)return'nunca';const s=Math.round(Date.now()/1000-t);return s<60?`hace ${s}s`:`hace ${Math.round(s/60)} min`}
function unread(){if(!S)return 0;const seen=+localStorage.noc_seen||0;return S.events.filter(e=>e.id>seen&&e.level!='ok').length}
function nav(){let g='',h='';for(const [k,l,,grp] of VIEWS){if(grp!=g){h+=`<div class="grp">${grp}</div>`;g=grp}
const b=k=='alert'&&unread()?`<span class="badge">${unread()}</span>`:'';h+=`<button class="${view==k?'on':''}" onclick="go('${k}')"><svg viewBox="0 0 24 24">${ICONS[k]}</svg>${l}${b}</button>`}$('#nav').innerHTML=h}
function go(k){view=k;history.replaceState(null,'','#'+k);if(k=='alert'&&S)localStorage.noc_seen=S.event_max;nav();render();if(INIT[k])INIT[k]()}
/* enlaces directos: #sec, #tests, #path?src=10.1.20.50&dst=8.8.8.8 */
function fromHash(){const [v,q]=location.hash.slice(1).split('?');if(!VIEWS.some(x=>x[0]==v))return;
if(v=='path'&&q){const p=new URLSearchParams(q);pathQ.src=p.get('src')||pathQ.src;pathQ.dst=p.get('dst')||pathQ.dst;go(v);runPath()}else go(v)}
async function api(p){const r=await fetch(p);if(!r.ok)throw new Error((await r.json().catch(()=>({error:r.status}))).error);return r.json()}
async function post(p,b){const r=await fetch(p,{method:'POST',headers:{'Content-Type':'application/json','X-NOC':'1'},body:JSON.stringify(b||{})});
const j=await r.json().catch(()=>({}));if(!r.ok)throw new Error(j.error||('HTTP '+r.status));return j}
function toast(e){const t=document.createElement('div');t.className='toast lv-'+e.level;t.innerHTML=`<b>${esc(e.device)}</b> · ${esc(e.msg)}`;t.onclick=()=>{t.remove();go('alert')};$('#toasts').append(t);setTimeout(()=>t.remove(),10000)}
const LVN={critical:'Crítica',warning:'Aviso',ok:'Resuelta',info:'Info'};
function fmtT(t){const d=new Date(t*1000);return d.toLocaleDateString([], {day:'2-digit',month:'short'})+' '+d.toLocaleTimeString()}
let ES=null,refT=null,LIVE=false;
function soon(){clearTimeout(refT);refT=setTimeout(refresh,150)}
function stream(){try{ES=new EventSource('/api/stream');
ES.addEventListener('ev',m=>{const e=JSON.parse(m.data);if(LASTEV!==null&&e.id>LASTEV){toast(e);if(EVALL)EVALL.push(e);LASTEV=e.id}soon()});
ES.addEventListener('change',soon);ES.onopen=()=>{LIVE=true;soon()};ES.onerror=()=>{LIVE=false}}catch(e){}}
async function refresh(){try{S=await api('/api/state');$('#foot').innerHTML=`${LIVE?'<span class="ok">● En vivo</span>':'<span class="muted">○ Reconectando…</span>'} · caídas en ~${S.detect?S.detect.ping*2:4}s<br>Ping cada ${S.detect?S.detect.ping:2}s · estado cada ${S.detect?S.detect.status:3}s<br>Tráfico cada ${S.interval}s · solo lectura${S.job_running?'<br><span style="color:var(--warn)">● Ansible en curso</span>':''}`;
const d=Object.values(S.devices);$('#cnt-up').textContent=d.filter(x=>x.status=='up').length;$('#cnt-down').textContent=d.filter(x=>x.status=='down').length;
$('#updated').textContent='Actualizado '+new Date(S.ts*1000).toLocaleTimeString();
if(LASTEV===null)LASTEV=S.event_max;else{for(const e of S.events)if(e.id>LASTEV){toast(e);if(EVALL)EVALL.push(e)}LASTEV=S.event_max}
if(view=='alert')localStorage.noc_seen=S.event_max;nav();render(true)}catch(e){$('#foot').innerHTML='<span class="err">Sin conexión con el panel</span>'}}
async function refreshLogs(){try{LOGS=await api('/api/logs');if(view=='logs')render()}catch(e){}}
function render(soft){const v=VIEWS.find(x=>x[0]==view);$('#title').textContent=v[1];$('#subtitle').textContent=v[2];if(!S){$('#view').innerHTML='<div class="card"><span class="spin"></span> Recolectando datos de los equipos…</div>';return}
if(soft&&!['topo','inv','traf','cfg','alert','addr'].includes(view)){if(cur)drawerHead();return}
({topo:vTopo,inv:vInv,traf:vTraf,logs:vLogs,cfg:vCfg,alert:vAlert,addr:vAddr,path:vPath,diag:vDiag,sec:vSec,tests:vTests,drift:vDrift,bak:vBak})[view]();if(cur&&soft)drawerHead()}
/* ---------- gráficas ---------- */
function chart(series,h=180,mini=false){const W=600,H=h,pl=mini?2:58,pb=mini?2:22,pt=mini?2:10;const pts=series.flatMap(s=>s.data);if(!pts.length)return`<svg class="${mini?'spark':'chart'}" viewBox="0 0 ${W} ${H}"><text x="${W/2}" y="${H/2}" fill="#8a9bb8" text-anchor="middle" font-size="13">Esperando muestras…</text></svg>`;
const t0=Math.min(...pts.map(p=>p[0])),t1=Math.max(...pts.map(p=>p[0]))||t0+1,vmax=Math.max(1,...pts.map(p=>p[1]))*1.15;
const X=t=>pl+(t-t0)/Math.max(1,t1-t0)*(W-pl-4),Y=v=>H-pb-(v/vmax)*(H-pb-pt);let g='';
if(!mini){for(let i=0;i<=4;i++){const v=vmax*i/4,y=Y(v);g+=`<line x1="${pl}" x2="${W}" y1="${y}" y2="${y}" stroke="#1f2c48"/><text x="${pl-6}" y="${y+4}" fill="#8a9bb8" font-size="10.5" text-anchor="end">${bps(v)}</text>`}
for(let i=0;i<=3;i++){const t=t0+(t1-t0)*i/3;g+=`<text x="${X(t)}" y="${H-5}" fill="#8a9bb8" font-size="10.5" text-anchor="${i==0?'start':i==3?'end':'middle'}">${new Date(t*1000).toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'})}</text>`}}
for(const s of series){if(!s.data.length)continue;const d=s.data.map((p,i)=>`${i?'L':'M'}${X(p[0]).toFixed(1)} ${Y(p[1]).toFixed(1)}`).join('');
g+=`<path d="${d} L${X(s.data.at(-1)[0])} ${H-pb} L${X(s.data[0][0])} ${H-pb}Z" fill="${s.color}" opacity=".10"/><path d="${d}" fill="none" stroke="${s.color}" stroke-width="${mini?1.6:2}"/>`}
return`<svg class="${mini?'spark':'chart'}" viewBox="0 0 ${W} ${H}" ${mini?'preserveAspectRatio="none"':''}>${g}</svg>`}
const inS=a=>a.map(p=>[p[0],p[1]]),outS=a=>a.map(p=>[p[0],p[2]]);
/* ---------- topología ---------- */
function ifState(dev,ifn){const d=S.devices[dev];if(!d||!ifn)return null;const f=d.ifaces[ifn];return f?f:null}
function vTopo(){vTopoBody(topoSVG(null))}
function topoSVG(H){const P=S.positions;let z='',l='',n='';
for(const Z of S.zones)z+=`<rect x="${Z.x}" y="${Z.y}" width="${Z.w}" height="${Z.h}" rx="14" fill="#ffffff05" stroke="#2a3b5e" stroke-dasharray="5 5"/><text x="${Z.lx}" y="${Z.ly}" text-anchor="${Z.a}" fill="#6f84a8" font-size="12" font-weight="600">${esc(Z.label)}</text>`;
for(const [a,ai,b,bi,lab,kind] of S.links){const [x1,y1]=P[a],[x2,y2]=P[b];let st=ifState(a,ai)||ifState(b,bi);let col='#5b6b88',w=2,dash='';
if(kind=='logical'){col='#a78bfa';dash='6 6';const r=S.relations.find(r=>r.proto=='iBGP');if(r&&r.ok===false)col='#f87171'}
else if(st){col=st.oper=='up'?'#34d399':'#f87171';const rate=Math.max(st.in_bps||0,st.out_bps||0);w=2+Math.min(6,Math.log10(1+rate)/1.4)}
else if(S.devices[a]&&S.devices[a].status=='down')col='#f87171';
const onp=H&&H.links.some(([x,y])=>(x==a&&y==b)||(x==b&&y==a));
const mx=(x1+x2)/2,my=(y1+y2)/2,curve=kind=='logical'?`M${x1} ${y1-34} Q${mx} ${y1-80} ${x2} ${y2-34}`:`M${x1} ${y1}L${x2} ${y2}`;
const rate=st?`${bps(st.in_bps)} ↓ / ${bps(st.out_bps)} ↑`:'';
l+=`<g><title>${esc(a+' '+ai+' ⇄ '+b+' '+bi+'\n'+lab+(rate?'\n'+rate:''))}</title>${onp?`<path d="${curve}" stroke="#fb923c" stroke-width="12" fill="none" opacity=".35"/>`:''}<path d="${curve}" stroke="${onp?'#fb923c':col}" stroke-width="${onp?4:w}" fill="none" stroke-dasharray="${onp?'10 6':dash}" opacity="${H&&!onp?.35:.9}">${onp?'<animate attributeName="stroke-dashoffset" from="32" to="0" dur="0.8s" repeatCount="indefinite"/>':''}</path>
<text x="${kind=='logical'?mx:mx+8}" y="${kind=='logical'?y1-66:my-6}" fill="#9fb0cc" font-size="11" text-anchor="${kind=='logical'?'middle':'start'}">${esc(lab)}</text></g>`;
if(ai&&kind!='logical')l+=`<text x="${x1+(x2-x1)*.22+4}" y="${y1+(y2-y1)*.22-4}" fill="#6f84a8" font-size="10">${esc(ai)}</text>`;
if(bi&&kind!='logical')l+=`<text x="${x1+(x2-x1)*.78+4}" y="${y1+(y2-y1)*.78-4}" fill="#6f84a8" font-size="10">${esc(bi)}</text>`}
for(const [name,[x,y]] of Object.entries(P)){const d=S.devices[name],ex=S.external[name];const st=d?d.status:'ext';
const col=st=='up'?'#34d399':st=='down'?'#f87171':'#8a9bb8';const kind=d?d.type:ex.kind;const ic=kind=='router'?'R':kind=='switch'?'S':kind=='isp'?'☁':'▣';
const ip=d?d.ip:ex.ip;const w=150,h=50;const clk=d?`onclick="openDev('${name}')"`:'';const hi=H?H.nodes.indexOf(name):-1;
n+=`<g class="node" ${clk}><title>${esc(name+'\n'+(d?d.role:ex.role))}</title><rect x="${x-w/2}" y="${y-h/2}" width="${w}" height="${h}" rx="10" fill="${d?'#16213a':'#121a2c'}" stroke="${d?col:'#3a4a6a'}" stroke-width="1.6" ${d?'':'stroke-dasharray="4 3"'}/>
<rect x="${x-w/2+8}" y="${y-15}" width="30" height="30" rx="7" fill="${kind=='router'?'#123a4a':kind=='switch'?'#2c1f4a':'#1c2a47'}"/><text x="${x-w/2+23}" y="${y+5}" fill="#e6edf7" font-size="14" font-weight="700" text-anchor="middle">${ic}</text>
<text x="${x-w/2+46}" y="${y-3}" fill="#e6edf7" font-size="13" font-weight="700">${esc(name)}</text><text x="${x-w/2+46}" y="${y+13}" fill="#8a9bb8" font-size="11">${esc(ip)}</text>
<circle cx="${x+w/2-12}" cy="${y-h/2+12}" r="5" fill="${col}"/>${hi>=0?`<rect x="${x-w/2-3}" y="${y-h/2-3}" width="${w+6}" height="${h+6}" rx="12" fill="none" stroke="#fb923c" stroke-width="2.5"/><circle cx="${x-w/2}" cy="${y-h/2}" r="11" fill="#fb923c"/><text x="${x-w/2}" y="${y-h/2+4}" text-anchor="middle" font-size="12" font-weight="800" fill="#1a0d00">${hi+1}</text>`:''}</g>`}
return`<svg id="topo" viewBox="0 0 1060 730">${z}${l}${n}</svg>`}
function vTopoBody(top){const devs=Object.values(S.devices);const inet=['EDGE1','EDGE2'].map(n=>S.devices[n]&&S.devices[n].ifaces.ether1).filter(Boolean);
const iin=inet.reduce((a,f)=>a+(f.in_bps||0),0),iout=inet.reduce((a,f)=>a+(f.out_bps||0),0);
const okRel=S.relations.filter(r=>r.ok).length;
$('#view').innerHTML=`<div class="kpis"><div class="kpi"><div class="l">Equipos administrados</div><div class="v">${devs.length}</div><div class="s">${devs.filter(d=>d.type=='router').length} routers · ${devs.filter(d=>d.type=='switch').length} switches</div></div>
<div class="kpi"><div class="l">En línea</div><div class="v ${devs.every(d=>d.status=='up')?'ok':'err'}">${devs.filter(d=>d.status=='up').length}/${devs.length}</div><div class="s">por SSH desde PC-ANSIBLE</div></div>
<div class="kpi"><div class="l">Internet ahora</div><div class="v">${bps(iin)}</div><div class="s">↓ entrada · ${bps(iout)} ↑ salida</div></div>
<div class="kpi"><div class="l">Adyacencias</div><div class="v ${okRel==S.relations.length?'ok':'err'}">${okRel}/${S.relations.length}</div><div class="s">OSPF · EIGRP · BGP</div></div>
<div class="kpi"><div class="l">Alertas sin ver</div><div class="v ${unread()?'err':'ok'}">${unread()}</div><div class="s">${devs.reduce((a,d)=>a+d.log_counts.err,0)} logs de severidad 0-3</div></div>
<div class="kpi"><div class="l">Seguridad</div><div class="v ${S.audit_score==null?'':S.audit_score>=90?'ok':'err'}">${S.audit_score==null?'—':S.audit_score+'%'}</div><div class="s">revisión de endurecimiento</div></div></div>
<div class="card">${top}
<div class="legend"><span><i style="background:#34d399"></i>enlace arriba (grosor = tráfico)</span><span><i style="background:#f87171"></i>caído</span><span><i style="background:#a78bfa"></i>sesión lógica iBGP</span><span><i style="background:#5b6b88"></i>sin datos / no administrado</span><span>Clic en un equipo para ver detalle</span></div></div>
<div class="card"><h2>Últimas alertas <span class="spacer"></span><button class="btn" onclick="go('alert')">Ver todas</button></h2>${evRows(S.events.slice(-6).reverse())}</div>`}
/* ---------- inventario ---------- */
function vInv(){const rows=Object.values(S.devices).map(d=>{const i=d.info||{};const cpu=i.cpu!==undefined&&i.cpu!==''?`${i.cpu}%<div class="bar"><i style="width:${i.cpu}%"></i></div>`:'—';
const mem=i.mem!=null?`${i.mem}%<div class="bar"><i style="width:${i.mem}%"></i></div>`:'—';const ifs=Object.values(d.ifaces).filter(f=>f.physical);
return`<tr class="click" onclick="openDev('${d.name}')"><td><span class="dot ${d.status=='up'?'up':d.status=='down'?'down':'unk'}"></span></td><td><b>${d.name}</b><div class="muted">${esc(d.role)}</div></td>
<td class="mono">${d.ip}</td><td>${esc(i.model||'—')}</td><td>${esc(i.os||'—')}<div class="muted">${esc(i.version||'')}</div></td><td class="mono">${esc(i.serial||'—')}</td><td>${esc(i.uptime||'—')}</td>
<td style="width:90px">${cpu}</td><td style="width:90px">${mem}</td><td>${ifs.filter(f=>f.oper=='up').length}/${ifs.length}</td><td>${d.latency!=null?d.latency+' ms':'—'}</td></tr>`}).join('');
$('#view').innerHTML=`<div class="card"><h2>Inventario de equipos</h2><table><thead><tr><th></th><th>Equipo</th><th>Gestión</th><th>Modelo</th><th>Sistema</th><th>Serie</th><th>Uptime</th><th>CPU</th><th>Memoria</th><th>Puertos arriba</th><th>Respuesta</th></tr></thead><tbody>${rows}</tbody></table>
<p class="muted">Los datos de modelo, versión, CPU y memoria se leen cada 2 minutos con <span class="mono">show version</span> / <span class="mono">/system resource print</span>.</p></div>
<div class="card"><h2>Equipos no administrados</h2><table><thead><tr><th>Equipo</th><th>IP</th><th>Descripción</th></tr></thead><tbody>${Object.entries(S.external).map(([n,e])=>`<tr><td><b>${n}</b></td><td class="mono">${e.ip}</td><td>${esc(e.role)}</td></tr>`).join('')}</tbody></table></div>`}
/* ---------- tráfico ---------- */
function vTraf(){const e1=S.devices.EDGE1,e2=S.devices.EDGE2;const core=S.devices['SW-CORE'];
const tops=[];for(const d of Object.values(S.devices))for(const f of Object.values(d.ifaces))if(f.physical||d.kind=='ros')tops.push({dev:d.name,...f,sum:(f.in_bps||0)+(f.out_bps||0)});tops.sort((a,b)=>b.sum-a.sum);
const card=d=>`<div class="mini" onclick="openDev('${d.name}')"><div class="h"><span><span class="dot ${d.status=='up'?'up':'down'}"></span> ${d.name}</span><span class="mono">${bps(d.in_bps)} ↓ · ${bps(d.out_bps)} ↑</span></div>
${chart([{color:'#2dd4bf',data:inS(d.total)},{color:'#60a5fa',data:outS(d.total)}],46,true)}<div class="r">${esc(d.role)}</div></div>`;
$('#view').innerHTML=`<div class="grid2"><div class="card"><h2>Total de interfaces físicas de los EDGE (Internet + backbone)</h2>${chart([{color:'#2dd4bf',data:inS(e1?e1.total:[])},{color:'#60a5fa',data:outS(e1?e1.total:[])},{color:'#a78bfa',data:inS(e2?e2.total:[])},{color:'#fbbf24',data:outS(e2?e2.total:[])}])}
<div class="legend"><span><i style="background:#2dd4bf"></i>EDGE1 entrada</span><span><i style="background:#60a5fa"></i>EDGE1 salida</span><span><i style="background:#a78bfa"></i>EDGE2 entrada</span><span><i style="background:#fbbf24"></i>EDGE2 salida</span></div></div>
<div class="card"><h2>Backbone SW-CORE</h2>${chart([{color:'#2dd4bf',data:inS(core?core.total:[])},{color:'#60a5fa',data:outS(core?core.total:[])}])}<div class="legend"><span><i style="background:#2dd4bf"></i>entrada</span><span><i style="background:#60a5fa"></i>salida</span></div></div></div>
<div class="card"><h2>Por equipo</h2><div class="small">${Object.values(S.devices).map(card).join('')}</div></div>
<div class="card"><h2>Interfaces con más tráfico</h2><table><thead><tr><th>Equipo</th><th>Interfaz</th><th>Descripción</th><th>Estado</th><th>Entrada</th><th>Salida</th><th>Uso</th></tr></thead><tbody>
${tops.slice(0,15).map(f=>{const u=f.bw?Math.min(100,100*Math.max(f.in_bps||0,f.out_bps||0)/f.bw):0;return`<tr class="click" onclick="openDev('${f.dev}','ifs')"><td>${f.dev}</td><td class="mono">${esc(f.name)}</td><td>${esc(f.desc)}</td><td><span class="dot ${f.oper=='up'?'up':'down'}"></span> ${f.oper}</td><td class="mono">${bps(f.in_bps)}</td><td class="mono">${bps(f.out_bps)}</td><td style="width:120px">${u.toFixed(2)}%<div class="bar"><i style="width:${Math.max(1,u)}%"></i></div></td></tr>`}).join('')}</tbody></table>
<p class="muted">La tasa se calcula con la diferencia de contadores de bytes entre dos muestras (${S.interval}s). La primera muestra usa la tasa de 5 minutos del equipo.</p></div>`}
/* ---------- logs ---------- */
const SEVN=['emerg','alert','crit','error','warning','notice','info','debug'];
function vLogs(){const devs=Object.keys(S.devices);let L=LOGS.filter(l=>(!logFilter.dev||l.device==logFilter.dev)&&(logFilter.sev===''||l.sev<=+logFilter.sev)&&(!logFilter.q||(l.msg+l.facility+l.mnemonic).toLowerCase().includes(logFilter.q.toLowerCase())));
L=L.slice(0,600);
$('#view').innerHTML=`<div class="card"><h2>Logs de los equipos <span class="muted" style="font-weight:400">(buffer local, se lee cada 2 min)</span></h2>
<div style="display:flex;gap:8px;margin-bottom:12px;flex-wrap:wrap"><select onchange="logFilter.dev=this.value;vLogs()"><option value="">Todos los equipos</option>${devs.map(d=>`<option ${logFilter.dev==d?'selected':''}>${d}</option>`).join('')}</select>
<select onchange="logFilter.sev=this.value;vLogs()"><option value="">Todas las severidades</option>${SEVN.map((s,i)=>`<option value="${i}" ${logFilter.sev===String(i)?'selected':''}>${i} ${s} o más grave</option>`).join('')}</select>
<input placeholder="Buscar texto…" value="${esc(logFilter.q)}" oninput="logFilter.q=this.value;clearTimeout(window._lq);window._lq=setTimeout(vLogs,250)" style="flex:1;min-width:200px"><button class="btn" onclick="refreshLogs()">Recargar</button></div>
<table><thead><tr><th>Hora</th><th>Equipo</th><th>Severidad</th><th>Origen</th><th>Mensaje</th></tr></thead><tbody>${L.map(l=>`<tr><td class="mono" style="white-space:nowrap">${esc(l.time)}</td><td><b>${l.device}</b></td><td><span class="tag sev${l.sev}">${l.sev} ${SEVN[l.sev]||''}</span></td><td class="mono">${esc(l.facility)}${l.mnemonic?'-'+esc(l.mnemonic):''}</td><td>${esc(l.msg)}</td></tr>`).join('')||'<tr><td colspan="5" class="muted">Sin eventos (o aún no se leen).</td></tr>'}</tbody></table></div>`}
/* ---------- configuración ---------- */
function vCfg(){const rel=S.relations.map(r=>`<tr><td><span class="tag t-${r.proto}">${r.proto}</span></td><td><b>${r.a}</b> ⇄ <b>${r.b}</b></td><td>${esc(r.detail)}</td>
<td>${r.ok===true?'<span class="ok">● '+esc(r.state)+'</span>':r.ok===false?'<span class="err">● '+esc(r.state)+'</span>':'<span class="muted">○ '+esc(r.state)+'</span>'}</td></tr>`).join('');
const links=S.links.map(([a,ai,b,bi,lab,k])=>`<tr><td><b>${a}</b> <span class="mono muted">${ai}</span></td><td><b>${b}</b> <span class="mono muted">${bi}</span></td><td>${esc(lab)}</td><td>${k=='trunk'?'Troncal 802.1Q':k=='wan'?'WAN / IXP':k=='logical'?'Lógico':'Acceso / L3'}</td></tr>`).join('');
const devs=Object.values(S.devices).map(d=>`<div class="mini" onclick="openDev('${d.name}','cfg')" style="cursor:pointer"><div class="h"><span><span class="dot ${d.status=='up'?'up':'down'}"></span> ${d.name}</span><span class="muted mono">${d.ip}</span></div>
<div class="r" style="margin:4px 0 8px">${esc(d.role)}</div>${d.features.map(f=>`<div style="margin:3px 0"><span class="tag t-${f.k}">${esc(f.k)}</span><span style="font-size:12.5px">${esc(f.v)}</span></div>`).join('')}</div>`).join('');
$('#view').innerHTML=`<div class="card"><h2>Relaciones de enrutamiento (estado en vivo)</h2><table><thead><tr><th>Protocolo</th><th>Entre</th><th>Detalle</th><th>Estado</th></tr></thead><tbody>${rel}</tbody></table></div>
<div class="card"><h2>Conexiones físicas y lógicas</h2><table><thead><tr><th>Lado A</th><th>Lado B</th><th>Qué pasa por el enlace</th><th>Tipo</th></tr></thead><tbody>${links}</tbody></table></div>
<div class="card"><h2>Qué tiene configurado cada equipo <span class="muted" style="font-weight:400">(según host_vars del repositorio)</span></h2><div class="small">${devs}</div></div>`}

/* ---------- alertas ---------- */
function evRows(E){return E.length?E.map(e=>`<div class="ev"><span class="lvl L-${e.level}">${LVN[e.level]||e.level}</span><span><b>${esc(e.device)}</b><div class="muted mono" style="font-size:11px">${fmtT(e.ts)}</div></span><span>${esc(e.msg)} <span class="tag">${esc(e.kind)}</span></span></div>`).join(''):'<p class="muted">Sin alertas. El panel compara el estado en cada muestra y avisa aquí cuando algo cae o vuelve.</p>'}
const INIT={alert:async()=>{try{EVALL=await api('/api/events?since=0');if(view=='alert')vAlert()}catch(e){}},
addr:async()=>{try{ADDR=await api('/api/addressing');if(view=='addr')vAddr()}catch(e){}},
diag:async()=>{if(!ADDR)try{ADDR=await api('/api/addressing');if(view=='diag')vDiag()}catch(e){}},
path:async()=>{if(!ADDR)try{ADDR=await api('/api/addressing');if(view=='path')vPath()}catch(e){}},
sec:()=>loadAudit(false),tests:()=>loadJob('verify'),drift:()=>loadJob('drift'),bak:async()=>{loadJob('backup');try{BAKS=await api('/api/backups');if(view=='bak')vBak()}catch(e){}}};
function vAlert(){const E=(EVALL||S.events).filter(e=>!evFilter||e.level==evFilter).slice().reverse();const all=EVALL||S.events;
const c=l=>all.filter(e=>e.level==l).length;
$('#view').innerHTML=`<div class="kpis"><div class="kpi"><div class="l">Críticas</div><div class="v err">${c('critical')}</div></div><div class="kpi"><div class="l">Avisos</div><div class="v" style="color:var(--warn)">${c('warning')}</div></div>
<div class="kpi"><div class="l">Resueltas</div><div class="v ok">${c('ok')}</div></div><div class="kpi"><div class="l">Revisión</div><div class="v" style="font-size:16px">cada ${S.interval}s</div><div class="s">equipos, interfaces, OSPF/EIGRP/BGP</div></div></div>
<div class="card"><h2>Línea de tiempo<span class="spacer"></span><select onchange="evFilter=this.value;vAlert()"><option value="">Todas</option>${Object.entries(LVN).map(([k,v])=>`<option value="${k}" ${evFilter==k?'selected':''}>${v}</option>`).join('')}</select></h2>
${evRows(E.slice(0,500))}<p class="muted">Se guardan en ~/.novacorp_noc/events.jsonl (últimas 1000). Para ver una conmutación por falla, apaga un enlace o un vecino y mira cómo aparece aquí.</p></div>`}
/* ---------- direccionamiento ---------- */
function vAddr(){if(!ADDR){$('#view').innerHTML='<div class="card"><span class="spin"></span> Cargando…</div>';INIT.addr();return}
if(!$('#addrbody')){$('#view').innerHTML=`<div class="card"><h2>Redes e interfaces con IP</h2><div class="row"><input id="addrq" placeholder="Filtrar por equipo, VLAN, red, IP o nombre…" style="flex:1" value="${esc(addrQ)}" oninput="addrQ=this.value;fillAddr()"></div>
<table><thead><tr><th>Equipo</th><th>Interfaz</th><th>VLAN</th><th>Nombre</th><th>Red</th><th>IP</th><th>Tipo</th><th>Switch de acceso</th><th>DHCP</th><th>ACL</th><th>Estado</th></tr></thead><tbody id="addrbody"></tbody></table>
<p class="muted">Sale de host_vars (lo que Ansible aplica); el estado es el de la interfaz en vivo.</p></div>
<div class="card"><h2>Direcciones públicas y NAT</h2><table><thead><tr><th>Qué</th><th>Valor</th><th>Dónde</th></tr></thead><tbody id="pubbody"></tbody></table></div>`}
fillAddr()}
function fillAddr(){if(!ADDR||!$('#addrbody'))return;const q=addrQ.toLowerCase();const live=r=>{const d=S.devices[r.device];const f=d&&d.ifaces[r.iface];return f?f.oper:r.oper};
$('#addrbody').innerHTML=ADDR.rows.filter(r=>!q||Object.values(r).join(' ').toLowerCase().includes(q)).map(r=>{const o=live(r);return`<tr class="click" onclick="openDev('${r.device}','ifs')"><td><b>${r.device}</b></td><td class="mono">${esc(r.iface)}</td><td>${r.vlan?`<span class="tag">${r.vlan}</span>`:''}</td><td>${esc(r.name||r.desc)}</td>
<td class="mono">${esc(r.network)}</td><td class="mono">${esc(r.ip)}</td><td>${esc(r.kind)}</td><td>${esc(r.switch)}</td><td>${r.dhcp?`<span class="tag t-NAT">${esc(r.dhcp)}</span>`:''}</td><td>${r.acl?`<span class="tag">${esc(r.acl)}</span>`:''}</td>
<td>${o?`<span class="dot ${o=='up'?'up':'down'}"></span> ${o}`:'<span class="muted">—</span>'}</td></tr>`}).join('');
$('#pubbody').innerHTML=ADDR.public.map(p=>`<tr><td>${esc(p.what)}</td><td class="mono">${esc(p.value)}</td><td>${esc(p.where)}</td></tr>`).join('')}
function ipList(){return ADDR?`<datalist id="ips">${ADDR.rows.map(r=>`<option value="${r.ip}">${r.device} ${esc(r.iface)} ${esc(r.name||r.desc)}</option>`).join('')}${Object.entries(S.external).map(([n,e])=>`<option value="${e.ip}">${n}</option>`).join('')}<option value="8.8.8.8">Internet</option></datalist>`:''}
/* ---------- ruta del tráfico ---------- */
const PRESETS=[['PC-ANSIBLE → SRV-NTP','10.1.99.10','10.2.30.10'],['ADMIN (HQ1) → Sucursal VLAN50','10.1.10.50','10.3.50.50'],['VENTAS → Internet','10.1.20.50','8.8.8.8'],['Sucursal VLAN60 → Servidores','10.3.60.50','10.2.30.10'],['Invitados → ISP-B','10.2.40.50','198.51.100.2']];
let pathQ={src:'10.1.99.10',dst:'10.2.30.10',busy:false,err:''};
function vPath(){const R=PATH;
$('#view').innerHTML=`<div class="card"><h2>¿Por dónde pasa el tráfico?</h2>${ipList()}<div class="row"><span class="muted">Origen</span><input id="psrc" list="ips" value="${esc(pathQ.src)}" style="width:170px"><span class="muted">Destino</span><input id="pdst" list="ips" value="${esc(pathQ.dst)}" style="width:170px">
<button class="btn pri" ${pathQ.busy?'disabled':''} onclick="runPath()">${pathQ.busy?'<span class="spin"></span> Trazando…':'Trazar ruta'}</button></div>
<div class="row">${PRESETS.map(([l,a,b])=>`<button class="btn" onclick="pathQ.src='${a}';pathQ.dst='${b}';runPath()">${l}</button>`).join('')}</div>
<p class="muted" style="margin:0">Consulta salto por salto la tabla de rutas real de cada router (<span class="mono">show ip cef</span> / <span class="mono">/ip route</span>) y dibuja el camino físico, switches incluidos.</p>${pathQ.err?`<p class="err">${esc(pathQ.err)}</p>`:''}</div>
${R?`<div class="card"><h2>${esc(R.src)} → ${esc(R.dst)} <span class="muted" style="font-weight:400">· ${esc(R.note)}</span></h2>${topoSVG(R)}</div>
<div class="card"><h2>Decisión de cada router</h2><table><thead><tr><th>#</th><th>Router</th><th>Ruta usada</th><th>Siguiente salto</th><th>Sale por</th><th>Tabla de rutas</th></tr></thead><tbody>
${R.hops.map((h,i)=>`<tr><td><span class="hop">${R.nodes.indexOf(h.device)+1||i+1}</span></td><td><b>${esc(h.device)}</b></td><td class="mono">${esc(h.route||'—')}</td><td class="mono">${h.drop?'<span class="err">descarta</span>':h.external?'Internet':h.attached?'conectado':esc(h.nexthop||'—')}</td><td class="mono">${esc(h.iface||'')}</td><td><pre style="margin:0;max-height:140px;font-size:11.5px">${esc(h.text)}</pre></td></tr>`).join('')}</tbody></table>
<p class="muted">Camino completo: ${R.nodes.map((n,i)=>`<b>${i+1}</b> ${esc(n)}`).join(' → ')}</p></div>`:''}`}
async function runPath(){const a=$('#psrc'),b=$('#pdst');if(a){pathQ.src=a.value.trim();pathQ.dst=b.value.trim()}pathQ.busy=true;pathQ.err='';vPath();
try{PATH=await api(`/api/path?src=${encodeURIComponent(pathQ.src)}&dst=${encodeURIComponent(pathQ.dst)}`)}catch(e){pathQ.err=e.message;PATH=null}pathQ.busy=false;if(view=='path')vPath()}
/* ---------- diagnóstico ---------- */
let diagQ={dev:'HQ-R1',kind:'ping',target:'10.2.30.10',source:'',busy:false};
function vDiag(){const d=S.devices[diagQ.dev];const srcs=d?Object.values(d.ifaces).filter(f=>f.ip).map(f=>f.name):[];
const srcCtl=d&&d.kind=='ros'?`<input id="dsrc" placeholder="IP de origen (opcional)" value="${esc(diagQ.source)}" style="width:170px" list="ips">`:`<select id="dsrc"><option value="">Origen: automático</option>${srcs.map(x=>`<option ${diagQ.source==x?'selected':''}>${esc(x)}</option>`).join('')}</select>`;
$('#view').innerHTML=`<div class="card"><h2>Ping y traceroute desde un equipo</h2>${ipList()}<div class="row"><select id="ddev" onchange="diagQ.dev=this.value;diagQ.source='';vDiag()">${Object.keys(S.devices).map(n=>`<option ${diagQ.dev==n?'selected':''}>${n}</option>`).join('')}</select>
<select id="dkind" onchange="diagQ.kind=this.value"><option value="ping" ${diagQ.kind=='ping'?'selected':''}>Ping (5 paquetes)</option><option value="traceroute" ${diagQ.kind=='traceroute'?'selected':''}>Traceroute (15 saltos)</option></select>
<input id="dtgt" list="ips" placeholder="IP destino" value="${esc(diagQ.target)}" style="width:170px">${srcCtl}
<button class="btn pri" ${diagQ.busy?'disabled':''} onclick="runDiag()">${diagQ.busy?'<span class="spin"></span> Ejecutando…':'Ejecutar'}</button></div>
<p class="muted" style="margin:0">Solo acepta una dirección IP como destino; el comando lo arma el panel. Un traceroute a un destino que no responde tarda hasta ~20 s.</p></div>
${DIAGH.map(h=>`<div class="card"><h2>${esc(h.dev)} <span class="mono muted" style="font-weight:400">${esc(h.cmd)}</span><span class="spacer"></span><span class="muted" style="font-weight:400;font-size:12px">${h.err?'':h.ms+' ms · '}${new Date(h.t).toLocaleTimeString()}</span></h2>
${h.err?`<p class="err">${esc(h.err)}</p>`:`${h.summary?`<p class="${h.okp?'ok':'err'}"><b>${esc(h.summary)}</b></p>`:''}<pre>${esc(h.output)}</pre>`}</div>`).join('')}`}
async function runDiag(){diagQ.dev=$('#ddev').value;diagQ.kind=$('#dkind').value;diagQ.target=$('#dtgt').value.trim();diagQ.source=$('#dsrc').value.trim();diagQ.busy=true;vDiag();
const h={dev:diagQ.dev,t:Date.now()};try{const r=await post('/api/diag',{device:diagQ.dev,kind:diagQ.kind,target:diagQ.target,source:diagQ.source});Object.assign(h,r);
const m=r.output.match(/Success rate is (\d+) percent \((\d+)\/(\d+)\)/)||r.output.match(/sent=(\d+) received=(\d+) packet-loss=(\d+)%/);
if(m&&m[0].startsWith('Success')){h.summary=`Éxito ${m[1]}% (${m[2]}/${m[3]})`;h.okp=+m[1]>0}else if(m){h.summary=`Recibidos ${m[2]}/${m[1]} · pérdida ${m[3]}%`;h.okp=+m[2]>0}}
catch(e){h.err=e.message;h.cmd=diagQ.kind+' '+diagQ.target}DIAGH.unshift(h);DIAGH=DIAGH.slice(0,8);diagQ.busy=false;if(view=='diag')vDiag()}
/* ---------- seguridad ---------- */
async function loadAudit(force){if(AUDIT&&!force){vSec();return}AUDIT={busy:true,...(AUDIT||{})};if(view=='sec')vSec();
try{AUDIT=await api('/api/audit'+(force?'?refresh=1':''))}catch(e){AUDIT={error:e.message}}if(view=='sec')vSec()}
function vSec(){const A=AUDIT;if(!A||(!A.devices&&A.busy)){$('#view').innerHTML='<div class="card"><span class="spin"></span> Revisando la configuración de los 9 equipos… (unos segundos)</div>';return}
if(A.error){$('#view').innerHTML=`<div class="card err">${esc(A.error)}</div>`;return}const D=Object.entries(A.devices).sort((a,b)=>a[1].score-b[1].score);
const all=D.flatMap(([n,r])=>r.checks.filter(c=>c.ok===false).map(c=>({n,...c})));const avg=Math.round(D.reduce((a,[,r])=>a+r.score,0)/Math.max(1,D.length));
const col=v=>v>=95?'var(--ok)':v>=80?'var(--warn)':'var(--err)';
$('#view').innerHTML=`<div class="kpis"><div class="kpi"><div class="l">Puntaje general</div><div class="v" style="color:${col(avg)}">${avg}%</div><div class="s">promedio de ${D.length} equipos</div></div>
<div class="kpi"><div class="l">Controles en falla</div><div class="v ${all.length?'err':'ok'}">${all.length}</div><div class="s">de ${D.reduce((a,[,r])=>a+r.checks.length,0)} revisados</div></div>
<div class="kpi"><div class="l">Última revisión</div><div class="v" style="font-size:16px">${A.ts?new Date(A.ts*1000).toLocaleTimeString():'—'}</div><div class="s">automática cada 15 min</div></div>
<div class="kpi" style="display:flex;align-items:center"><button class="btn pri" ${A.busy?'disabled':''} onclick="loadAudit(true)">${A.busy?'<span class="spin"></span> Revisando…':'Revisar ahora'}</button></div></div>
${all.length?`<div class="card"><h2>Pendientes</h2><table><thead><tr><th>Equipo</th><th>Control</th><th>Detalle</th></tr></thead><tbody>${all.map(c=>`<tr><td><b>${c.n}</b></td><td>${esc(c.name)}</td><td class="muted">${esc(c.detail)}</td></tr>`).join('')}</tbody></table></div>`:''}
<div class="small">${D.map(([n,r])=>`<div class="card" style="margin:0"><h2><span class="dot ${S.devices[n]&&S.devices[n].status=='up'?'up':'down'}"></span>${n}<span class="spacer"></span><span class="score" style="color:${col(r.score)}">${r.score}%</span></h2>
${r.error?`<p class="err">${esc(r.error)}</p>`:''}<div class="bar" style="margin-bottom:10px"><i style="width:${r.score}%;background:${col(r.score)}"></i></div>
${r.checks.map(c=>`<div class="chk"><span class="i ${c.ok?'ok':c.ok===false?'err':'muted'}">${c.ok?'✓':c.ok===false?'✗':'?'}</span><span>${esc(c.name)}${c.detail?` <span class="muted">· ${esc(c.detail)}</span>`:''}</span></div>`).join('')}</div>`).join('')}</div>
<p class="muted">Se revisa el running-config (Cisco) o /export (MikroTik): SSH v2 y RSA ≥ 2048, VTY solo SSH con ACL, SNMPv3 sin comunidades, servicios inseguros apagados, NTP/Syslog, VLAN nativa 999, BPDU Guard, port-security y puertos sin uso apagados.</p>`}
/* ---------- tareas de Ansible ---------- */
async function loadJob(k){try{JOB[k]=await api('/api/jobs/'+k)}catch(e){JOB[k]={error:e.message}}if(['tests','drift','bak'].includes(view))render();
clearTimeout(jobTimer);if(JOB[k]&&JOB[k].status=='running')jobTimer=setTimeout(()=>{if(({verify:'tests',drift:'drift',backup:'bak'})[k]==view)loadJob(k)},3000);
else if(k=='backup'&&JOB[k]&&JOB[k].status&&BAKS&&!BAKS.dates.includes(new Date().toISOString().slice(0,10)))api('/api/backups').then(b=>{BAKS=b;if(view=='bak')vBak()})}
async function startJob(k){try{await post('/api/jobs/'+k);loadJob(k)}catch(e){alert(e.message)}}
function jobHead(k,label,desc){const j=JOB[k]||{};const run=j.status=='running';const dur=j.started?Math.round(((j.ended||Date.now()/1000)-j.started)):0;
return`<div class="card"><h2>${label}<span class="spacer"></span><button class="btn pri" ${run||S.job_running?'disabled':''} onclick="startJob('${k}')">${run?'<span class="spin"></span> En curso…':'Ejecutar ahora'}</button></h2>
<p class="muted" style="margin-top:0">${desc}</p>${j.cmd?`<div class="mono muted" style="margin-bottom:8px">$ ${esc(j.cmd)}</div>`:''}
${run?`<div class="prog"><i></i></div><p class="muted">Play: <b>${esc(j.play)}</b> · tarea ${j.ntasks}: ${esc(j.task)} · ${dur}s</p>`:
j.status?`<p>${j.status=='ok'?'<span class="ok">● Terminó bien</span>':'<span class="err">● Terminó con errores</span>'} <span class="muted">· ${fmtT(j.started)} · ${dur}s</span></p>`:'<p class="muted">Todavía no se ha ejecutado desde el panel.</p>'}
${j.error?`<p class="err">${esc(j.error)}</p>`:''}${!run&&j.status=='failed'&&j.stderr?`<pre>${esc(j.stderr)}</pre>`:''}</div>`}
function statsTable(j){const st=j.stats||{};const H=Object.keys(st);if(!H.length)return'';return`<div class="card"><h2>PLAY RECAP</h2><table><thead><tr><th>Equipo</th><th>ok</th><th>changed</th><th>failed</th><th>unreachable</th><th>ignored</th><th>skipped</th></tr></thead><tbody>
${H.sort().map(h=>{const v=st[h];return`<tr><td><b>${h}</b></td><td>${v.ok||0}</td><td>${v.changed||0}</td><td class="${v.failures?'err':''}">${v.failures||0}</td><td class="${v.unreachable?'err':''}">${v.unreachable||0}</td><td class="${v.ignored?'err':''}">${v.ignored||0}</td><td>${v.skipped||0}</td></tr>`}).join('')}</tbody></table></div>`}
function failList(j){return(j.failures||[]).length?`<div class="card"><h2 class="err">Errores</h2><table><tbody>${j.failures.map(f=>`<tr><td><b>${esc(f.host)}</b></td><td>${esc(f.task)}</td><td class="mono">${esc(f.msg)}</td></tr>`).join('')}</tbody></table></div>`:''}
function vTests(){const j=JOB.verify||{};const T=j.tests||[];const ok=T.filter(t=>t.ok).length;const plays=[...new Set(T.map(t=>t.play))];
$('#view').innerHTML=jobHead('verify','Pruebas automáticas (07_verify.yml)','Solo lectura: revisa OSPF, DR/BDR, resumen, EIGRP, redistribución, BGP, local-pref, anuncios, Internet, traceroute, VLAN/troncales y NTP.')+
(T.length?`<div class="kpis"><div class="kpi"><div class="l">Pruebas correctas</div><div class="v ${ok==T.length?'ok':'err'}">${ok}/${T.length}</div></div><div class="kpi"><div class="l">Fallidas</div><div class="v ${ok==T.length?'ok':'err'}">${T.length-ok}</div></div></div>`:'')+
plays.map(p=>{const R=T.filter(t=>t.play==p);return`<div class="card"><h2>${esc(p)} <span class="muted" style="font-weight:400">${R.filter(t=>t.ok).length}/${R.length}</span></h2><table><tbody>${R.map(t=>`<tr><td style="width:24px" class="${t.ok?'ok':'err'}"><b>${t.ok?'✓':'✗'}</b></td><td style="width:110px"><b>${esc(t.host)}</b></td><td>${esc(t.task)}<div class="muted">${esc(t.msg)}</div></td></tr>`).join('')}</tbody></table></div>`}).join('')+failList(j)+statsTable(j)}
function vDrift(){const j=JOB.drift||{};const C=j.changes||{};const H=Object.keys(C).sort();const bad=H.filter(h=>C[h].length);
$('#view').innerHTML=jobHead('drift','Detección de cambios manuales','Corre 01_base … 06_services con <span class="mono">--check --diff</span>: no aplica nada, solo compara cada equipo con lo que dice el repositorio. Si algo sale aquí, alguien lo cambió a mano (o falta aplicarlo).')+
(H.length&&j.status!='running'?`<div class="kpis"><div class="kpi"><div class="l">Equipos iguales al repositorio</div><div class="v ${bad.length?'err':'ok'}">${H.length-bad.length}/${H.length}</div></div><div class="kpi"><div class="l">Con diferencias</div><div class="v ${bad.length?'err':'ok'}">${bad.length}</div></div></div>`:'')+
(j.status&&j.status!='running'?`<div class="small">${H.map(h=>`<div class="card" style="margin:0"><h2>${C[h].length?'<span class="dot down"></span>':'<span class="dot up"></span>'}${h}<span class="spacer"></span><span class="${C[h].length?'err':'ok'}" style="font-size:13px">${C[h].length?C[h].length+' tarea(s) cambiarían':'Sin cambios'}</span></h2>
${C[h].map(c=>`<div style="margin:8px 0 4px"><span class="tag">${esc(c.play)}</span> ${esc(c.task)}</div>${c.lines.length?`<pre style="max-height:220px">${esc(c.lines.join('\n'))}</pre>`:''}`).join('')}</div>`).join('')}</div>`:'')+failList(j)+statsTable(j)}
let bakQ={dev:'HQ-R1',a:'',b:'actual',busy:false};
function vBak(){const B=BAKS;const j=JOB.backup||{};
let h=jobHead('backup','Respaldo de configuraciones (08_backup.yml)','Guarda el running-config / export de los 9 equipos en <span class="mono">backups/AAAA-MM-DD/</span> y la línea base en <span class="mono">baseline/</span>.');
if(!B){$('#view').innerHTML=h+'<div class="card"><span class="spin"></span> Cargando historial…</div>';return}
if(!bakQ.a)bakQ.a=B.dates[0]||'';const opts=v=>['actual',...B.dates].map(x=>`<option value="${x}" ${v==x?'selected':''}>${x=='actual'?'Configuración actual (en vivo)':x}</option>`).join('');
h+=`<div class="card"><h2>Historial</h2><table><thead><tr><th>Fecha</th><th>Equipos respaldados</th></tr></thead><tbody>${B.dates.map(d=>`<tr><td class="mono"><b>${d}</b></td><td>${B.files[d].map(f=>`<span class="tag">${f}</span>`).join('')}</td></tr>`).join('')||'<tr><td colspan="2" class="muted">No hay respaldos en backups/.</td></tr>'}</tbody></table></div>
<div class="card"><h2>Comparar configuraciones</h2><div class="row"><select id="bdev">${Object.keys(S.devices).map(n=>`<option ${bakQ.dev==n?'selected':''}>${n}</option>`).join('')}</select>
<span class="muted">antes</span><select id="ba">${opts(bakQ.a)}</select><span class="muted">después</span><select id="bb">${opts(bakQ.b)}</select>
<button class="btn pri" ${bakQ.busy?'disabled':''} onclick="runDiff()">${bakQ.busy?'<span class="spin"></span> Comparando…':'Comparar'}</button></div>
<p class="muted" style="margin:0">Las contraseñas y claves se ocultan en ambos lados; se ignoran líneas que cambian solas (fecha, ntp clock-period).</p></div>`;
if(BDIFF){h+=BDIFF.error?`<div class="card err">${esc(BDIFF.error)}</div>`:`<div class="card"><h2>${esc(BDIFF.device)}: ${esc(BDIFF.a)} → ${esc(BDIFF.b)} <span class="ok">+${BDIFF.added}</span> <span class="err">−${BDIFF.removed}</span></h2>
${BDIFF.lines.length?`<pre class="diff">${BDIFF.lines.map(l=>`<span class="${l.startsWith('@@')?'h':l.startsWith('+')?'a':l.startsWith('-')?'d':''}">${esc(l)}</span>`).join('\n')}</pre>`:'<p class="ok">Idénticas: no hay cambios de configuración entre las dos versiones.</p>'}</div>`}
$('#view').innerHTML=h}
async function runDiff(){bakQ.dev=$('#bdev').value;bakQ.a=$('#ba').value;bakQ.b=$('#bb').value;bakQ.busy=true;vBak();
try{BDIFF=await api(`/api/backup_diff?device=${encodeURIComponent(bakQ.dev)}&a=${bakQ.a}&b=${bakQ.b}`)}catch(e){BDIFF={error:e.message}}bakQ.busy=false;if(view=='bak')vBak()}
/* ---------- detalle del equipo ---------- */
const DTABS=[['res','Resumen'],['ifs','Interfaces'],['proto','Protocolos y estado'],['logs','Logs'],['cfg','Configuración'],['plan','Planeado (host_vars)']];
function openDev(n,tab){cur=n;curTab=tab||'res';DET=null;$('#drawer').classList.add('open');$('#scrim').classList.add('on');drawerHead();drawTab();loadDetails(false)}
function closeDrawer(){cur=null;$('#drawer').classList.remove('open');$('#scrim').classList.remove('on')}
function drawerHead(){const d=S.devices[cur];if(!d)return;$('#d-name').textContent=d.name;$('#d-role').textContent=d.role+' · '+d.ip;$('#d-dot').className='dot '+(d.status=='up'?'up':'down');
$('#d-tabs').innerHTML=DTABS.map(([k,l])=>`<button class="${curTab==k?'on':''}" onclick="curTab='${k}';drawerHead();drawTab()">${l}</button>`).join('');if(['res','ifs'].includes(curTab))drawTab()}
async function loadDetails(force){const n=cur;try{const r=await api('/api/device/'+encodeURIComponent(n)+(force?'?refresh=1':''));if(cur==n){DET=r;drawTab()}}catch(e){if(cur==n){DET={error:e.message};drawTab()}}}
async function drawTab(){const d=S.devices[cur];if(!d)return;const b=$('#d-body');const i=d.info||{};
const wait='<div class="muted"><span class="spin"></span> Consultando el equipo…</div>';
if(curTab=='res'){b.innerHTML=`<div class="kpis"><div class="kpi"><div class="l">Estado</div><div class="v ${d.status=='up'?'ok':'err'}">${d.status=='up'?'En línea':'Sin respuesta'}</div><div class="s">${d.status=='up'?'respuesta '+d.latency+' ms':esc(d.error)}</div></div>
<div class="kpi"><div class="l">Tráfico</div><div class="v" style="font-size:18px">${bps(d.in_bps)} ↓</div><div class="s">${bps(d.out_bps)} ↑ (interfaces físicas)</div></div>
<div class="kpi"><div class="l">CPU</div><div class="v">${i.cpu!==undefined&&i.cpu!==''?i.cpu+'%':'—'}</div></div><div class="kpi"><div class="l">Memoria</div><div class="v">${i.mem!=null?i.mem+'%':'—'}</div></div></div>
<div class="grid2"><div class="card"><h2>Información del equipo</h2><div class="kv"><div>Modelo</div><div>${esc(i.model||'—')}</div><div>Sistema</div><div>${esc(i.os||'—')} ${esc(i.version||'')}</div><div>Serie</div><div class="mono">${esc(i.serial||'—')}</div>
<div>Uptime</div><div>${esc(i.uptime||'—')}</div><div>IP de gestión</div><div class="mono">${d.ip}</div><div>Grupos Ansible</div><div>${d.groups.map(g=>`<span class="tag">${g}</span>`).join('')}</div><div>Última lectura</div><div>${ago(d.last_ok)}</div></div></div>
<div class="card"><h2>Tráfico total</h2>${chart([{color:'#2dd4bf',data:inS(d.total)},{color:'#60a5fa',data:outS(d.total)}],160)}<div class="legend"><span><i style="background:#2dd4bf"></i>entrada</span><span><i style="background:#60a5fa"></i>salida</span></div></div></div>
<div class="card"><h2>Qué tiene configurado</h2>${d.features.map(f=>`<div style="margin:5px 0"><span class="tag t-${f.k}">${esc(f.k)}</span> ${esc(f.v)}</div>`).join('')}</div>`;return}
if(curTab=='ifs'){const H=await api('/api/history/'+encodeURIComponent(cur)).catch(()=>({}));if(curTab!='ifs')return;const rows=Object.values(d.ifaces).sort((a,b)=>(b.physical-a.physical)||a.name.localeCompare(b.name,undefined,{numeric:true}));
b.innerHTML=`<table><thead><tr><th>Interfaz</th><th>Descripción</th><th>IP</th><th>Admin</th><th>Estado</th><th>Entrada</th><th>Salida</th><th style="width:200px">Últimos minutos</th></tr></thead><tbody>${rows.map(f=>`<tr><td class="mono"><b>${esc(f.name)}</b></td><td>${esc(f.desc)}</td><td class="mono">${esc(f.ip)}</td><td>${f.admin}</td><td><span class="dot ${f.oper=='up'?'up':'down'}"></span> ${f.oper}</td><td class="mono">${bps(f.in_bps)}</td><td class="mono">${bps(f.out_bps)}</td><td>${chart([{color:'#2dd4bf',data:inS(H[f.name]||[])},{color:'#60a5fa',data:outS(H[f.name]||[])}],40,true)}</td></tr>`).join('')}</tbody></table>`;return}
if(curTab=='logs'){const L=LOGS.filter(l=>l.device==cur);b.innerHTML=`<table><thead><tr><th>Hora</th><th>Severidad</th><th>Origen</th><th>Mensaje</th></tr></thead><tbody>${L.map(l=>`<tr><td class="mono" style="white-space:nowrap">${esc(l.time)}</td><td><span class="tag sev${l.sev}">${l.sev} ${SEVN[l.sev]||''}</span></td><td class="mono">${esc(l.facility)}${l.mnemonic?'-'+esc(l.mnemonic):''}</td><td>${esc(l.msg)}</td></tr>`).join('')||'<tr><td colspan="4" class="muted">Sin eventos leídos todavía.</td></tr>'}</tbody></table>`;return}
if(!DET){b.innerHTML=wait;return}if(DET.error){b.innerHTML=`<div class="err">No se pudo consultar: ${esc(DET.error)}</div>`;return}
if(curTab=='proto'){const p=d.proto||{};let live='';for(const [k,arr] of Object.entries(p)){if(!arr||!arr.length)continue;live+=`<div class="card"><h2><span class="tag t-${k.toUpperCase()=='BGP'?'BGP':k.toUpperCase()}">${k.toUpperCase()}</span> vecinos</h2><table><thead><tr>${Object.keys(arr[0]).map(x=>`<th>${x}</th>`).join('')}</tr></thead><tbody>${arr.map(r=>`<tr>${Object.values(r).map(v=>`<td class="mono">${esc(v)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`}
b.innerHTML=live+DET.sections.map(s=>`<h3 style="margin:16px 0 6px;font-size:14px">${esc(s.title)} <span class="muted mono" style="font-weight:400">${esc(s.cmd)}</span></h3><pre>${esc(s.out)||'(sin salida)'}</pre>`).join('')+`<p class="muted">Leído ${new Date(DET.ts*1000).toLocaleTimeString()}</p>`;return}
if(curTab=='cfg'){b.innerHTML=`<div style="display:flex;gap:8px;margin-bottom:10px"><input id="cfgq" placeholder="Buscar en la configuración…" style="flex:1" oninput="hl()"><span class="muted" style="align-self:center">Contraseñas y claves ocultas</span></div><pre id="cfgpre" style="max-height:none">${esc(DET.config)}</pre>`;return}
if(curTab=='plan'){b.innerHTML=`<p class="muted">Lo que Ansible aplica a este equipo (host_vars/${cur}.yml):</p><pre style="max-height:none">${esc(DET.hostvars)}</pre>`}}
function hl(){const q=$('#cfgq').value.toLowerCase();const pre=$('#cfgpre');const lines=DET.config.split('\n');pre.innerHTML=lines.map(l=>q&&l.toLowerCase().includes(q)?`<mark style="background:#2dd4bf33;color:#fff">${esc(l)}</mark>`:esc(l)).join('\n')}
nav();render();refresh().then(fromHash);refreshLogs();stream();setInterval(refresh,10000);setInterval(refreshLogs,60000);
document.addEventListener('keydown',e=>{if(e.key=='Escape')closeDrawer()});
</script></body></html>"""


def main():
    global MON, WEB_PASS
    ap = argparse.ArgumentParser(description="Panel web NOC de NovaCorp (solo lectura)")
    ap.add_argument("--port", type=int, default=8088)
    ap.add_argument("--bind", default="0.0.0.0", help="dirección donde escucha (0.0.0.0 = todas)")
    ap.add_argument("--interval", type=int, default=15, help="segundos entre muestras de tráfico y estado")
    a = ap.parse_args()
    WEB_PASS = os.environ.get("NOVACORP_WEB_PASS", "")
    if not WEB_PASS and PASS_FILE.exists():
        WEB_PASS = PASS_FILE.read_text(encoding="utf-8").strip()
    if not WEB_PASS:
        WEB_PASS = secrets.token_urlsafe(9)
        PASS_FILE.write_text(WEB_PASS + "\n", encoding="utf-8")
        PASS_FILE.chmod(0o600)
    print("Cargando inventario y Vault de", REPO)
    MON = Monitor(max(10, a.interval))
    MON.start()
    ThreadingHTTPServer.daemon_threads = True
    srv = ThreadingHTTPServer((a.bind, a.port), Handler)
    host = socket.gethostname()
    print(f"\nNovaCorp NOC escuchando en http://{a.bind}:{a.port}  (equipo {host})")
    print(f"Usuario: {WEB_USER}   Contraseña: la de NOVACORP_WEB_PASS o {PASS_FILE}")
    print("Ctrl+C para detener.\n", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        for d in MON.devices.values():
            d.sess.close()


if __name__ == "__main__":
    sys.exit(main())
