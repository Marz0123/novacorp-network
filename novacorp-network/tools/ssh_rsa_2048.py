#!/usr/bin/env python3
"""Cambia la llave RSA de SSH a 2048 bits en un switch Cisco sin perder el acceso.

Uso (desde ~/novacorp-network en PC-ANSIBLE):
    python3 tools/ssh_rsa_2048.py SW-HQ1 [SW-BR ...]

Pasos por equipo:
  1. Abre una sesión SSH y genera una llave nueva con etiqueta SSH-RSA-2048 (no borra la anterior).
  2. Le indica a SSH que use esa llave (ip ssh rsa keypair-name SSH-RSA-2048).
  3. Abre una SEGUNDA sesión para comprobar que se puede entrar y que la llave es de 2048 bits.
  4. Solo si la prueba pasa guarda la configuración (write memory). Si falla, regresa a la llave anterior
     desde la primera sesión, que sigue abierta, y no guarda nada.
Las credenciales salen del Vault (igual que noc_dashboard.py).
"""
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from noc_dashboard import CiscoSession, load_inventory, load_vault, rsa_bits  # noqa: E402

LABEL = "SSH-RSA-2048"


def raw(sess, line, timeout=30):
    """Manda una línea y espera cualquier prompt (también los de modo configuración)."""
    sess.shell.send(line + "\n")
    buf, end = "", time.time() + timeout
    while time.time() < end:
        if sess.shell.recv_ready():
            buf += sess.shell.recv(65535).decode("utf-8", "replace")
            if re.search(r"\n\S+(\(config[^)]*\))?#\s*$", buf.replace("\r", "")):
                return buf
        else:
            time.sleep(0.1)
    raise TimeoutError(f"sin prompt después de: {line}")


def fix(name, ip, creds):
    user, pw, en = "admin", creds["vault_admin_password"], creds["vault_enable_secret"]
    s1 = CiscoSession(ip, user, pw, en)
    s1.connect()
    before = rsa_bits(s1.run(["show ip ssh"])[0])
    print(f"{name}: llave actual {before} bits")
    if before >= 2048:
        print(f"{name}: ya cumple, no se toca")
        s1.close()
        return True
    raw(s1, "configure terminal")
    out = raw(s1, f"crypto key generate rsa general-keys label {LABEL} modulus 2048", 180)
    print(f"{name}: " + " ".join(l.strip() for l in out.splitlines() if "%" in l or "OK" in l)[:200])
    raw(s1, f"ip ssh rsa keypair-name {LABEL}")
    raw(s1, "end")
    time.sleep(2)
    ok = False
    try:
        s2 = CiscoSession(ip, user, pw, en)
        s2.connect()
        after = rsa_bits(s2.run(["show ip ssh"])[0])
        s2.close()
        ok = after >= 2048
        print(f"{name}: prueba con sesión nueva OK, llave {after} bits")
    except Exception as e:  # no se pudo entrar con la llave nueva
        print(f"{name}: la prueba FALLÓ ({e})")
    if ok:
        out = raw(s1, "write memory", 120)
        print(f"{name}: guardado ({'OK' if '[OK]' in out else out.strip()[-80:]})")
    else:
        raw(s1, "configure terminal")
        raw(s1, f"no ip ssh rsa keypair-name {LABEL}")
        raw(s1, "end")
        print(f"{name}: se regresó a la llave anterior, no se guardó nada")
    s1.close()
    return ok


def main():
    inv = load_inventory()
    creds = load_vault()
    res = {}
    for name in sys.argv[1:]:
        res[name] = fix(name, inv[name]["ansible_host"], creds)
    return 0 if all(res.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
