# NovaCorp - automatización de la red con Ansible

Este repositorio configura toda la red empresarial desde **PC-ANSIBLE** (`10.1.99.10`) con un solo comando. Cubre 3 routers Cisco, 2 MikroTik de borde y 4 switches.

```bash
cd ~/novacorp-network
ansible-playbook site.yml --check --diff   # muestra qué cambiaría, sin tocar nada
ansible-playbook site.yml                  # aplica todo en orden
ansible-playbook site.yml                  # 2a corrida: debe dar changed=0 y failed=0
```

## 1. Estructura (doc 11.1)

```
novacorp-network/
├── ansible.cfg              # paramiko (los Catalyst solo aceptan KEX group14-sha1), vault_password_file
├── inventory.yml            # edge (MikroTik), hq, branch, switches; grupo "ios" = todo lo Cisco
├── inventory_isp.yml        # ISP-A, ISP-B, SW-ISP (Equipo 1, se ejecuta desde PC-ISP)
├── group_vars/
│   ├── all/main.yml         # dominio, NTP/Syslog 10.2.30.10, red de gestión, SNMPv3, BGP
│   ├── all/vault.yml        # CONTRASEÑAS, cifrado con ansible-vault
│   ├── ios.yml              # conexión Cisco (network_cli, enable)
│   ├── hq.yml               # IOS XE: las ACL llevan número de secuencia
│   ├── switches.yml         # sintaxis IOS 15.2 de los switches
│   └── edge.yml             # conexión RouterOS (admin+cet511w4098h)
├── host_vars/               # un archivo por equipo: IPs, interfaces, OSPF, EIGRP, puertos, BGP
├── templates/               # base, interfaces, ospf, eigrp, route_maps, l2, services, branch (.j2)
│   └── routeros/            # base, ospf, bgp, nat, services (.j2) para los EDGE
├── roles/                   # base, vlans, l2_security, ospf, eigrp, branch, bgp, nat, services
│                            # + ios_template y routeros (motores que aplican las plantillas)
├── playbooks/               # 01_base ... 08_backup + isp_bgp.yml
├── baseline/                # línea base por equipo (show version / ip route / ip int brief)
├── backups/                 # respaldos diarios (OJO: tienen hashes y claves de los equipos)
├── deploy/                  # servicios systemd (panel web, respaldo diario) y srv-ntp/ (SRV-SYSLOG/NTP)
├── tools/                   # ssh_rsa_2048.py: cambia la llave SSH a 2048 bits probando el acceso antes de guardar
├── noc_dashboard.py         # panel web de monitoreo, pruebas y diagnóstico (sección 7)
└── site.yml                 # importa 01 a 08 en orden
```

## 2. Qué hace cada playbook

| Playbook | Equipos | Qué configura |
|---|---|---|
| `01_base.yml` | todos | Cisco: hostname, dominio, SSH v2, `service password-encryption`, zona horaria, usuario admin, enable secret, banner, interfaces/subinterfaces 802.1Q, SVI de gestión. EDGE: identidad, usuario, PoE apagado, respaldo previo, Loopback0, IPs y listas de interfaces |
| `02_l2.yml` | switches | VLAN con nombre, Rapid-PVST, prioridad de raíz, troncales con nativa 999, PortFast + BPDU Guard + port-security (máx. 2, sticky, restrict) en puertos de usuario, puertos sin uso apagados |
| `03_ospf.yml` | HQ-R1, HQ-R2, EDGE | OSPF 1 multiárea, `passive-interface default`, `area range`, prioridad DR/BDR (100/90/0). En los EDGE, ruta por defecto E1 con métrica 10/20 condicionada a BGP |
| `04_eigrp.yml` | HQ-R2, BR1 | EIGRP 100, interfaces pasivas, resumen 10.3.0.0/16, redistribución mutua con route-maps y etiquetas 100/200, ruta flotante; DHCP VLAN 50/60 y QoS en BR1 |
| `05_bgp_nat.yml` | EDGE1, EDGE2 | AS 65100, eBGP/iBGP con MD5, filtros de entrada y salida, local-pref 200 (EDGE1), prepend ×3 (EDGE2), anuncios /24 + /25 propio con Null0, NAT con pool por EDGE y reglas FORWARD |
| `06_services.yml` | todos | NTP y Syslog hacia 10.2.30.10 (origen Loopback0 en routers), SNMPv3 authPriv (SHA/AES), ACL `VTY-SSH` (solo 10.1.99.0/24) en todas las VTY, ACL de invitados en HQ-R2. EDGE: servicios inseguros apagados, SSH y SNMP solo desde gestión, firewall de entrada |
| `07_verify.yml` | todos | Pruebas automáticas de la sección 14 (OSPF, DR/BDR, resumen, EIGRP, redistribución, BGP, local-pref, anuncios, Internet, traceroute, VLAN/troncales, NTP). Solo lectura |
| `08_backup.yml` | todos | Respaldo de configuración en `backups/AAAA-MM-DD/` y línea base en `baseline/` |
| `isp_bgp.yml` | ISP-A, ISP-B | BGP de los proveedores (Equipo 1). **No probado**: no hay acceso desde PC-ANSIBLE |

`07_verify.yml` nunca detiene la corrida. Si una prueba falla, sale en rojo como `...ignoring` y se cuenta en `ignored=`. **La red está bien cuando todos los equipos terminan con `failed=0` e `ignored=0`.**

## 3. Vault (contraseñas)

`group_vars/all/vault.yml` está cifrado. La clave del Vault vive en `~/.vault_pass` (permisos 600) de PC-ANSIBLE y `ansible.cfg` la lee sola. **Ese archivo no se sube a Git.**

| Comando | Qué hace |
|---|---|
| `ansible-vault view group_vars/all/vault.yml` | Ver las contraseñas |
| `ansible-vault edit group_vars/all/vault.yml` | Cambiarlas |
| `cat ~/.vault_pass` | Ver la clave del Vault (guárdala también fuera del servidor) |

Variables del Vault: `vault_admin_password`, `vault_enable_secret`, `vault_routeros_password`, `vault_routeros_backup_password`, `vault_ebgp_md5`, `vault_ibgp_md5`, `vault_snmp_auth`, `vault_snmp_priv`. Para los ISP hay que agregar `vault_isp_password`.

## 4. Uso diario

| Comando | Qué hace |
|---|---|
| `ansible-playbook site.yml --check --diff --limit HQ-R1` | Ver qué cambiaría en un solo equipo |
| `ansible-playbook playbooks/03_ospf.yml` | Aplicar solo OSPF |
| `ansible-playbook playbooks/07_verify.yml` | Correr las pruebas |
| `ansible-playbook playbooks/08_backup.yml` | Respaldar todo ahora |

Respaldo diario automático: el temporizador de systemd `novacorp-backup.timer` corre `08_backup.yml` todos los días a las 02:00 hora de México (PC-ANSIBLE no tiene `crontab`). Ya está instalado:

```bash
sudo cp deploy/novacorp-backup.service deploy/novacorp-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now novacorp-backup.timer
systemctl list-timers novacorp-backup.timer     # próxima corrida
sudo systemctl start novacorp-backup.service    # respaldar ahora
journalctl -u novacorp-backup                   # resultado de cada corrida
```

## 5. Reconstruir un equipo desde cero (Fase 6)

1. Arranque mínimo por consola (apéndice A del documento): hostname, usuario admin, enable secret, `crypto key generate rsa modulus 2048`, `ip ssh version 2`, Loopback0 o SVI de gestión, `line vty` con `login local` y `transport input ssh`. Si OSPF/EIGRP todavía no existen, agrega una ruta estática temporal hacia 10.1.99.0/24.
2. Ejecuta `ansible-playbook site.yml --limit <EQUIPO>`. El playbook aplica todo lo demás desde `host_vars/<EQUIPO>.yml`.
3. Quita la ruta temporal y vuelve a correr el comando del paso 2: debe dar `changed=0`.

En los EDGE (MikroTik) el arranque mínimo es el del README del Equipo 4: contraseña `admin`, IP de ether2 y ruta TEMP.

## 6. Cómo se logró la idempotencia

- **Plantillas Cisco.** Las líneas se escriben exactamente como cada IOS las muestra en el running-config. Algunos ejemplos:
  - `ip domain-name` en IOS 15.2 contra `ip domain name` en IOS XE.
  - `spanning-tree portfast` en el 2960 contra `portfast edge` en el C1000.
  - `violation  restrict`, con doble espacio, en SW-BR.
  - Las ACL llevan secuencia solo en IOS XE.
- **`ios_config src` en dos pasos.** Con ansible-core 2.19+, `ios_config src:` ya no evalúa el Jinja2 del archivo. Por eso el rol `ios_template` primero renderiza con `template` y después aplica el archivo ya renderizado.
- **Guardado.** Se hace con un handler (`guardar configuracion`) solo cuando algo cambió. `save_when: modified` reportaría cambio en cada corrida, porque `ntp clock-period` varía sola en los switches.
- **MikroTik.** El rol `routeros` ejecuta `:if (condición) do={ cambio }`, así que solo cambia lo que falta o es distinto. Con `--check` solo evalúa la condición y reporta lo que cambiaría. `community.routeros.command` no soporta check mode por sí mismo.
- **Valores que no se pueden leer.** El usuario SNMPv3 y el usuario/enable secret de Cisco solo se crean si faltan, para no reportar cambio en cada corrida. En los EDGE, la contraseña de admin y las claves SNMPv3 se vuelven a aplicar en cada corrida sin marcar cambio (`always`).

## 7. Panel web de monitoreo (`noc_dashboard.py`)

Página web para ver y probar la red sin entrar equipo por equipo. Usa las credenciales del Vault. En los equipos solo ejecuta `show` / `print` / `export` / `ping` / `traceroute`; nunca cambia configuración.

| Sección | Qué muestra |
|---|---|
| **Topología** | Diagrama en vivo: enlaces arriba/caídos, grosor según tráfico, últimas alertas |
| **Inventario** | Modelo, versión, serie, uptime, CPU, memoria y puertos de cada equipo |
| **Tráfico** | Gráficas por equipo e interfaz, interfaces con más tráfico |
| **Alertas** | Línea de tiempo: equipos que dejan de responder, interfaces que bajan/suben, vecinos OSPF/EIGRP/BGP que caen o vuelven y logs de severidad 0-3. Avisos emergentes en la página. Se guardan en `~/.novacorp_noc/events.jsonl` |
| **Logs** | Logs de todos los equipos con filtros |
| **Configuración** | Relaciones OSPF/EIGRP/BGP en vivo, conexiones y qué tiene configurado cada equipo |
| **Direccionamiento** | Tabla de redes, VLAN, IPs, DHCP y ACL (desde host_vars) con el estado real de cada interfaz |
| **Ruta del tráfico** | Origen → destino: consulta la tabla de rutas real de cada router (`show ip cef` / `/ip route`) y dibuja el camino en la topología, switches incluidos |
| **Diagnóstico** | Ping y traceroute desde cualquier equipo (solo acepta una IP como destino) |
| **Seguridad** | Revisión del endurecimiento con puntaje: SSH v2, RSA ≥ 2048, VTY solo SSH con ACL, SNMPv3 sin comunidades, servicios inseguros apagados, NTP/Syslog, VLAN nativa 999, BPDU Guard, port-security, puertos sin uso apagados. Se repite cada 15 min |
| **Pruebas** | Botón que corre `07_verify.yml` y muestra cada prueba en verde/rojo |
| **Cambios manuales** | Corre `01`-`06` con `--check --diff` (no aplica nada) y muestra qué equipos ya no coinciden con el repositorio |
| **Respaldos** | Corre `08_backup.yml`, lista el historial de `backups/` y compara dos fechas, o una fecha contra la configuración actual |

```bash
cd ~/novacorp-network
python3 noc_dashboard.py                      # escucha en el puerto 8088
python3 noc_dashboard.py --port 8088 --interval 15
```

- Se abre en `http://<IP de PC-ANSIBLE>:8088` (por ejemplo `http://100.95.78.100:8088` por Tailscale o `http://10.1.99.10:8088` desde la red de gestión).
- Usuario `noc`. La contraseña se toma de `NOVACORP_WEB_PASS`, si no de `~/.noc_web_pass`; si no existe, se genera y se guarda ahí (permiso 600). Para verla: `cat ~/.noc_web_pass`.
- Mantiene una sola sesión SSH por equipo para no llenar los logs con inicios de sesión.
- **Detección rápida.** Hace ping a cada equipo cada 2 s: si falla 2 veces seguidas, lo marca caído (~4 s). Cada 2 s también lee el estado up/down de las interfaces y los vecinos OSPF/EIGRP/BGP por la sesión SSH ya abierta (`show interfaces | include line protocol`; la ronda completa tarda ~0.2 s). La página recibe cada alerta al instante por `/api/stream` (Server-Sent Events) sin esperar al refresco. El tráfico se sigue midiendo cada 15 s.
- Si se cae el enlace de PC-ANSIBLE (SW-HQ1 Gi1/0/1 hacia HQ-R1), todos los equipos detrás de él aparecen caídos a la vez: el panel ya no los alcanza.
- Las acciones (playbooks, ping) solo se aceptan con el encabezado `X-NOC` que manda la propia página, para que otro sitio no pueda dispararlas. Solo corre un playbook a la vez.

### Arranque automático (systemd)

El panel queda instalado como servicio `novacorp-noc` y arranca solo al encender PC-ANSIBLE:

```bash
sudo cp deploy/novacorp-noc.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now novacorp-noc
systemctl status novacorp-noc                 # ver si está corriendo
journalctl -u novacorp-noc -f                 # ver su salida
sudo systemctl restart novacorp-noc           # reiniciarlo después de actualizar el archivo
```

## 8. Estado y pendientes

- **SRV-SYSLOG/NTP (10.2.30.10): resuelto.** Ya sincroniza con Internet (estrato 2) y los 9 equipos toman la hora de él; SW-BR, que tenía la fecha en 1993, ya está corregido. Los logs de todos los equipos llegan y se guardan por equipo en `/var/log/remote/`. Su configuración y cómo reconstruirlo están en `deploy/srv-ntp/`.
- **Endurecimiento: resuelto (100% en la revisión de seguridad del panel).**
  - `base.j2` apaga `ip http server` / `ip http secure-server` y pone la hora local en los logs (`service timestamps ... localtime show-timezone`).
  - SW-HQ1 y SW-BR usan una llave SSH de 2048 bits con etiqueta `SSH-RSA-2048` (`ssh_rsa_label` en su host_vars). Se cambió con `tools/ssh_rsa_2048.py`, que prueba entrar con la llave nueva antes de guardar; si se reconstruye el switch, el rol `base` la genera sola.
  - Acceso de laboratorio de los EDGE retirado (`edge_lab_access: false`): sin IP `192.168.88.1` en ether5, Winbox apagado y SSH solo desde `10.1.99.0/24`. **Ya no hay Winbox de rescate:** si se pierde la gestión por SSH, la entrada es por consola.
- **Prueba 15 (conmutación por falla).** No se automatizó porque corta Internet unos segundos. Si se hace a mano, la sección **Alertas** del panel muestra la caída y la recuperación de cada enlace y sesión BGP.
- **`isp_bgp.yml` sin probar.** Depende del Equipo 1: desde PC-ANSIBLE no hay acceso a ISP-A/ISP-B.
- **Punto único de falla de la gestión.** PC-ANSIBLE sale por SW-HQ1 Gi1/0/1 → HQ-R1. Si ese enlace cae, Ansible y el panel dejan de ver toda la red aunque los equipos sigan funcionando.
