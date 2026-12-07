# SRV-SYSLOG/NTP (10.2.30.10)

PC con Red Hat Enterprise Linux 9 en la VLAN 30 de HQ (detrás de SW-HQ2 Gi1/0/2, puerta de enlace HQ-R2 `10.2.30.1`). Da la hora y recibe los logs de los 9 equipos.

| Archivo de esta carpeta | Va en el servidor | Para qué |
|---|---|---|
| `chrony.conf` | `/etc/chrony.conf` | Servidor NTP para `10.0.0.0/8`. Se sincroniza con time.cloudflare.com y time.google.com **por IP**, porque el DNS de la PC es el de Tailscale y no resuelve nombres públicos. Si se pierde Internet sigue dando hora con su reloj (`local stratum 10`) |
| `10-remote.conf` | `/etc/rsyslog.d/10-remote.conf` | Recibe syslog en UDP 514. Guarda todo en `/var/log/remote.log` y un archivo por equipo en `/var/log/remote/<EQUIPO>.log` |
| `equipos.json` | `/etc/rsyslog.d/equipos.json` | Traduce la IP de origen al nombre del equipo (lo que no conoce va a `otros.log`) |
| `novacorp-remote.logrotate` | `/etc/logrotate.d/novacorp-remote` | Rota los logs cada día y guarda 30 días comprimidos |

El firewall (firewalld) ya tiene abiertos `123/udp` y `514/udp`.

## Instalar o reconstruir

```bash
sudo cp chrony.conf /etc/chrony.conf
sudo cp 10-remote.conf equipos.json /etc/rsyslog.d/
sudo cp novacorp-remote.logrotate /etc/logrotate.d/novacorp-remote
sudo mkdir -p /var/log/remote && sudo chmod 750 /var/log/remote && sudo restorecon -R /var/log/remote /etc/rsyslog.d
sudo firewall-cmd --permanent --add-port=123/udp --add-port=514/udp && sudo firewall-cmd --reload
sudo rsyslogd -N1 && sudo systemctl restart rsyslog chronyd
```

## Revisar

| Comando | Qué debe mostrar |
|---|---|
| `chronyc sources` | Servidores con `^*` (el elegido) y `^+` |
| `chronyc tracking` | `Stratum 2` y `Leap status : Normal` |
| `sudo chronyc clients` | Los 9 equipos de la red pidiendo hora |
| `sudo tail -f /var/log/remote.log` | Logs de todos los equipos con su nombre |
| `sudo ls /var/log/remote/` | Un archivo por equipo |

En los equipos: `show ntp status` (Cisco) debe decir `Clock is synchronized ... reference is 10.2.30.10`, y `/system ntp client print` (MikroTik) `last-update-from: 10.2.30.10`.

**Ojo con `chrony.conf`:** chrony no acepta comentarios al final de una línea `server`. Si un comentario queda en la misma línea, el servicio no arranca.
