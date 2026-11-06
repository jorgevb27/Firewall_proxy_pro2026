# Sistema PRO — Arquitectura

Documento de diseño que responde a la sección 70 de la especificación (`prompt pro.txt`).
Cubre los 13 puntos pedidos antes de escribir código y marca qué se implementa en cada fase.

---

## 0. Limitaciones técnicas y decisiones (léase primero)

La especificación pide explícitamente no inventar soluciones. Estas son las limitaciones reales
y la alternativa elegida:

| Tema | Limitación real | Decisión |
|---|---|---|
| Plataforma | nftables, `ip rule`, Squid, Suricata y ClamAV son Linux. | El **data plane** sólo corre en Linux (Debian 12 / Ubuntu 24.04, kernel ≥ 5.10). El **control plane** (API/DB/dashboard) es portable y se puede desarrollar en Windows/macOS. |
| Dashboard como punto único de falla | Si la API aplica reglas directamente, una caída de la API/DB deja el sistema sin control. | Se separan dos procesos: `fwpro-agent` (root, data plane) persiste el último estado aplicado en disco y lo reaplica al arrancar; la API sólo le *entrega* estados nuevos. Ver §1. |
| Dominio en reglas de firewall | nftables trabaja con IPs; un dominio puede cambiar de IP o compartir CDN. | El filtrado por dominio se hace en **Proxy (Squid) + DNS (RPZ)** en Fase 2. En firewall sólo se aceptan sets de IP alimentados por resolución DNS, marcados como `INFERRED`. |
| Filtrado por MAC | La MAC sólo es visible en el mismo segmento L2. Detrás de un router no existe. | Las reglas MAC sólo se compilan para tráfico que entra por interfaces LAN directas. El binding IP↔MAC (`ip . ether`) es anti-spoofing, no autenticación: una MAC se puede clonar. Para autenticación real: 802.1X en los switches (fuera del alcance del gateway). |
| HTTPS / WhatsApp / QUIC | Tráfico cifrado extremo a extremo (WhatsApp usa Signal Protocol, certificate pinning). | Sin inspección TLS sólo se observan metadatos (SNI, IP, puerto). Los archivos de WhatsApp son **NOT_INSPECTABLE** siempre. La inspección TLS (Fase 5) es opcional, con CA propia, auditada y con lista de exclusiones. QUIC se puede bloquear (UDP/443) para forzar fallback a TCP inspeccionable. |
| Anti-ransomware desde la red | El gateway no ve procesos, registro ni shadow copies de los equipos. | Desde la red se detectan señales observables: escritura SMB masiva, fan-out lateral, IOC, firmas Suricata. Lo demás requiere un agente endpoint (EDR) — se define la interfaz de integración, no se finge. |
| Sandbox | Ejecutar malware en el mismo host del firewall es inaceptable. | Sandbox en host/VM aislado y separado (p. ej. CAPE), integrado por API. Opcional. |
| Balanceo por conexión con NAT | Una sesión HTTPS que cambia de WAN a mitad rompe (IP pública distinta). | Balanceo **por conexión con `ct mark` persistente**: la conexión se queda en la WAN donde nació. Opción "por dispositivo" para apps sensibles a la IP de origen (banca). |
| Failover de sesiones | Las conexiones TCP vivas en una WAN caída no sobreviven al cambio (cambia la IP pública). | Se documenta. El failover redirige conexiones **nuevas**; las existentes se cierran (`conntrack -D` por mark) para que reconecten rápido. |
| MAC detrás de un switch L3 | Si el core switch enruta las VLAN, todo llega al gateway con la MAC del switch. | `device_binding` admite `ip_mac`, `mac` o `ip`. Con enrutamiento en el switch se usa `ip`; para binding MAC el gateway debe ser el router de las VLAN (trunk con subinterfaces). |
| Acción QUARANTINE en reglas | Añadir equipos a un set dinámico desde una regla se perdería en el siguiente apply atómico. | Fase 1: la cuarentena es un **estado del equipo** (set `quarantined_*`). La acción de regla llega en Fase 4, con el agente persistiendo las cuarentenas dinámicas. |
| `nftables` 1.0.6 (Debian 12) | El JSON de `nft -j` omite el comentario de la tabla (detectado por la prueba de integración). | La verificación post-apply lee la salida de texto de `nft list table`, estable entre versiones. |
| `/etc/nftables.conf` de Debian | Empieza con `flush ruleset`: reiniciar `nftables.service` borra la tabla fwpro. | El agente comprueba cada 30 s que el kernel tiene la versión aplicada y la repara (evento `config.drift`). |

---

## 1. Arquitectura final

```text
                 ┌────────────────────── CONTROL PLANE (puede caer) ───────────────────────┐
                 │                                                                          │
  Navegador ───▶ │  Dashboard Next.js ──▶ API FastAPI ──▶ PostgreSQL (config, inventario,   │
                 │                          │   │          eventos, auditoría, versiones)   │
                 │                          │   └──────▶ Redis (cache, pub/sub, Celery)     │
                 │                          │                                               │
                 └──────────────────────────┼───────────────────────────────────────────────┘
                                            │ DesiredState (JSON versionado + sha256)
                                            │ HTTP sobre unix socket, token
                 ┌──────────────────────────▼──── DATA PLANE (nunca depende de lo de arriba) ┐
                 │  fwpro-agent (root, systemd)                                              │
                 │   ├─ compiler (puro): DesiredState + salud WAN ──▶ nft ruleset + ip rules │
                 │   ├─ applier: BACKUP → VALIDATE → SIMULATE (nft -c) → APPLY → VERIFY      │
                 │   │           → ROLLBACK si falla / commit-confirm con auto-revert        │
                 │   ├─ health monitor: ICMP + DNS + HTTPS + TCP por WAN (SO_BINDTODEVICE)   │
                 │   ├─ failover/LB state machine ──▶ recompila y reaplica sin la API        │
                 │   ├─ /var/lib/fwpro/state/{current,previous}.json  (sobrevive reinicios)  │
                 │   └─ /var/lib/fwpro/events.jsonl  (cola local; la API la consume)         │
                 │                                                                           │
                 │  Kernel: nftables (table inet fwpro) · ip rule/route tables · conntrack   │
                 │  Fase 2+: Squid · Unbound(RPZ) · Suricata(NFQUEUE) · ClamAV(c-icap)       │
                 └───────────────────────────────────────────────────────────────────────────┘
```

**Garantías de independencia** (spec §4 y §32):

- El agente arranca con `current.json` del disco; no necesita API, DB, Redis ni notificadores.
- Las reglas viven en el kernel; si el agente también muere, el tráfico sigue con la última
  configuración aplicada (nftables no depende del proceso que las cargó).
- Failover es responsabilidad del agente: la API caída no impide cambiar de WAN.
- Los eventos se escriben primero a un archivo local; la API los recoge cuando está disponible
  (modelo *pull*), así una API caída no pierde eventos ni bloquea al agente.

**Por qué un único `table inet fwpro`:** el agente sólo reemplaza su propia tabla en una
transacción atómica (`add table` + `delete table` + definición completa en un único `nft -f`).
No toca tablas de Docker, fail2ban u otras. Si la transacción falla, el kernel no aplica nada.

## 2. Dependencias

| Componente | Versión mínima | Rol | Fase |
|---|---|---|---|
| Linux kernel | 5.10 | nftables con NAT en familia `inet`, `numgen`, concatenaciones | 1 |
| nftables | 1.0 | firewall/NAT/marcas | 1 |
| iproute2 | 5.10 (`ip -j`) | tablas de routing, `ip rule`, vecinos ARP | 1 |
| iputils-ping | — | health check ICMP con `-I iface` | 1 |
| conntrack-tools | 1.4 | limpieza de sesiones al hacer failover | 1 |
| Python | 3.11 | agente y API | 1 |
| PostgreSQL | 15 | configuración/inventario/auditoría | 1 |
| Redis | 7 | broker compartido del hub en tiempo real cuando haya varias instancias de API | no incluido: con una instancia de API no hace falta (ver §20.3 y docs/LOAD_TESTS.md) |
| Squid (`squid-openssl`) | 5.7 | proxy explícito/transparente, filtrado SNI (necesita build OpenSSL) | 2 |
| Unbound | 1.17 | DNS interno, bloqueo de dominios (`local-zone always_nxdomain`), anti-bypass DNS | 2 |
| Suricata | 7 (Debian 12: bookworm-backports) | IDS (af-packet) / IPS (NFQUEUE) | 4 |
| ClamAV + c-icap | 1.0 | antivirus para Squid (ICAP) y mail | 5 |
| Prometheus / Loki | — | métricas / logs de alto volumen | 3 |

Python: FastAPI, SQLAlchemy 2, psycopg 3, Pydantic 2, PyJWT, httpx, Alembic, pytest.
Sin dependencias Python en el agente más allá de Pydantic/FastAPI/uvicorn (el agente debe ser
pequeño y auditable).

## 3. Estructura de directorios

```text
backend/
├── pyproject.toml
├── alembic/                    migraciones
├── fwpro/
│   ├── core/                   settings, logging, event bus, utilidades
│   ├── database/               engine, sesión, modelos ORM
│   ├── security/               hashing, JWT, RBAC
│   ├── state/                  DesiredState: contrato control plane ↔ data plane (interfaces,
│   │                           LAN, WAN, rutas, PBR, NAT, reglas, equipos) + validación semántica
│   ├── firewall/               compilador nftables (filtro, NAT, marcas multi-WAN)
│   ├── multiwan/               health checks, máquina de estados failover/LB, selección de WAN
│   ├── routing/                compilador de rutas estáticas + Policy Based Routing
│   ├── devices/                descubrimiento ARP, detección de cambios IP/MAC y spoofing
│   ├── audit/                  registro de auditoría
│   ├── backup/                 estado ↔ DB, versiones de configuración, diff, rollback
│   ├── monitoring/             persistencia e ingesta de eventos del agente
│   ├── agent/                  data plane: daemon, applier, store en disco, API local
│   └── api/                    app FastAPI, routers (CRUD genérico de objetos de red)
├── tests/
frontend/                       Fase 3 (Next.js, mockup en foto.png)
deploy/                         systemd units, ejemplos
docs/
```

Los módulos de Fase 2+ (`proxy/`, `ids/`, `antivirus/`, …) se crean cuando se implementan; no se
dejan carpetas vacías que aparenten funcionalidad.

## 4. Modelo de datos

PostgreSQL guarda configuración, inventario, eventos resumidos y auditoría. **No** guarda paquetes
ni flujos individuales (spec §46): eso va a Loki/ClickHouse (Fase 3).

Fase 1 (implementado):

| Tabla | Campos clave |
|---|---|
| `users` | username, password_hash (scrypt), role, is_active, mfa_secret (Fase 8), failed_logins, locked_until |
Los objetos de configuración de red se guardan como `id` + `spec` JSON validado por el modelo
Pydantic correspondiente de `fwpro.state` (única fuente de verdad del esquema): siempre se leen y
escriben completos y nunca se filtran por campo. Inventario, eventos, auditoría y usuarios sí
tienen columnas e índices.

| Tabla | Contenido de `spec` / campos |
|---|---|
| `interfaces` | name, role (`wan`/`lan`/`dmz`/`mgmt`), description |
| `lans` | name, interface, network, gateway, vlan_id |
| `wans` | name, interface, gateway, address (vacío = DHCP), dns[], priority, weight, bandwidth, enabled, health. `fwmark = 0x100+id`, `tabla = 100+id` |
| `routes` | destination, gateway, interface, metric |
| `pbr_rules` | order, src, dst, src_mac, in_interface, protocol, dst_ports, wan_id, fallback, enabled |
| `nat_rules` | type (`masquerade`/`snat`/`dnat`/`one_to_one`), wan_id, match, to_address, to_port, reflection |
| `firewall_rules` | chain, order, src/dst, src_mac, in/out_interface, protocol, dst_ports, action, log, enabled |
| `devices` | mac (único), ip, hostname, vendor, user_name, vlan_id, switch, switch_port, status (`unknown`/`authorized`/`blocked`/`quarantined`), first_seen, last_seen |
| `device_observations` | historial de cambios IP/MAC detectados |
| `settings` | key → JSON (todo lo configurable desde el dashboard, spec §2) |
| `events` | id, type, severity, source, device, ip, mac, user, timestamp, description, action, status, metadata (spec §64) |
| `audit_logs` | user, ip, action, target, before, after, result, timestamp |
| `config_versions` | version, sha256, state (JSON), author, comment, status (`draft`/`applied`/`failed`/`rolled_back`), applied_at |

Fases siguientes añaden: `vlans`, `acl_rules`, `proxy_rules`, `applications`, `domains`,
`categories`, `alerts`, `notifications`, `notification_channels`, `security_events`,
`malware_events`, `file_scans`, `quarantine_files`, `antivirus_engines`, `sandbox_jobs`,
`ioc_indicators`, `schedules`, `bandwidth_policies`, `backups` (lista completa de spec §45).

## 5. APIs

REST bajo `/api`, JWT Bearer, RBAC por permiso. Fase 1:

| Ruta | Métodos | Permiso |
|---|---|---|
| `/api/auth/login`, `/api/auth/me` | POST, GET | público / autenticado |
| `/api/users` | CRUD | `users:manage` |
| `/api/interfaces`, `/api/lans` | CRUD | `network:write` |
| `/api/wans` | CRUD | `network:write` |
| `/api/wans/status` | GET (consulta al agente) | `network:read` |
| `/api/multiwan/policy` | GET, PUT | `network:write` |
| `/api/routes/static`, `/api/routes/pbr` | CRUD | `network:write` |
| `/api/nat` | CRUD | `firewall:write` |
| `/api/firewall/rules` | CRUD | `firewall:write` |
| `/api/firewall/settings` | GET, PUT | `firewall:write` |
| `/api/devices` | CRUD, `/{id}/authorize`, `/{id}/block`, `/{id}/quarantine` | `devices:write` |
| `/api/devices/discover` | POST (importa tabla ARP del agente) | `devices:write` |
| `/api/config/preview` | GET: estado deseado + ruleset nft compilado, sin aplicar | `config:read` |
| `/api/config/apply` | POST: versiona y entrega al agente (con `confirm_timeout`) | `config:apply` |
| `/api/config/confirm` | POST: confirma un apply pendiente | `config:apply` |
| `/api/config/versions`, `/{v}`, `/{a}/diff/{b}`, `/{v}/rollback` | GET/POST | `config:read` / `config:apply` |
| `/api/audit` | GET | `audit:read` |
| `/api/events` | GET | `events:read` |
| `/api/health` | GET | público |

API del agente (unix socket `/run/fwpro/agent.sock`, token compartido, sólo local):
`GET /status`, `POST /apply`, `POST /confirm`, `POST /rollback`, `GET /wans`, `GET /neighbors`,
`GET /events?after=N`.

## 6. Eventos

Formato único (spec §64): `id, type, severity, source, device, ip, mac, user, timestamp,
description, action, status, metadata`.

Severidades: `info`, `warning`, `high`, `critical`.

Tipos Fase 1: `wan.down`, `wan.up`, `wan.degraded`, `wan.failover`, `wan.failback`,
`config.applied`, `config.failed`, `config.rolled_back`, `config.auto_reverted`,
`device.unknown`, `device.ip_changed`, `device.mac_changed`, `device.ip_conflict`,
`device.spoofing_suspected`, `auth.login_failed`, `auth.locked`.

Event bus: en Fase 1 es in-process (suscriptores síncronos: persistencia en `events`, log). En
Fase 3 se añade el publicador Redis → WebSocket, y en Fase 7 los notificadores (WhatsApp,
Telegram, email) como suscriptores con cooldown/deduplicación (spec §40). Los suscriptores nunca
pueden bloquear al publicador: errores se registran y se descartan.

## 7. Permisos (RBAC)

| Permiso | SUPERADMIN | ADMIN | NETWORK_ADMIN | SECURITY_ADMIN | AUDITOR | MONITOR | READ_ONLY |
|---|---|---|---|---|---|---|---|
| `users:manage` | ✔ | | | | | | |
| `network:read` | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `network:write` | ✔ | ✔ | ✔ | | | | |
| `firewall:read` | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `firewall:write` | ✔ | ✔ | ✔ | | | | |
| `devices:read` | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `devices:write` | ✔ | ✔ | ✔ | ✔ | | | |
| `config:read` | ✔ | ✔ | ✔ | ✔ | ✔ | | |
| `config:apply` | ✔ | ✔ | ✔ | | | | |
| `events:read` | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ | ✔ |
| `audit:read` | ✔ | ✔ | | | ✔ | | |
| `security:*`, `quarantine:release` | Fase 4/5: SUPERADMIN, ADMIN, SECURITY_ADMIN | | | | | | |

`SECURITY_ADMIN` puede bloquear/aislar equipos (`devices:write`) pero no reescribir el firewall.

## 8. Flujo de seguridad

1. **Deny by default** (spec §6): `forward` con `policy drop`. Un equipo LAN sólo sale a WAN si su
   par `IP . MAC` está en el set `authorized`. Desconocido → sin Internet; aparece como
   `device.unknown` vía descubrimiento ARP → un administrador lo autoriza → entra en el set.
2. **Anti-spoofing**: el binding `IP . MAC` hace que un equipo que cambia su IP o clona otra MAC
   pierda salida. El descubrimiento detecta IP duplicada (misma IP con dos MAC) y cambios.
3. **Bloqueo/cuarentena**: sets `blocked` y `quarantined` evaluados antes que cualquier allow.
   Cuarentena = sólo DNS interno + servidores permitidos (lista configurable, spec §29).
4. **Protección del propio firewall**: `input` con `policy drop`; acceso de gestión (SSH/HTTPS) sólo
   desde CIDRs de administración. El compilador **rechaza** un estado sin ninguna vía de gestión
   (anti-lockout), y el apply remoto usa commit-confirm con auto-revert.
5. **Anti-bypass DNS** (base, Fase 1): opcionalmente se redirige/bloquea DNS saliente (53/853)
   que no vaya a los resolvers internos. DoH/VPN/TOR se completan en Fase 2/4.
6. API: JWT de corta duración, scrypt, bloqueo por intentos fallidos, RBAC, validación Pydantic
   estricta en cada entrada, SQLAlchemy parametrizado, auditoría de todo cambio. HTTPS y MFA en el
   reverse proxy / Fase 8.

## 9. Estrategia de instalación

- `install.sh` (Debian/Ubuntu, root): instala paquetes del sistema, crea usuario `fwpro`,
  directorios `/var/lib/fwpro`, `/run/fwpro`, genera token del agente en `/etc/fwpro/agent.env`
  (0600), habilita `net.ipv4.ip_forward`, instala la unidad systemd `fwpro-agent.service`.
- `docker-compose.yml`: PostgreSQL + Redis + API. El agente **no** va en contenedor: necesita
  `CAP_NET_ADMIN` sobre la red del host y debe sobrevivir a que Docker se caiga.
- `.env.example`: todas las variables; secretos nunca en Git.
- Wizard de 14 pasos (spec §55): Fase 3, sobre los mismos endpoints de la API.

## 10. Estrategia de backup

- Cada cambio aplicado genera una `config_version` inmutable (JSON completo + sha256 + autor).
- El agente guarda `current.json` y `previous.json` y, antes de cada apply, un snapshot del ruleset
  real del kernel (`nft -j list ruleset`) en `/var/lib/fwpro/backups/<timestamp>/`, rotando N.
- `pg_dump` diario de la base (script en `deploy/`), retención configurable.

## 11. Estrategia de rollback

Pipeline del agente (spec §43, §66):

```text
BACKUP     snapshot kernel + estado previo en disco
VALIDATE   Pydantic + validación semántica (refs, anti-lockout, solapamientos)
SIMULATE   nft -c -f ruleset   (el kernel valida sin aplicar)
APPLY      nft -f (transacción atómica) + ip -batch (rules/routes)
VERIFY     la tabla existe y su hash coincide; gateways de WAN alcanzables
ROLLBACK   si cualquier paso falla → reaplica previous.json
```

Commit-confirm: un apply con `confirm_timeout=N` se revierte solo si nadie llama a `/confirm` en N
segundos (si el administrador se bloqueó a sí mismo, el sistema se recupera solo).

Desde el dashboard: rollback a cualquier `config_version` (se reaplica como un apply nuevo, con su
propio registro de auditoría).

## 12. Pruebas

- **Unitarias (sin root, cualquier SO):** compilador nftables, máquina de estados de failover,
  parsers (`ping`, `ip -j`), codec DNS, detección de conflictos IP/MAC, RBAC, pipeline del applier
  con un runner de comandos simulado (incluye caminos de fallo y rollback).
- **API:** TestClient + SQLite en memoria; autenticación, permisos, CRUD, preview/apply/rollback.
- **Integración nftables real:** `tests/integration/` valida el ruleset generado con `nft -c` dentro
  de un contenedor Linux con `CAP_NET_ADMIN` (sin tocar la red del host).
- **Laboratorio (Fase 8):** red virtual con netns (LAN, 3 WAN simuladas) para probar failover,
  NAT y PBR de extremo a extremo; muestras EICAR (nunca malware real) para antivirus.

## 13. Fases

| Fase | Contenido | Estado |
|---|---|---|
| 1 | Linux, firewall, interfaces, LAN, WAN, multi-WAN, routing, NAT, inventario | **implementado** |
| 2 | ACL, VLAN, proxy Squid, control de navegación, aplicaciones | **implementado** (ver §14) |
| 3 | Monitoreo, WebSocket, tráfico, dashboard NOC (foto.png) | **implementado** (ver §15) |
| 4 | IDS/IPS Suricata, Security Center, alertas | **implementado** (ver §16) |
| 5 | ClamAV, Secure File Gateway, cuarentena, anti-ransomware | **implementado** (ver §17) |
| 6 | Sandbox, IOC, respuesta automática | **implementado** (ver §18) |
| 7 | WhatsApp, Telegram, email, reportes | implementada (§19) |
| 8 | HA, optimización, hardening, pruebas de carga | implementada (§20–21) |

## 14. Fase 2 — diseño implementado

### 14.1 Limitaciones y decisiones

| Tema | Limitación real | Decisión |
|---|---|---|
| HTTPS sin descifrar | Sin inspección TLS solo se ve el SNI. | Squid transparente en modo *peek → splice/terminate*: nunca descifra ni presenta certificado (`generate-host-certificates=off`). Squid exige un certificado en un puerto ssl-bump aunque no lo use: el agente genera uno local, sin distribuir. Un bloqueo HTTPS se ve como error de conexión (página de bloqueo = Fase 5). |
| ECH / QUIC | Ocultan o evitan el SNI que ve el proxy. | `block_quic` fuerza TCP. ECH no se puede filtrar por SNI: se documenta; el bloqueo DNS sigue aplicando. |
| Redirección y deny-by-default | Un `redirect` entrega el paquete al propio gateway: no pasa por la cadena `forward` donde se bloquea a los desconocidos. | Solo se redirige a equipos autorizados (match en el set `authorized_*`); el resto sigue a `forward` y se descarta. Los puertos del proxy en `input` exigen la misma autorización. |
| PBR del tráfico proxificado | El proxy abre las conexiones salientes desde el gateway: las marcas de PBR de la LAN no aplican. | `tcp_outgoing_mark` para reglas PBR que seleccionan por red/MAC/interfaz (interfaz → redes de esa LAN). Reglas con puertos/destino no se pueden expresar en Squid y lo dicen los docs. La config de Squid se re-renderiza con la salud de las WAN y solo se recarga si cambia. |
| Horarios en nftables | `meta hour` se convierte a UTC al cargar el ruleset. | El agente detecta el cambio de offset (horario de verano) y recarga. Ventanas que cruzan medianoche se rechazan (dividir en dos). |
| Bloqueo DNS por grupo | Requiere *views* de Unbound por red cliente. | DNS bloquea para toda la red; las políticas por grupo/horario van en el proxy. |
| Atribución de regla en navegación | Squid no registra qué `http_access` decidió. | Cada línea de regla termina en un ACL `annotate_transaction fwpro_rule=<id>`: los ACL se evalúan de izquierda a derecha y gana la primera línea que coincide, así que la anotación identifica exactamente la regla decisiva. Verificado con Squid real. |
| Formato del log de Squid | Squid no expande `\t` en `logformat` (descubierto en la prueba de integración). | Separador espacio; el único campo libre (usuario) va URL-codificado (`%#un`). |
| Recargas innecesarias | Una cabecera con el número de versión cambiaba los archivos en cada apply y recargaba Squid/Unbound sin motivo (detectado por un test). | Las configuraciones de servicio no llevan versión: política idéntica = bytes idénticos = sin recarga. |
| Navegación en PostgreSQL | Volumen por petición (spec §46). | El agente mantiene una ventana en memoria (100k registros) y un JSONL rotado; Fase 3 lo envía a Loki/ClickHouse. PostgreSQL no recibe registros por petición. |
| Políticas por usuario | Necesitan autenticación de proxy contra AD/LDAP (Kerberos/NTLM/basic). | Pendiente; el campo `user` del log ya se registra cuando exista autenticación. |

### 14.2 Pipeline del agente (ampliado)

```text
VALIDATE  estado + referencias (grupos, horarios, listas, apps, VLAN)
SIMULATE  nft -c  +  squid -k parse  +  unbound-checkconf   (servicios en directorio de staging)
APPLY     VLAN/direcciones → nftables → routing → servicios (instalar atómico + reload si cambió)
VERIFY    tabla nft + reglas ip + `systemctl is-active` de cada servicio habilitado
ROLLBACK  estado previo completo, incluidas VLAN (se borran las creadas por la versión fallida)
```

Squid y Unbound corren como sus propias unidades systemd y siguen funcionando con la última
configuración instalada aunque caigan el agente, la API o la base de datos. Deshabilitar un
servicio en el dashboard lo detiene.

### 14.3 Objetos y API nuevos

| Tabla / ajuste | Ruta |
|---|---|
| `vlans` | `/api/vlans` |
| `address_groups` | `/api/acl/groups` |
| `schedules` | `/api/acl/schedules` |
| `domain_lists` | `/api/domain-lists`, `POST /api/domain-lists/{id}/import` |
| `applications` | `/api/applications`, `POST /api/applications/seed`, `GET /api/applications/usage` |
| `proxy_rules` | `/api/proxy/rules` |
| `settings.proxy` / `settings.dns` | `/api/proxy/settings`, `/api/dns/settings` |
| navegación (agente) | `GET /api/navigation?ip=&domain=&application=&source=&action=` |

Reglas de firewall: nuevos campos `src_group`, `dst_group`, `schedule`, `applications`.
Ajustes de firewall: `block_quic`, `block_doh_resolvers`. LAN: `manage_address`.
## 15. Fase 3 — diseño implementado

### 15.1 Flujo de datos en vivo

```text
kernel ──► agente (cada 5 s)                         API                            navegador
 nft sets acct_up/acct_down (bytes por IP)   ┐
 ip -s link (bytes por interfaz)             ├─► MetricsCollector ─► /metrics/*  ─► poller ─► overview ─► Hub ─► WebSocket /api/ws
 conntrack -L (cada 15 s; mark = WAN)        │     tasas, historia 1 h,             (LiveCache)            │     SSE /api/stream
 /proc, /sys (CPU, RAM, disco, temp.)        ┘     umbrales → eventos                                     └─► GET /metrics (Prometheus)
 Squid/Unbound logs ─► NavigationCollector ─► navigation.jsonl ─► Promtail ─► Loki
 events.jsonl ─────────────────────────────────────────────────► API (PostgreSQL) + Hub + Promtail
```

### 15.2 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| Tráfico por equipo | Recorrer conntrack para 300–1000 equipos cada pocos segundos es caro. | Sets nftables dinámicos con contador por elemento (`update @acct_up { ip saddr }`) en el borde de la LAN: cubre tráfico reenviado, proxificado y DNS. Verificado con tráfico real en un namespace. Los contadores se reinician al recargar la tabla: el agente lo trata como reinicio, nunca como tasa negativa. |
| Equipo online | Una entrada ARP `STALE` puede durar horas. | Online = crecimiento de contadores en los últimos N minutos (configurable) o vecino `REACHABLE/DELAY/PROBE`. Un equipo que aparece en los sets tras la muestra base cuenta como activo (solo el tráfico crea elementos); en la primera muestra tras arrancar el agente los contadores antiguos son ambiguos y no cuentan. |
| WAN de una conexión | — | `conntrack` expone el `mark` de cada conexión = la WAN asignada por fwpro: conexiones por WAN observadas, no estimadas. |
| Redis | Un hub en proceso basta con una instancia de API; Redis sin uso aparentaría una función. | Retirado del compose. El `Hub` tiene una interfaz pensada para un broker compartido (Redis pub/sub) cuando haya HA (fase 8). |
| Autenticación de WebSocket/SSE | Los navegadores no permiten cabeceras en WebSocket/EventSource; un JWT en la URL acaba en logs. | WebSocket: el primer mensaje lleva el token (5 s de plazo, cierre 4401). SSE: ticket de un solo uso de 30 s. |
| Clientes lentos | Un cliente lento no debe frenar a los demás. | Cola acotada por cliente; se descartan los mensajes más antiguos de ese cliente. |
| Datos que aún no existen | IDS (fase 4), antivirus (fase 5). | El dashboard muestra "disponible en la fase N"; la tarjeta de seguridad cuenta eventos reales por severidad (24 h). Nunca se rellenan con ceros ni valores de ejemplo. |
| Historia larga | La API solo guarda la última hora en memoria del agente. | Prometheus guarda métricas (90 días) y Loki la navegación y los eventos (90 días); ambos arrancan por defecto con el stack. |
| Ancho de banda por equipo ("Limitar velocidad", spec §19) | Requiere shaping, no solo contadores; la subida entra por la LAN y HTB solo actúa en salida. | Bajada: HTB en la salida de la interfaz LAN (clase por IP, `u32 ip dst`, fq_codel). Subida: ingress de la LAN redirigido a una IFB propia (`fwifbN`) con HTB (`u32 ip src`). Propiedad: handle `7f0:` y alias `fwpro-managed`; nunca se tocan qdiscs ajenos. Medido con tráfico real: 1000/500 kbit/s → 934/464. |

### 15.3 API nueva

| Ruta | Uso |
|---|---|
| `GET /api/monitoring/overview` | Resumen NOC (equipos, WAN, tráfico, seguridad, sistema, conexiones, apps, categorías, mapa, eventos) |
| `GET /api/monitoring/history?minutes=` | Serie temporal (≤ 60 min) |
| `GET /api/monitoring/devices`, `/{id}` | Equipos en vivo; detalle con conexiones, navegación, eventos e historial |
| `GET/PUT /api/monitoring/settings` | Umbrales de CPU, RAM, disco, temperatura, conntrack; intervalo; ventana online |
| `WS /api/ws`, `GET /api/stream` (+ `POST /api/stream/ticket`) | Tiempo real |
| `GET /metrics` | Prometheus (token bearer) |
| `POST /api/devices/{id}/wan`, `/block-site`, `/limit` | Acciones por equipo: fijar WAN (regla PBR), bloquear dominio o aplicación (regla de proxy), limitar velocidad (tc) |
| `GET /api/config/status` | ¿Hay cambios sin aplicar? (barra de "Aplicar cambios" con auto-revert de 120 s) |

### 15.4 Dashboard

Next.js con exportación estática, servido por nginx (TLS, cabeceras de seguridad, CSP, rate-limit
del login, proxy de `/api` y WebSocket). Páginas: Dashboard NOC, Monitoreo en tiempo real, Equipos,
detalle de equipo con acciones, Multi-WAN, Navegación y Eventos. Las secciones de fases futuras
aparecen deshabilitadas con su número de fase. Los gráficos siguen una paleta categórica validada
(CVD y contraste) contra la superficie de los paneles, y los estados siempre llevan icono y texto.
## 16. Fase 4 — diseño implementado

### 16.1 Flujo

```text
LAN/WAN ──► AF_PACKET (IDS) ─┐
forward ──► nft chain ips ──► NFQUEUE (IPS, bypass) ─► Suricata ─► eve.json ─► SecurityEngine (agente)
conntrack (15 s) ─────────────────────────────────────────────────────────────► heurísticas  │
                                                                                             ▼
             políticas por severidad ─► dyn_quarantine / dyn_block (nft, inmediato, con caducidad)
                                     └► eventos ids.* / security.* ─► API ─► Security Center / WebSocket
```

### 16.2 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| Disponibilidad del IPS | En línea, si Suricata cae la red se detendría. | `queue ... bypass` por defecto (*fail-open*, spec §4). *Fail-closed* opcional. Verificado: con Suricata parado el tráfico pasa. |
| Dónde entra el IPS | Un `queue` en la cadena de filtro saltaría las decisiones de fwpro. | Cadena `ips` en el hook forward con prioridad 10: Suricata solo ve lo que el firewall ya aceptó. |
| Aislamiento efectivo | `ct state established accept` dejaría vivas las sesiones abiertas. | Los sets `dyn_quarantine`/`dyn_block` se evalúan antes de aceptar lo establecido. Verificado con una sesión TCP abierta que se corta. |
| Persistencia del aislamiento | Cada apply/failover reemplaza la tabla y vaciaría los sets. | El agente guarda las entradas con su caducidad y las vuelve a añadir tras cada carga (`post_load`). Adopta también las que añade el kernel por reglas QUARANTINE. |
| Bloquearse a uno mismo | Una alerta sobre el equipo del administrador lo aislaría. | La respuesta automática nunca actúa sobre `management_cidrs` ni `response_exempt`. El aislamiento manual sí es posible (y el anti-lockout de `input` mantiene la gestión del gateway). |
| Configuración de Suricata | Parchear el `suricata.yaml` de la distribución es frágil. | fwpro genera un archivo propio completo y un drop-in de systemd que elige `--af-packet` o `-q N`. Cambio de modo = reinicio (con fail-open no corta tráfico). |
| Severidad | Suricata da prioridad 1–3, no severidad de negocio. | 1 → alta (crítica si la categoría es troyano/malware/C&C/exploit/ransomware), 2 → advertencia, 3 → info. |
| Anti-spam | Un escaneo genera miles de alertas. | Agrupación por (SID, origen, destino) en una ventana configurable; un evento al inicio y un resumen con el recuento al cerrar. |
| Firmas | Requieren Internet; Suricata no arranca sin archivo de reglas. | Archivo vacío inicial para arrancar con reglas locales; `suricata-update` programado; estado y antigüedad visibles; alerta `ids.rules_outdated`. |

### 16.3 API

| Ruta | Uso |
|---|---|
| `GET/PUT /api/security/settings` | Modo IDS/IPS, fail-open, colas, interfaces, HOME_NET, reglas propias, SIDs desactivados, políticas de respuesta, exenciones, umbrales de heurística |
| `GET /api/security/overview`, `/stats` | Resumen del Security Center y tendencia diaria |
| `GET /api/security/incidents`, `PATCH /api/security/incidents/{id}` | Incidentes y su flujo de estados (auditado, con historial) |
| `POST /api/security/isolate`, `/block`, `/release` | Aislar equipo / bloquear IP / liberar, al instante |
| `POST /api/security/rules/update` | Actualizar firmas ahora |

Permisos nuevos: `security:read` (todos los roles de lectura), `security:write` (ajustes IDS) y
`security:respond` (aislar, bloquear, incidentes) para SUPERADMIN, ADMIN y SECURITY_ADMIN.
## 17. Fase 5 — diseño implementado

### 17.1 Flujo

```text
descarga web ─► Squid ─► ICAP RESPMOD (agente, 127.0.0.1:1344) ─► Scanner ─► 204 entregar | 403 página + cuarentena
                                                                  ├─ StaticAnalyzer (tipo real, doble ext., macros, PDF, ZIP)
                                                                  ├─ ClamAV (clamd INSTREAM)
                                                                  └─ caché por SHA-256 / hashes liberados
SMB/HTTP en claro entre equipos ─► Suricata filestore ─► fileinfo (eve) ─► Scanner ─► evento + respuesta (+ cuarentena)
SMB ─► Suricata smb (eve) ─► SmbMonitor ─► security.ransomware_suspected ─► respuesta (aislar)
```

### 17.2 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| Acoplamiento a ClamAV | La spec pide poder cambiar de motor. | Protocolo `AntivirusEngine` (`scan_bytes`, `info`); el `Scanner` combina motores y un analizador estático propio. |
| Extensión engañosa | El nombre no dice el contenido (spec §24). | Tipo real por firma mágica; "ejecutable disfrazado" y doble extensión son SOSPECHOSOS y se bloquean por política. |
| Disponibilidad | Si el análisis cae, la web no debe caer. | ICAP con `bypass=on` y `antivirus.fail_open` para errores de motor (ambos configurables a cerrado). |
| Archivos grandes / streaming | Analizar todo bloquearía vídeo y memoria. | Vídeo/audio/imagen excluidos en Squid; límite `max_scan_mb`: lo mayor es NO_INSPECCIONABLE (registrado, no inventado). |
| HTTPS | Sin descifrar no hay archivo que analizar. | Inspección TLS opcional con CA propia, descarga del certificado, exclusiones, auditada por configuración. Las reglas de denegación se evalúan antes que las exclusiones. |
| Archivos en la LAN | El gateway no está en línea para el SMB entre equipos de la misma VLAN. | Solo se ve lo que cruza el gateway (entre VLAN). Detección + respuesta, no bloqueo en línea. |
| Ransomware | Procesos, registro y shadow copies no son visibles desde la red. | Indicadores de efecto en recursos compartidos (Suricata SMB); EDR documentado como complemento. SMB3 cifrado es opaco. |
| Almacenamiento seguro | Un ejecutable en disco puede ejecutarse por error. | gzip, nombre = SHA-256, sin extensión, 0600 en directorio 0700. Liberar = permitir el hash, nunca entregar el archivo. |
| Volumen | Un registro por archivo analizado no va a PostgreSQL (spec §46). | Ventana en memoria + `scans.jsonl` (Loki); la cuarentena vive en el gateway; los eventos de detección sí van a PostgreSQL. |
| Hallazgos con binarios reales | — | Suricata 7 llama `files` a la salida (no `fileinfo`); ClamAV añade `.UNOFFICIAL` a firmas locales; `security_file_certgen` no crea `/var/lib/squid`. Corregidos. |

### 17.3 API

| Ruta | Uso |
|---|---|
| `GET/PUT /api/antivirus/settings`, `/api/ransomware/settings` | Políticas de análisis, inspección TLS, exclusiones, umbrales de ransomware |
| `GET /api/antivirus/status`, `/scans` | Motor, firmas, contadores, últimos análisis |
| `POST /api/antivirus/scan?filename=` | Analizar un archivo (cuerpo = archivo) |
| `GET /api/antivirus/ca.crt` | Certificado público de la CA de inspección (sin login, para distribuir) |
| `GET /api/quarantine`, `POST /api/quarantine/{sha256}/release`, `DELETE /api/quarantine/{sha256}` | Centro de cuarentena |
## 18. Fase 6 — diseño implementado

### 18.1 Dónde se aplica cada IOC

| Tipo | BLOQUEAR | ALERTAR / INVESTIGAR |
|---|---|---|
| IP / CIDR | set nftables `ioc_block` (intervalos + timeout por elemento), antes de lo establecido | regla Suricata `ip … <> $HOME_NET` |
| Dominio | Unbound NXDOMAIN + Squid `dstdomain` y `ssl::server_name`, antes de cualquier regla | Suricata `dns.query` + `tls.sni` |
| URL | Squid `url_regex` anclada | Suricata `http.host` + `http.uri` |
| Hash | veredicto MALICIOSO en el escáner | veredicto SOSPECHOSO |
| Certificado | `drop` en modo IPS | `tls.cert_fingerprint` |
| Nombre de archivo | SOSPECHOSO + bloqueo | SOSPECHOSO |

SIDs reservados `9 200 000 + id·4 + k`: una alerta de Suricata se traduce de vuelta al IOC (evento `ioc.hit`).

### 18.2 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| Caducidad | La configuración aplicada es estática entre applies. | IP: timeout en el kernel (exacto). Dominios/URL/firmas: el agente detecta el cambio del conjunto activo y vuelve a renderizar (≤ 5 min). |
| Ejecutar malware | Nunca en el gateway ni en producción (spec §26, §27). | Sandbox externo (CAPEv2) en host aislado; fwpro solo sube archivos y lee informes. Mientras se analiza, el archivo sigue bloqueado. |
| Secretos | El token del sandbox no debe quedar en `config_versions`. | Archivo `/etc/fwpro/sandbox.token` leído por el agente. |
| Despliegue seguro de la respuesta | Aislar equipos por error tiene impacto. | Modo simulación: mismas políticas, acciones registradas como `would_*`. El playbook recomendado se carga en simulación. |
| Validación con herramientas reales | — | Encontrado: Suricata rechaza `nocase` en `http.host` (buffer ya en minúsculas). Prueba permanente que valida todos los renderizadores con todas las funciones activas. |
| Sandbox sin CAPE real | No hay instancia CAPE en el entorno de pruebas. | Probado contra un servidor que reproduce los endpoints apiv2; debe validarse contra la instancia real al instalarla. |

### 18.3 API

| Ruta | Uso |
|---|---|
| `/api/iocs` (CRUD), `POST /api/iocs/import` | IOC configurados e importación de feeds |
| `GET /api/iocs/runtime`, `POST /api/iocs/runtime/promote`, `DELETE /api/iocs/runtime/{tipo}/{valor}` | IOC automáticos |
| `GET/PUT /api/sandbox/settings`, `GET /api/sandbox/jobs`, `POST /api/quarantine/{sha256}/sandbox` | Sandbox |
| `GET/POST /api/security/response/recommended`, `GET /api/security/responses` | Playbook y registro de respuestas |

## 19. Fase 7 — diseño implementado

### 19.1 Flujo de notificaciones

```text
agente (EventLog JSONL) ──poller──┐
API (auth, discovery…) ──bus──────┤
                                  ▼
                       Notifier.handle(event)          (no bloquea, nunca lanza)
                         │ classify → categoría (§39) o None
                         │ por canal: severidad mínima + categorías
                         ▼
                       AntiSpam (estado por canal)
                         cooldown por tipo+equipo+firma → resumen al terminar
                         escalada de severidad → envío inmediato
                         límite por hora → digest cada N min
                         ▼
                       cola acotada → worker (reintentos 2 s / 10 s, timeouts)
                         ▼
                       Telegram · WhatsApp (Meta) · SMTP · webhook HMAC
                         ▼
                       tabla notifications (enviado / fallido, intentos, error)
```

### 19.2 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| Independencia (spec §4) | Un servicio externo caído o lento no puede afectar al filtrado ni a la ingesta. | Notificaciones en el plano de control, no en el agente. `handle()` solo encola; cola acotada (los descartes se cuentan); timeouts de 10 s. |
| Credenciales | No deben quedar en claro en la base de datos, en los backups de configuración ni en la auditoría. | Fernet con clave en `/etc/fwpro/secrets.key` (fallback derivado del secreto JWT, con aviso). La API es de solo escritura para el secreto; la auditoría registra "secret_changed", nunca el valor; el token de Telegram se oculta en los errores. Los canales no forman parte de DesiredState. |
| WhatsApp | La API oficial solo permite texto libre dentro de la ventana de 24 h; fuera, plantillas aprobadas. Las pasarelas de "WhatsApp Web" violan los términos y son frágiles. | Cloud API oficial; plantilla con dos parámetros (sin saltos de línea, como exige Meta); sin adjuntos. |
| Ráfagas (spec §40) | Un ransomware genera miles de eventos. | Clave de agrupación tipo+equipo+(SID o hash); un mensaje inmediato + un resumen al final del cooldown; los eventos ya agregados (`count`) suman su peso. |
| VPN no autorizada | El gateway no puede descifrar un túnel. | Categoría derivada de firmas de Suricata (ET POLICY OpenVPN/WireGuard/Tor/IPsec…): tan buena como el conjunto de reglas activo. |
| Historia para reportes (spec §46) | PostgreSQL no guarda tráfico ni navegación por petición. | Tráfico: nuevos contadores Prometheus por equipo y por WAN (`increase()` sobre el periodo, tolera reinicios). Navegación: consultas LogQL a Loki (`count_over_time`, campos de alta cardinalidad extraídos con `| json`). `max_query_length` de Loki ampliado a 2200 h para meses de 31 días. Sin fuente → sección "no disponible" con el motivo. |
| Exportación | Nombres de archivo, firmas y dominios vienen de la red. | CSV con prefijo `'` en celdas que empiezan por `= + - @`; PDF con texto escapado. |
| Reportes perdidos | La API puede estar parada a la hora programada. | La clave de ejecución es la última ocurrencia programada; si difiere de la última enviada, se envía al volver. Un horario nuevo no envía nada hasta su próxima ocurrencia. |

### 19.3 API

| Ruta | Uso |
|---|---|
| `GET/POST /api/notifications/channels`, `PUT/DELETE /api/notifications/channels/{id}`, `POST …/{id}/test` | Canales (permiso `notifications:write`: admin, security_admin) |
| `GET/PUT /api/notifications/policy`, `GET /api/notifications/categories`, `GET /api/notifications/status` | Anti-spam, categorías, estado de la cola |
| `GET /api/notifications` | Historial de envíos |
| `POST /api/reports`, `GET /api/reports`, `GET/DELETE /api/reports/{id}`, `GET /api/reports/{id}/export?format=pdf\|csv\|json[&section=]` | Reportes |
| `GET/PUT /api/reports/schedules`, `POST /api/reports/schedules/{id}/run` | Programación |

## 20. Fase 8 — alta disponibilidad (spec §57)

### 20.1 Topología

```text
                 LAN (VLAN 10/20/30)                         WAN (IP pública estática compartida)
 equipos ── switch ──┬── nodo PRIMARIO   lan.X = .2 ──┐   ┌── wan1 = .11 ──┬── switch ── módem/router ISP
                     │   VIP .1 (VRRP prio 150)       │   │  VIP .10       │
                     └── nodo SECUNDARIO lan.X = .3 ──┘   └── wan1 = .12 ──┘
                                     └──── ha0 (cable directo, 10.255.255.0/30) ────┘
                                           VRRP no · conntrackd UDP 3780 · API del agente TLS 8711
```

- **keepalived** mueve, en un único `vrrp_sync_group`, la IP de puerta de enlace de cada LAN y las IP públicas estáticas
  declaradas. VRRP unicast entre las direcciones propias de los nodos (sin multicast en la LAN). Ambos arrancan en BACKUP y
  decide la prioridad (150/100); el primario recupera el rol pasados `preempt_delay_s`.
- **conntrackd (FTFW)** replica la tabla de conexiones por el enlace `ha0`. El script `ha-notify` (secuencia estándar
  primary-backup) inyecta en el kernel las sesiones replicadas al pasar a MASTER.
- **El mismo DesiredState en los dos nodos.** `FWPRO_HA_NODE` solo elige las direcciones propias y la prioridad, así que el
  ruleset nftables es idéntico (mismo comentario de verificación).
- **SNAT a la IP virtual.** Con una IP pública compartida, el `masquerade` se sustituye por `snat to <VIP>`: masquerade
  elegiría la dirección propia del nodo y las sesiones replicadas no servirían en el otro.
- **Seguridad del VRRP.** nftables solo acepta VRRP de las dos direcciones propias por interfaz y descarta el resto. Sin
  esto, un equipo de la LAN podría anunciar una prioridad mayor y quedarse con la puerta de enlace. conntrackd y la API
  del agente solo se aceptan por `ha0` desde la IP del otro nodo.
- **Configuración sincronizada.** El plano de control corre en el primario. Cada 20 s (y con "Sincronizar ahora") compara
  la versión aplicada del agente local con la del secundario y, si difiere, le envía esa versión: nunca una versión
  pendiente de confirmación. El canal es HTTPS con el certificado autofirmado del secundario fijado (ninguna CA pública es
  válida) y un token propio.
- **Estado y eventos.** Cada agente informa de su rol (activo si tiene todas las VIP; "inconsistente" si solo tiene una
  parte) y emite `ha.master` / `ha.backup` / `ha.split`, que llegan a las notificaciones como "Cambio de WAN/failover".

### 20.2 Verificado en el kernel real

El escenario de integración `ha_scenario.py` levanta dos nodos con keepalived y conntrackd reales y las configuraciones
generadas por fwpro, carga el ruleset en ambos y abre una sesión TCP cliente → servidor a través de las VIP. Después
"apaga" el primario (procesos matados con SIGKILL y enlaces caídos):

| Medida | Resultado |
|---|---|
| El secundario toma las dos VIP | 2,9 s |
| La misma sesión TCP sigue funcionando | sí (108 idas y vueltas, hueco máximo de 3,5 s) |
| Control negativo sin conntrackd (`nf_conntrack_tcp_loose=0`) | la sesión se corta |

### 20.3 Decisiones y limitaciones

| Tema | Limitación real | Decisión |
|---|---|---|
| WAN por DHCP o PPPoE | La IP la asigna el ISP a un equipo concreto; no puede "moverse" de nodo. | Solo se declaran VIP para WAN estáticas. Con DHCP/PPPoE, cada nodo necesita su propio enlace (o el módem en modo router delante); las sesiones con NAT de esa WAN se rehacen tras el failover. |
| Plano de control | PostgreSQL y la API viven en el primario. | Si cae el primario, el secundario sigue filtrando con la última configuración sincronizada, pero sin dashboard hasta que vuelva el primario. Para un plano de control redundante haría falta replicación de PostgreSQL y una API en cada nodo con un único líder para las tareas de fondo: no incluido. |
| Split brain | Si se corta solo el enlace `ha0`, VRRP sigue por las LAN y no hay doble maestro; si se cortan las LAN entre nodos, ambos pueden quedar activos. | El agente lo detecta ("inconsistente") y lo notifica. Se recomienda un enlace `ha0` dedicado y switches redundantes. |
| Estado dinámico | Aislamientos, bloqueos e IOC automáticos los crea el agente del nodo activo. | No se replican en tiempo real (spec: "estado compartido cuando sea viable"). Los aislamientos manuales se repiten desde el dashboard; los IOC permanentes forman parte de la configuración sincronizada. |
| Servicios | Squid y Unbound deben escuchar en la VIP también en el nodo pasivo. | `net.ipv4.ip_nonlocal_bind=1` (install.sh en modo HA). |
| Validación de keepalived | `keepalived --config-test` falla si una interfaz aún no existe, y en el primer apply las VLAN se crean más tarde en el mismo pipeline. | En la simulación solo se tolera ese error; la verificación posterior exige que keepalived esté activo. |

### 20.4 Instalación

```bash
# en el SECUNDARIO
FWPRO_HA_NODE=secondary FWPRO_HA_SYNC_IP=10.255.255.2 ./install.sh
# en el PRIMARIO
FWPRO_HA_NODE=primary FWPRO_HA_SYNC_IP=10.255.255.1 ./install.sh
scp secundario:/etc/fwpro/ha/agent.crt /etc/fwpro/ha/peer.crt
scp secundario:/etc/fwpro/ha/peer.token /etc/fwpro/ha/peer-agent.token
echo 'FWPRO_PEER_AGENT_URL=https://10.255.255.2:8711' >> .env && docker compose up -d
```

Después, desde el dashboard: declarar la interfaz `ha0`, activar `ha` con las direcciones de cada nodo por LAN (y las VIP
WAN estáticas) y aplicar. La sincronización envía esa misma versión al secundario.

## 21. Fase 8 — hardening, optimización y escalabilidad

### 21.1 Seguridad del sistema (spec §56)

| Requisito | Implementación |
|---|---|
| HTTPS | nginx con TLS (desde la fase 1); HSTS y CSP en `frontend/nginx.conf`. |
| MFA | TOTP (RFC 6238, probado con los vectores del RFC) con QR, 10 códigos de recuperación de un solo uso (guardados como hash) y antirreplay (no se acepta dos veces el mismo intervalo). El secreto se cifra con la clave de credenciales. Login en dos pasos con un token intermedio de 5 min que no sirve como sesión. Política: MFA obligatorio por rol; quien no lo tenga recibe un token limitado a darlo de alta (15 min). Restablecimiento por el superadmin y por consola (`fwpro-admin reset-mfa`). |
| Fuerza bruta | Bloqueo por cuenta (contraseña **y** segundo factor cuentan), límite por IP en la API para login y MFA (20/min) y, delante, `limit_req` de nginx (10/min) en ambos endpoints. |
| Rate limiting | Ventana deslizante por IP de cliente para toda la API (600/min), con 429 y `Retry-After`. |
| CSRF | No aplica: la sesión es un token Bearer en `sessionStorage`, no una cookie. Un sitio ajeno no puede enviar el token. |
| Cookies seguras | No se usan cookies de sesión (mismo motivo). |
| XSS | React escapa todo; CSP restrictiva (solo el propio origen, sin `frame`, `base-uri` ni formularios externos). Limitación: `script-src` necesita `'unsafe-inline'` porque la exportación estática de Next.js inserta sus scripts de arranque en línea; el único HTML insertado por la app es el SVG del QR, generado en el servidor. |
| Inyección SQL | Solo SQLAlchemy con parámetros; ningún SQL construido con texto del usuario. CSV con protección contra inyección de fórmulas. |
| Validación de entrada | Pydantic estricto (`extra=forbid`) en la API y en el estado; validación semántica antes de cada apply. |
| JWT | HS256 con tipo de token (`access` / `mfa` / `enroll`), revocación por usuario (`token_version`), caducidad corta. |
| Rotación de secretos | JWT: `FWPRO_JWT_SECRET_PREVIOUS` acepta el anterior mientras caducan las sesiones. Credenciales cifradas: varias claves en `secrets.key` y `fwpro-admin rotate-secrets`. Tokens del agente y de Prometheus: `install.sh --rotate-tokens`. |
| Auditoría | Cada cambio y cada login (también los pasos de MFA) con usuario, IP, antes/después y resultado. |
| Agente | systemd: capacidades mínimas, `ProtectSystem=strict`, `ProtectClock`, `ProtectHostname`, `ProtectKernelLogs`, `RestrictRealtime`, `RestrictSUIDSGID`, `SystemCallArchitectures=native`, `MemoryDenyWriteExecute`. Sin `UMask=0077`: las configuraciones de Squid/Unbound deben ser legibles por sus usuarios. |

**Hallazgo de la revisión:** la cadena `forward` de fwpro (política drop) descartaba el tráfico de los contenedores del
plano de control. Con Docker, el tráfico de los contenedores (y, con `br_netfilter`, incluso el de contenedor a contenedor)
pasa por el hook forward: la API no habría alcanzado PostgreSQL, Telegram ni el SMTP en cuanto se cargara el ruleset.
Nuevo `firewall.container_interfaces` (por defecto `docker0`, `br-*`). Los bloqueos por IOC y los aislamientos se siguen
aplicando, y la prueba de escala lo verifica en ambos sentidos.

### 21.2 Optimización y escalabilidad

Detalle y cifras en `docs/LOAD_TESTS.md`. Resumen: con 4 veces el tamaño objetivo, el ruleset carga en 0,1 s y se
reenvía al 71–77 % del rendimiento sin firewall; la ingesta de eventos pasó de 425 a ~10.000/s; la API pasó de 16 a 47 req/s
con 25 clientes y 500.000 eventos; la retención mantiene acotada la base de datos.

### 21.3 API nueva

| Ruta | Uso |
|---|---|
| `POST /api/auth/mfa/verify` | Segundo paso del login |
| `GET /api/auth/mfa`, `POST /api/auth/mfa/{setup,enable,disable,recovery-codes}` | MFA del propio usuario |
| `POST /api/users/{id}/mfa/reset` | Restablecer el MFA de otro usuario (superadmin) |
| `GET/PUT /api/system/security-policy`, `POST /api/system/retention/run` | Política de MFA y retención |
| `GET /api/system/ha`, `POST /api/system/ha/sync` | Estado de ambos nodos y sincronización |
