# Sistema PRO — Firewall, Multi-WAN y seguridad de red

Plataforma para administrar y proteger una red empresarial (≈300 equipos, escalable a 1000+).
Especificación completa: `prompt pro.txt`. Diseño: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Mockup del dashboard (Fase 3): `foto.png`.

## Estado: Fases 1 a 8 implementadas

### Fase 1 — núcleo

| Componente | Qué hace realmente |
|---|---|
| **Agente data plane** (`fwpro-agent`) | Proceso root en systemd. Compila el estado deseado a **nftables** (una sola tabla `inet fwpro`, transacción atómica), **policy routing**, VLAN y configuración de servicios. Pipeline BACKUP → VALIDATE → SIMULATE → APPLY → VERIFY → ROLLBACK. Commit-confirm con auto-revert. Arranca desde disco sin API ni DB. Detecta y repara si alguien vacía el ruleset. |
| **Firewall** | Stateful, deny-by-default en `input` y `forward`, anti-lockout, reglas por IP/MAC/interfaz/protocolo/puertos con ACCEPT/DROP/REJECT/LOG, contadores. |
| **Control de equipos** | Equipo desconocido = sin Internet. Binding `IP . MAC`, solo MAC o solo IP. Bloqueo y cuarentena. Descubrimiento ARP con detección de equipo nuevo, cambio de IP, conflicto y sospecha de spoofing. |
| **Multi-WAN** | Health check real por WAN (ICMP pérdida/latencia/jitter, DNS, HTTPS, TCP) ligado a la interfaz. Failover en cascada, failback automático/manual, balanceo ponderado por conexión o por equipo. |
| **Routing / NAT** | Rutas estáticas, PBR con fallback, masquerade/SNAT por WAN, DNAT/port forward, NAT 1:1, NAT reflection. |

### Fase 2 — ACL, VLAN, proxy, navegación y aplicaciones

| Componente | Qué hace realmente |
|---|---|
| **VLAN** | Subinterfaces 802.1Q creadas por el agente sobre un trunk, marcadas como propias (`fwpro-managed`): nunca toca una interfaz que no creó. Asigna la IP de gateway de cada LAN. |
| **ACL** | Grupos de direcciones (redes + equipos por MAC, resueltos a su IP reservada), horarios (`meta day`/`meta hour`, recargados al cambiar el horario de verano), reglas de firewall por grupo origen/destino, horario y aplicación. |
| **Proxy (Squid)** | Proxy explícito y transparente HTTP. **HTTPS transparente por SNI sin descifrar** (peek → splice/terminate; nunca presenta un certificado). Reglas ordenadas por grupo/red, horario, listas de dominios y aplicaciones, con acción por defecto. Solo se interceptan equipos autorizados. PBR re-aplicado al tráfico proxificado (`tcp_outgoing_mark`). |
| **DNS (Unbound)** | Resolver interno: bloqueo de listas, aplicaciones y dominios (NXDOMAIN), registros locales, redirección de todo DNS de la LAN al gateway, bloqueo de DoH (endpoints + canario de Firefox). |
| **DHCP (dnsmasq)** | Reparte IP en cada LAN (rango, duración y DNS). Los equipos con IP reservada reciben siempre la misma, lo que hace utilizable el modo `ip_mac` sin IP fijas. Entregas en vivo y reserva con un clic. No se admite con HA. |
| **Anti-bypass** | DNS externo redirigido, DoT bloqueado, IP de resolvers DoH bloqueadas, QUIC bloqueable para forzar TCP visible al proxy. |
| **Control de navegación** | Logs de Squid y Unbound leídos en tiempo real: fecha, IP, MAC, equipo, dominio, IP/puerto destino, bytes, acción, **regla que decidió** y aplicación. Cada registro indica si es `OBSERVED` (proxy) o `INFERRED` (consulta DNS). |
| **Aplicaciones** | Catálogo editable de 15 apps (YouTube, WhatsApp, Telegram, Teams, AnyDesk…) con dominios, rangos IP publicados y puertos. Clasificación con confianza HIGH/MEDIUM/LOW/UNKNOWN. Uso por aplicación, dominio y equipo. |
| **Listas de dominios** | Categorías y listas negras/blancas, importables desde texto (una por línea, formato hosts o `\|\|dominio^`). |
| **API** | 106 operaciones REST, JWT + RBAC, auditoría, versionado con diff y rollback, preview exacto de nftables + routing + `squid.conf` + Unbound antes de aplicar. |

### Fase 3 — monitoreo, tiempo real y dashboard NOC

| Componente | Qué hace realmente |
|---|---|
| **Métricas del gateway** | Cada 5 s el agente lee el kernel: bytes por equipo (sets nftables con contador por IP en el borde de la LAN), bytes por interfaz/WAN, conexiones (conntrack, cuya marca indica la WAN), CPU, RAM, disco, temperatura, tabla de conexiones y estado de servicios. Historia de 1 h para gráficos. |
| **Alertas de recursos** | Umbrales configurables (CPU, RAM, disco, temperatura, conntrack) y servicios caídos generan eventos en el agente, con cooldown anti-spam; funcionan aunque la API esté caída. |
| **Tiempo real** | WebSocket `/api/ws` y SSE `/api/stream` empujan un resumen NOC cada 5 s y cada evento en cuanto ocurre. Autenticación sin poner el token en la URL. |
| **Dashboard NOC** | Next.js (estático) servido por nginx con TLS. Inspirado en `foto.png`: equipos online/offline/bloqueados/desconocidos, estado de WAN con latencia/pérdida/sparkline, mapa de red, recursos, tráfico en tiempo real, aplicaciones, tipos de conexión, categorías de navegación, eventos y alertas, equipos con más tráfico. Páginas de monitoreo en vivo, inventario, detalle de equipo, Multi-WAN, navegación y eventos. |
| **Acciones por equipo** | Autorizar, bloquear, cuarentena, cambiar WAN (regla PBR), bloquear dominio o aplicación (regla de proxy), **limitar velocidad** de bajada/subida (tc HTB en la LAN + IFB para la subida; medido con tráfico real: límite 1000/500 kbit/s → 934/464). Barra "Aplicar cambios" con auto-revert de 120 s y confirmación. |
| **Observabilidad** (activada por defecto) | `GET /metrics` para Prometheus (token) con reglas de alerta; Promtail envía navegación y eventos a Loki. Retención 90 días. |

### Fase 4 — IDS/IPS, Security Center y respuesta automática

| Componente | Qué hace realmente |
|---|---|
| **Suricata 7** | Modo IDS (copia pasiva por AF_PACKET) o IPS en línea (NFQUEUE), elegible desde el dashboard. Configuración propia validada con `suricata -T` antes de instalarla. El IPS es *fail-open* por defecto: si Suricata cae, el tráfico sigue pasando (configurable a *fail-closed*). |
| **Firmas** | ET Open vía `suricata-update`, actualización programada (24 h por defecto) con registro de fecha, número de reglas y errores; alerta si están desactualizadas. Reglas propias desde el dashboard y SIDs desactivables. Regla de prueba inofensiva: `curl http://ejemplo/fwpro-ids-test`. |
| **Respuesta automática** | Políticas por severidad: registrar, alertar, bloquear la IP externa o **aislar el equipo**, con caducidad. El aislamiento corta también las sesiones ya abiertas, se aplica al instante (sin "Aplicar cambios") y sobrevive a applies y failovers. Las redes de gestión nunca se aíslan automáticamente. |
| **Heurísticas de red** | Movimiento lateral (un equipo hablando con muchos equipos internos, spec §30) y escaneos de puertos, a partir de la tabla de conexiones. |
| **Anti-spam** | Alertas repetidas se agrupan: una notificación por ventana y un resumen con el recuento. |
| **Security Center** | Alertas por severidad, estado IDS/IPS y firmas, equipos aislados (restaurar), IP bloqueadas (bloquear/desbloquear), firmas más frecuentes e incidentes con estados NUEVO / INVESTIGANDO / CONTENIDO / RESUELTO / IGNORADO, auditados. Botón **AISLAR EQUIPO** en el detalle de cada equipo. |
| **Acción QUARANTINE** | Disponible en las reglas de firewall: descarta el tráfico y pone el origen en cuarentena dinámica. |

### Fase 5 — antivirus, Secure File Gateway, cuarentena y anti-ransomware

| Componente | Qué hace realmente |
|---|---|
| **Motor antivirus** | Abstracción `AntivirusEngine` (spec §22) con ClamAV vía `clamd` (protocolo INSTREAM) y un analizador estático propio que no se fía de la extensión: tipo real por firma mágica, doble extensión (`factura.pdf.exe`), ejecutable disfrazado, macros de Office, PDF con JavaScript/Launch, ejecutables dentro de comprimidos y comprimidos cifrados (NO_INSPECTABLE). SHA-256 (+SHA-1/MD5 auxiliares) y reutilización del veredicto por hash. |
| **Secure File Gateway (web)** | Servicio ICAP (RFC 3507) en el agente: Squid le envía cada descarga, se analiza y se entrega o se sustituye por una página de bloqueo. `bypass` = si el servicio cae, la web sigue funcionando. Políticas: bloquear ejecutables, scripts, macros, doble extensión, PDF activos, comprimidos cifrados. |
| **Inspección HTTPS (opcional)** | Squid descifra con una CA propia descargable para los equipos, con lista de exclusiones (banca, WhatsApp, actualizaciones…). Las reglas de bloqueo se aplican también a los dominios excluidos. Desactivada por defecto. |
| **Archivos en la red local** | Suricata extrae los archivos que viajan en claro por SMB/HTTP entre equipos y el agente los analiza (detección + respuesta; no se pueden bloquear en línea en modo IDS). |
| **Cuarentena** | Archivos guardados comprimidos, sin nombre ni extensión, solo root, con hash, nombre, tipo, tamaño, equipo, motor y firma. Liberar (= permitir el hash) y eliminar con permiso de respuesta y auditoría. |
| **Anti-ransomware (red)** | Sobre el tráfico SMB que atraviesa el gateway: nota de rescate creada, renombrados a extensiones de ransomware, renombrados/escrituras masivas, extensiones nuevas. Dispara la respuesta automática (aislar equipo). |
| **Respuesta** | Malware → severidad alta (crítica si la firma es de ransomware) → políticas de la Fase 4: alertar, bloquear IP, aislar equipo. |
| **Dashboard** | Tarjeta de antivirus real, panel "Archivos en cuarentena", página Antivirus (estado del motor y firmas, contadores, **Analizar archivo**, últimos análisis) y Centro de cuarentena. |

### Fase 6 — IOC, sandbox y automatización de la respuesta

| Componente | Qué hace realmente |
|---|---|
| **IOC** | IP/CIDR, dominio, URL, SHA-256/SHA-1/MD5, huella de certificado TLS y nombre de archivo, con acción (bloquear / alertar / investigar), severidad, origen y caducidad automática. Cada tipo se aplica donde técnicamente se puede: IP → firewall (con caducidad en el kernel), dominio → DNS y proxy (dominio y SNI), URL → proxy, hash/nombre → antivirus, certificado → IDS/IPS; todos los tipos de red generan además reglas de detección en Suricata. Importación de feeds con detección de tipo. |
| **IOC automáticos** | La respuesta automática registra el hash del malware y la IP remota como IOC temporales en el gateway (efecto inmediato); se pueden convertir en permanentes. |
| **Sandbox (opcional)** | Integración con un sandbox CAPEv2 externo y aislado (API apiv2): archivos sospechosos (o ejecutables, o manualmente desde cuarentena) se envían para análisis de comportamiento; procesos, comandos, conexiones y firmas del informe. Puntuación alta o comportamiento de ransomware → malicioso: hash bloqueado, cuarentena actualizada, respuesta automática. Nunca se ejecuta nada en el gateway. |
| **Respuesta automatizada** | Políticas por severidad **y tipo de evento** (malware, ransomware, IDS, IOC, sandbox, movimiento lateral…), acción nueva "añadir IOC", **modo simulación** (registra lo que haría sin hacerlo) y registro de respuestas. Playbook recomendado con el ejemplo de la spec §62, cargable en simulación. |

### Fase 7 — notificaciones y reportes

| Componente | Qué hace realmente |
|---|---|
| **Canales** | Telegram (Bot API), WhatsApp (Business Cloud API de Meta, texto o plantilla aprobada), email (SMTP con STARTTLS/SSL) y webhook (JSON firmado con HMAC-SHA256 y timestamp). Credenciales cifradas en la base de datos (Fernet, clave en `/etc/fwpro/secrets.key`), nunca devueltas por la API. Botón **Probar** e historial de cada envío con su resultado. |
| **Qué se notifica** | Por canal: severidad mínima y categorías de la spec §39 — malware, ransomware, archivo sospechoso, equipo aislado, IDS, IPS, WAN caída, failover, equipo desconocido, port scan / movimiento lateral, VPN no autorizada (firmas de Suricata) y sistema. |
| **Anti-spam** (spec §40) | Por canal: el primer evento de cada tipo y equipo sale al instante; las repeticiones durante el cooldown se agrupan en un único resumen («Se detectaron 1.247 eventos más… en 4 minutos desde PC-CONTABILIDAD-03»); un evento más grave nunca se retiene; límite de mensajes por hora con digest de lo retenido; los críticos pueden saltarse el límite. |
| **Desacople** (spec §4, §41) | Suscriptor del bus de eventos en el plano de control, con cola acotada, reintentos y timeouts: si Telegram, WhatsApp o el SMTP caen, el firewall y la ingesta de eventos siguen igual. |
| **Reportes** (spec §58) | Diario, semanal, mensual y personalizado; filtros por IP, MAC, usuario, VLAN, WAN, aplicación, dominio, categoría y amenaza; secciones resumen, amenazas, malware/ransomware, por equipo, usuario, VLAN y WAN, aplicaciones, dominios y categorías. Exportación PDF, CSV (con protección contra inyección de fórmulas) y JSON. |
| **Fuentes** | Eventos e inventario: PostgreSQL. Tráfico por equipo y por WAN, disponibilidad y latencia: Prometheus (contadores nuevos `fwpro_device_bytes_total`, `fwpro_wan_*_bytes_total`). Navegación: Loki. Si una fuente no está, la sección lo dice en vez de inventar cifras. |
| **Programados** | Reportes diarios/semanales/mensuales enviados por email o Telegram (adjunto), webhook (JSON) o WhatsApp (resumen); un envío perdido mientras la API estaba caída se recupera al volver. |

### Fase 8 — alta disponibilidad, hardening, optimización y pruebas de carga

| Componente | Qué hace realmente |
|---|---|
| **HA activo/pasivo** (spec §57) | Dos gateways con keepalived (VRRP unicast) que mueve las IP de puerta de enlace de las LAN y las IP públicas estáticas al nodo que sobrevive, y conntrackd (FTFW) que replica la tabla de conexiones: **las sesiones abiertas continúan**. Configuración sincronizada del primario al secundario por un canal TLS con certificado fijado. Rol de cada nodo y eventos de failover en el dashboard y en las notificaciones. Verificado en el kernel real: VIP en 2,9 s y la misma sesión TCP sobrevive; sin conntrackd se corta (control negativo). |
| **MFA** (spec §56) | TOTP con QR para cualquier app de autenticación, códigos de recuperación de un solo uso, antirreplay, login en dos pasos, MFA obligatorio por rol (con alta guiada), restablecimiento por el superadmin o por consola. |
| **Hardening** | Rate limiting por IP en toda la API (y más estricto en login/MFA, también en nginx), bloqueo de cuenta que cuenta el segundo factor, tipos de token JWT, rotación de secretos (JWT con secreto anterior, claves de cifrado múltiples + `fwpro-admin rotate-secrets`, `install.sh --rotate-tokens`), más restricciones systemd en el agente. |
| **Corrección importante** | La política drop de fwpro cortaba el tráfico de los contenedores Docker del plano de control (API ↔ PostgreSQL, Telegram, SMTP): nuevo `firewall.container_interfaces` (verificado en ambos sentidos en el kernel real). |
| **Retención** (spec §46) | Purga horaria y configurable de eventos, notificaciones, reportes y (opcional) auditoría. |
| **Pruebas de carga** | Con 4 veces el tamaño objetivo (1.204 equipos, 1.005 reglas, 400.000 dominios, 22.000 IOC): ruleset cargado en 0,1 s, reenvío al 71–77 % del rendimiento sin firewall, 400 límites de velocidad en 0,18 s, Unbound arranca en 0,2 s. Plano de control con 500.000 eventos: ingesta de 425 → ~10.000 eventos/s y API de 16 → 47 req/s con 25 clientes tras las optimizaciones. Detalle en `docs/LOAD_TESTS.md`. |

## Pruebas

```bash
cd backend
python -m venv ../.venv && ../.venv/bin/pip install -e ".[dev]"
pytest                    # 346 pruebas unitarias y de API (cualquier SO, sin root)
pytest -m integration     # software real en un contenedor Linux (Docker)
FWPRO_TEST_DATABASE_URL=postgresql+psycopg://... pytest tests/test_api.py tests/test_phase2_api.py
```

Las pruebas de integración usan binarios reales en un namespace de red aislado (no tocan el host):

- **Kernel**: aplica la red de 3 WAN / 3 LAN, re-renderiza un failover, provoca un fallo real del
  kernel y comprueba el rollback automático.
- **Servicios**: crea VLAN 802.1Q reales, carga el ruleset de Fase 2 (horarios, sets de apps,
  redirecciones), **arranca Squid** y comprueba que sirve lo permitido, bloquea lo denegado y
  rechaza clientes fuera de la LAN, y que su log atribuye cada decisión a la regla correcta;
  **arranca Unbound** y comprueba NXDOMAIN para dominios bloqueados y el canario DoH, los
  registros locales y el log de consultas.
- **Monitoreo**: un namespace "cliente" conectado por veth genera tráfico real; el colector real
  mide bytes y tasas por equipo, estado online, conexiones conntrack por equipo, tasas de interfaz
  y métricas del sistema; después aplica un límite de velocidad real y mide la transferencia.
- **Suricata**: con Suricata 7 real, una firma de prueba salta con el tráfico de un equipo, fwpro lo
  aísla automáticamente y se comprueba que se corta una sesión ya abierta; en modo IPS se descarta en
  línea un paquete malicioso mientras el tráfico normal pasa; con Suricata parado, el tráfico sigue
  fluyendo (fail-open).
- **Antivirus**: clamd real detecta EICAR; Squid real envía las descargas al ICAP de fwpro: el EICAR
  recibe la página de bloqueo y queda en cuarentena, lo limpio pasa. Con Samba real entre dos
  namespaces y Suricata en medio, un "ransomware" simulado (renombrado a `.locked` + nota de rescate)
  es detectado y el equipo aislado; un EICAR copiado por SMB es extraído por Suricata y detectado.
- **Configuración completa**: con todas las funciones activas (IPS e IDS, inspección TLS, ICAP, IOC de
  todos los tipos, límites de velocidad), cada configuración generada es aceptada por `nft -c`,
  `suricata -T`, `unbound-checkconf` y `squid -k parse`.
- **Historial y correo**: con Prometheus y Loki reales (mismas versiones que el compose), las
  consultas de los reportes devuelven el volumen esperado de contadores que crecen a ritmo conocido,
  el conteo por aplicación/dominio/equipo y aceptan un mes completo; un email con adjunto se entrega
  por un servidor SMTP real (Mailpit).
- **Escala**: rulesets de 300 y 1.200 equipos cargados en el kernel, rendimiento de reenvío con iperf3, límites de velocidad
  de 400 equipos aplicados como lo hace el agente, Unbound y Squid con 400.000 dominios, tráfico de contenedores Docker.
- **Alta disponibilidad**: failover real con keepalived y conntrackd entre dos nodos; la misma sesión TCP sobrevive, y un
  control negativo sin conntrackd demuestra que se corta.
- **Canal entre nodos**: TLS con certificado fijado (acepta solo el del par, rechaza otro certificado y las CA públicas).Frontend: `cd frontend && npm ci && npm run build` (tipado estricto + exportación estática).
Vista previa local con datos sintéticos (solo desarrollo): `cd backend && python -m tests.devserver`
→ `http://127.0.0.1:8090/dev-login`.

## Instalación (gateway Debian 12 / Ubuntu 22.04+)

```bash
sudo ./install.sh                                   # agente, Squid, Unbound, sysctl, systemd; NO aplica reglas
docker compose up -d --build                        # PostgreSQL + API + dashboard (https://<gateway>/)
docker compose exec api fwpro-admin create-user admin
docker compose exec api fwpro-admin init-firewall --mgmt-cidr 192.168.10.0/28
docker compose exec api fwpro-admin seed-applications
```

El dashboard queda en `https://<gateway>/` con un certificado autofirmado provisional: reemplazar
`/etc/fwpro/tls/fullchain.pem` y `privkey.pem` por uno propio. Prometheus (127.0.0.1:9090) y Loki
(127.0.0.1:3100) arrancan con el resto del stack.

### Primer despliegue (orden recomendado)

1. `POST /api/auth/login` → token.
2. `POST /api/interfaces` (roles `wan`, `lan`, `dmz`, `mgmt`), opcionalmente `POST /api/vlans`,
   `POST /api/lans`, `POST /api/wans` (cada WAN nueva recibe su regla de masquerade).
3. `GET /api/config/preview` — revisa el ruleset, el routing y las configuraciones de servicios.
4. `POST /api/config/apply` con `{"confirm_timeout_s": 120}` → comprueba que sigues teniendo acceso →
   `POST /api/config/confirm`. Si te quedas sin acceso, el agente revierte solo a los 120 s.
5. `POST /api/devices/discover` → los equipos aparecen como `unknown` (sin Internet) →
   `POST /api/devices/{id}/authorize` → `POST /api/config/apply`.
6. Fase 2: `PUT /api/dns/settings` y `PUT /api/proxy/settings` (`enabled: true`), grupos en
   `/api/acl/groups`, horarios en `/api/acl/schedules`, listas en `/api/domain-lists`, reglas en
   `/api/proxy/rules` → apply. Navegación en `GET /api/navigation`, uso en `GET /api/applications/usage`.

Documentación interactiva de la API en `/docs`.

**Alta disponibilidad (opcional):** `FWPRO_HA_NODE=primary|secondary FWPRO_HA_SYNC_IP=<ip del enlace de sincronización> ./install.sh`
en cada nodo; pasos completos en `docs/ARCHITECTURE.md` §20.4. **Rotación de secretos:** `./install.sh --rotate-tokens`
(agente y Prometheus), `fwpro-admin rotate-secrets` (credenciales cifradas), `FWPRO_JWT_SECRET_PREVIOUS` (JWT).

## Limitaciones conocidas

- **Copias diarias**: `fwpro-backup.timer` guarda la base en `/var/backups/fwpro` (03:15, 30 días). Están en el mismo
  disco: copiarlas también fuera, junto con `/etc/fwpro/secrets.key`. Copia manual: `systemctl start fwpro-backup`.
- **Primera configuración sin confirmar**: se retira por completo y el equipo queda como estaba (sin firewall).
- **Horarios**: usan la zona horaria del servidor (`timedatectl`).
- **IPv4 solamente**; el IPv6 reenviado se descarta por la política por defecto.
- **MAC solo es visible en el mismo segmento L2.** Con un switch L3 enrutando las VLAN usar
  `device_binding: "ip"` o que el gateway sea el router de las VLAN. Para autenticación real: 802.1X.
- **Failover**: las conexiones TCP abiertas por una WAN caída no sobreviven (cambia la IP pública).
- **HTTPS sin inspección TLS**: se filtra por SNI. Un sitio bloqueado muestra un error de conexión,
  no una página de bloqueo (eso requiere inspección TLS, Fase 5). Clientes con ECH o con QUIC no
  exponen SNI al proxy: activar `block_quic`. Los archivos dentro de HTTPS no son inspeccionables.
- **Bloqueo DNS es global** (toda la red); por grupo y horario se filtra en el proxy.
- **Políticas por usuario** (spec §15) requieren autenticación de proxy contra AD/LDAP: no
  implementado todavía; hoy las políticas son por IP, grupo, MAC, VLAN y horario.
- **WAN de una petición proxificada** no se registra: el proxy sale desde el gateway y no es
  observable en su log; se deja vacío en lugar de suponerlo.
- **Firmas de aplicaciones**: dominios propios = HIGH; rangos IP solo donde el fabricante los publica
  (Telegram, Teams); puertos solos = LOW. AnyDesk/TeamViewer pueden usar 443: bloquearlos también
  por dominio. Bloquear Facebook afecta imágenes de Instagram (CDN compartido `fbcdn.net`).
- La ruta transparente HTTPS (redirect + SNI) está validada por `squid -k parse`, nft real y
  pruebas unitarias; la prueba de extremo a extremo con Squid real cubre el proxy explícito/HTTP.
- **IDS sobre tráfico cifrado**: Suricata ve metadatos (IP, puertos, SNI, JA3/JA4, DNS), no el
  contenido HTTPS. Las firmas de contenido solo actúan sobre tráfico en claro.
- **IPS solo inspecciona tráfico reenviado** (LAN↔WAN, LAN↔LAN), no el dirigido al propio gateway.
- **Debian 12** no incluye Suricata en su repositorio estable: install.sh lo instala desde
  `bookworm-backports`. Sin acceso a Internet, `suricata-update` falla y el Security Center lo indica
  (Suricata funciona con las reglas locales).
- **Las heurísticas de movimiento lateral** usan una instantánea de la tabla de conexiones (cada 15 s):
  detectan propagación activa, no conexiones esporádicas.
- **Antivirus y cifrado**: sin inspección TLS, las descargas HTTPS son NO_INSPECCIONABLES; WhatsApp y
  apps con certificate pinning lo son siempre (y deben ir en la lista de exclusiones). Los archivos
  entre equipos solo se analizan si van en claro (SMB sin cifrado SMB3, HTTP).
- **Anti-ransomware desde la red** ve el efecto en los recursos compartidos, no el proceso: procesos,
  registro y borrado de shadow copies solo los ve un agente en el equipo (EDR), no incluido.
- **Correo** (spec §36): el motor de análisis está listo, pero la integración con un mail gateway
  (Postfix + milter) no está implementada.
- **ClamAV** descarga ~200 MB de firmas la primera vez (freshclam); hasta entonces el motor aparece
  como no disponible en el dashboard.
- **Sandbox**: la integración sigue la API apiv2 de CAPEv2 y está probada contra un servidor que la
  reproduce, no contra un CAPE real. El sandbox debe vivir en un host separado y aislado de la red
  de producción (VLAN propia, sin rutas a producción). El token va en `/etc/fwpro/sandbox.token`.
- **IOC de URL** solo se aplican donde el proxy ve la URL (HTTP o HTTPS con inspección); un IOC de
  dominio es más eficaz para HTTPS sin inspección. Los IOC de dominio/URL caducados se retiran en el
  siguiente ciclo de mantenimiento del agente (≤ 5 min); los de IP caducan exactamente en el kernel.
- En una máquina de desarrollo Windows, Defender bloquea leer EICAR desde disco: los tests que
  escriben archivos usan un marcador inofensivo propio.
- **Limitar velocidad** necesita que el equipo tenga IP reservada y esté en una LAN servida
  directamente por el gateway. Requiere los módulos `ifb`, `sch_htb`, `cls_u32`, `act_mirred`
  (install.sh los carga al arrancar).
- **Tiempo real en una sola instancia de API**: el hub es en proceso. Varias instancias (HA, Fase 8)
  necesitarán un broker compartido (Redis). Redis se retiró del compose mientras no tenga uso.
- La memoria del agente guarda 1 h de métricas y una ventana de navegación; la historia larga vive
  en Prometheus y Loki (90 días).
- Un rollback de configuración no restaura el inventario de equipos.
- **WhatsApp**: la API oficial de Meta solo entrega texto libre dentro de la ventana de 24 h de
  atención; para avisos hay que registrar y aprobar una plantilla (dos parámetros: título y detalle).
  Los reportes no se adjuntan por WhatsApp (habría que subirlos a los servidores de Meta): llega un
  resumen. No se usan pasarelas no oficiales de "WhatsApp Web".
- Los canales de notificación están probados contra las APIs simuladas con sus formatos reales
  (Telegram, Meta, webhook) y contra un SMTP real; las cuentas de Telegram/Meta reales se validan con
  el botón **Probar** al configurarlas.
- **Reportes**: un equipo se atribuye por su IP con el inventario actual (si una IP cambió de dueño
  durante el periodo, cuenta para el actual). El tráfico por equipo existe desde que Prometheus
  recoge los contadores nuevos (no hay datos anteriores a esta versión). La navegación de un reporte
  se filtra por un equipo concreto; para usuario o VLAN se usa el reporte por equipo. La detección de
  VPN depende de las firmas de Suricata activas.
- Guardar `/etc/fwpro/secrets.key` junto con el backup de la base de datos: sin ella, las credenciales
  de los canales y los secretos MFA hay que volver a introducirlos.
- **HA**: solo las WAN con IP estática pueden compartir una IP virtual; con DHCP/PPPoE cada nodo necesita su propio enlace y
  las sesiones con NAT de esa WAN se rehacen. El plano de control (dashboard, PostgreSQL) corre en el primario: si cae, el
  secundario sigue filtrando con la última configuración, pero sin dashboard. Los aislamientos dinámicos no se replican.
- **Un solo proceso de API** (hilos de fondo no duplicables): 47 req/s con 25 clientes concurrentes en el entorno de medida;
  de sobra para unos pocos operadores. Más instancias necesitarían Redis y elección de líder.
- La CSP permite scripts en línea porque la exportación estática de Next.js los usa.## Estructura

```text
backend/fwpro/
  state/         contrato DesiredState (Pydantic) + validación semántica
  firewall/      compilador nftables (puro, determinista)
  routing/       compilador de policy routing
  multiwan/      health checks, failover/LB, selección de WAN
  vlan/          subinterfaces 802.1Q y direcciones de LAN
  proxy/         render de squid.conf y listas
  dns/           render de Unbound
  applications/  catálogo de firmas y clasificador
  navigation/    parsers de logs y colector de navegación
  ids/ ips/      Suricata (config, EVE), sets dinámicos, motor de seguridad y respuesta
  antivirus/     motores (ClamAV, análisis estático), escáner y políticas
  secure_file_gateway/  servicio ICAP y orquestación del análisis de archivos
  quarantine/    almacén de cuarentena
  ransomware/    indicadores de ransomware sobre SMB
  ioc/           aplicación de IOC por tipo, IOC automáticos
  notifications/ canales, clasificación, anti-spam y despachador
  reports/       definición, cálculo, fuentes (Prometheus/Loki), exportación y programación
  ha/            keepalived, conntrackd, reglas HA y sincronización con el nodo par
  sandbox/       cliente CAPEv2 y ciclo de vida de los análisis
  shaping/       límites de velocidad por equipo (tc HTB + IFB)
  monitoring/    lectores del kernel, colector de métricas, resumen NOC, Prometheus, eventos
  realtime/      hub WebSocket/SSE
  agent/         data plane: daemon, applier, servicios, store en disco, API local
  database/      modelos ORM, sesión, settings
  backup/        estado ↔ DB, versionado, diff, rollback
  devices/       descubrimiento y detección de cambios/spoofing
  security/      scrypt, JWT, RBAC
  audit/         auditoría

  api/           FastAPI
backend/alembic/   migraciones (PostgreSQL)
backend/tests/     unitarias, API, integración con kernel y servicios reales
frontend/          dashboard Next.js (exportación estática) + nginx (TLS, proxy, CSP)
deploy/            systemd, backups, observabilidad (Prometheus, Loki, Promtail)
```
