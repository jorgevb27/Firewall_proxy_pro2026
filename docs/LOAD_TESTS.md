# Pruebas de carga y escalabilidad (Fase 8)

Medidas reales, no estimaciones. Todas se pueden repetir:

| Prueba | Cómo se ejecuta |
|---|---|
| Compiladores | `cd backend && python -m tests.load.bench_compile 1 4` |
| Kernel, servicios y reenvío | `pytest -m integration -k scale` (contenedor Linux privilegiado) |
| Plano de control | `FWPRO_BENCH_DATABASE_URL=postgresql+psycopg://… python -m tests.load.bench_api 500000` (borra y recrea la base de datos indicada) |
| Failover HA | `pytest -m integration -k ha` |

**Entorno de medida:** portátil de desarrollo con Windows 11, Docker Desktop (kernel Linux en WSL2) y PostgreSQL 16 en un
contenedor. Es un entorno **pesimista** para la API y la base de datos: cada consulta cruza la red virtual de Docker Desktop.
En el gateway Linux real, las latencias de base de datos son menores. Las cifras de reenvío son entre namespaces por veth
(un solo flujo TCP, una CPU): sirven para comparar con y sin firewall, no como capacidad de una NIC física.

## Tamaños

"1x" es el objetivo de la spec (~300 equipos); "4x" deja margen.

| | 1x | 4x |
|---|---|---|
| Equipos (con IP/MAC autorizada) | 304 | 1.204 |
| LAN/VLAN | 7 | 19 |
| Reglas de firewall | 255 | 1.005 |
| Equipos con límite de velocidad | 100 | 400 |
| Dominios bloqueados (DNS + proxy) | 100.007 | 400.007 |
| IOC (IP + dominios) | 5.500 | 22.000 |

## Resultados

### Compilación (Python, por configuración completa)

| Paso | 1x | 4x |
|---|---|---|
| Validación Pydantic | 0,10 s | 0,48 s |
| nftables | 0,06 s | 0,43 s |
| Squid (listas incluidas) | 0,18 s | 0,99 s |
| Unbound | 0,19 s | 1,08 s |
| Shaping (tc) | < 0,01 s | 0,01 s |
| Suricata | < 0,01 s | 0,03 s |

### Kernel y servicios reales

| Prueba | 1x | 4x |
|---|---|---|
| `nft -c` (validación) | 0,05 s | 0,11 s |
| Carga del ruleset | 0,04–0,07 s | 0,11–0,13 s |
| Reemplazo atómico (lo que hace cada apply) | 0,05 s | 0,10–0,11 s |
| Elementos IOC en el kernel | 5.476 | 23.195 |
| Límites de velocidad: crear IFB + lote tc | — | 0,18 s (400 equipos, 2.496 líneas) |
| Unbound: arranque con 400.000 zonas | — | 0,21 s, 69 MB de RSS |
| Squid: `squid -k parse` con 400.000 dominios | — | 6,5 s |

El ruleset usa sets (búsqueda en tiempo constante), así que su tamaño crece de forma lineal pero el coste por paquete
apenas depende del número de equipos.

### Reenvío (iperf3, un flujo TCP)

| Ruleset | Gbit/s |
|---|---|
| Ninguno | 50,2 – 53,3 |
| 4x completo (1.204 equipos, 1.005 reglas, 22.000 IOC, contabilidad por equipo) | 37,8 – 38,8 (71–77 %) |

El coste viene sobre todo de la contabilidad por equipo (actualización de dos sets dinámicos por paquete, necesaria para
las métricas en vivo) y de las comprobaciones de aislamiento/IOC previas a lo establecido. Con decenas de Gbit/s por núcleo,
el firewall no es el cuello de botella de enlaces WAN de 1–10 Gbit/s.

**Evaluado y descartado: flowtables (fast path de nftables).** Acelerarían las conexiones establecidas, pero se saltan la
cadena `forward` (contabilidad por equipo, IPS por NFQUEUE, aislamiento de sesiones abiertas) y fallan al cargar si alguna
interfaz declarada no existe todavía. El coste no compensa en este tamaño de red.

### Plano de control (PostgreSQL real, 300 equipos, 500.000 eventos en 30 días)

| Prueba | Antes | Después de optimizar |
|---|---|---|
| Ingesta de eventos del agente | 425 eventos/s | **9.384 – 11.237 eventos/s** |
| Reporte diario (16.700 eventos) | — | 0,31 s |
| Reporte semanal (116.000 eventos) | — | 1,8 – 2,1 s |
| Reporte de 30 días (500.000 eventos) | — | 8,4 – 8,7 s |
| API, 25 clientes concurrentes, 6 endpoints del dashboard | 16 req/s (con solo 50.000 eventos) | **47 req/s** (con 500.000), 0 errores |

Latencia con 25 clientes simultáneos y 500.000 eventos (p50 / p95):

| Endpoint | p50 | p95 |
|---|---|---|
| `/api/events?limit=100` | 234 ms | 420 ms |
| `/api/security/incidents` | 283 ms | 387 ms |
| `/api/devices` | 308 ms | 483 ms |
| `/api/monitoring/overview` | 416 ms | 643 ms |
| `/api/security/stats?days=30` | 570 ms | 903 ms |
| `/api/security/overview` | 655 ms | 889 ms |

En uso normal (unos pocos operadores), cada petición tarda 10–30 ms; el dashboard recibe además los datos en vivo por
WebSocket, sin consultar estos endpoints en bucle.

## Optimizaciones aplicadas por estas pruebas

1. **Ingesta de eventos 22 veces más rápida.** Se comprobaba duplicado con una consulta por evento; ahora se usa una consulta
   por lote de 1.000 y una inserción en bloque. Los duplicados ya no se vuelven a notificar.
2. **`/api/security/overview` agregado en SQL.** Antes cargaba como objetos todos los eventos del día (≈300 ms) y, al haber
   un solo proceso de API, frenaba a todos los demás clientes.
3. **Índices** `events(type, timestamp)` y `events(ip, timestamp)` para reportes, Security Center y filtros por equipo
   (migración 0006).
4. **Retención** configurable que mantiene acotada PostgreSQL (purga horaria por lotes).

## Límites conocidos

- **Un solo proceso de API.** Los hilos de fondo (ingesta, notificaciones, reportes programados, sincronización HA) no
  pueden duplicarse sin un coordinador; varios workers duplicarían notificaciones. Para más concurrencia: Redis como broker
  y un único "líder" para las tareas de fondo (no necesario para ~300 equipos).
- **Squid tarda 6,5 s en leer 400.000 dominios.** Con listas de ese tamaño conviene bloquear por DNS (Unbound arranca en
  0,2 s) y dejar en el proxy solo las reglas por grupo u horario.
- **Reportes de 30 días con 500.000 eventos: ~9 s.** Se calculan una vez y se guardan; las exportaciones reutilizan el
  resultado.
