# Auditoría del proyecto Sentinel Security

**Fecha de auditoría inicial:** 2026-12-01  
**Actualizaciones:** ETAPAS A/B/C, D1, D2, D3 y preparación D4 (2026-12-01/02).
**Alcance:** revisión estática de API, agente, persistencia, Docker Compose, configuración de Prometheus y frontend; ejecución de pruebas y comprobaciones disponibles en el entorno.

## Resumen ejecutivo

El repositorio contiene una base funcional parcial: API FastAPI, autenticación de agentes por token, persistencia en PostgreSQL, eventos ClickHouse, agente con outbox SQLite y un scaffold Next.js. Las etapas A/B endurecieron agente e ingesta; C incorporó Alembic y healthchecks; D1 añadió cliente Wazuh API, D2 cliente Wazuh Indexer y D3 sincronización manual incremental a ClickHouse. No se conectó a servicios Wazuh reales.

**Estado general:** prototipo de Fase 1, no listo para despliegue productivo.

## Hallazgos prioritarios

| Prioridad | Hallazgo | Evidencia e impacto |
|---|---|---|
| **P1 — bloqueante — RESUELTO en ETAPA A** | El agente no reconoce el fin de línea JSONL | Se corrigió la comparación al byte LF real. Se verificaron línea completa, varias líneas, parcial, continuación, rotación de inode y cursor persistente: 6 pruebas aprobadas. |
| **P1 — bloqueante — RESUELTO en ETAPA A** | Docker Compose no valida | Se declaró `prometheus_data`. `docker compose config --format json` terminó correctamente usando `.env.example` como entorno temporal; se verificaron servicios y puertos publicados en loopback. |
| **P1 — configuración — RESUELTO en ETAPA A** | Variables y secretos de ejemplo | `.env.example` identifica marcadores distintos para PostgreSQL y ClickHouse. README enumera variables y documenta generar secretos independientes con `openssl rand -hex 32`; no se añadieron credenciales reales. |
| **P1 — alta — RESUELTO en ETAPA B** | No se exigía HTTPS en el cliente del agente | Se exige HTTPS en destinos remotos; HTTP sólo se acepta para loopback con `allow_insecure_localhost: true`. `Session.verify` queda forzado a `True`, `verify_tls: false` se rechaza y las redirecciones se rehúsan para no reenviar el token. Hay pruebas de esos casos. |
| **P1 — alta — RESUELTO en ETAPA B** | Sin límites efectivos de tamaño de solicitud | Se configuraron máximo de lote, cuerpo HTTP y payload individual. Middleware ASGI rechaza el cuerpo excesivo antes de parsear JSON; la ruta revisa lote y payload antes de validación de modelos. Las condiciones de límite responden 413. |
| **P2 — alta — PARCIAL** | Dependencias de ejecución no están instaladas en el entorno | Se instalaron en el Python local las dependencias API y `httpx` para ejecutar pruebas. El frontend aún no tiene `node_modules`; el build anterior falló por falta de Next.js. No se inicia un stack de bases de datos. |
| **P2 — alta — PARCIAL** | Cobertura de pruebas incompleta | 37 pruebas locales pasan; la clase de integración PostgreSQL/ClickHouse/FastAPI está implementada, pero no se ejecutó sin Docker Engine. Continúa sin suite el frontend. |
| **P2 — media** | Prometheus está configurado con destinos de ejemplo inválidos | `infra/prometheus/prometheus.yml` incluye `100.x.y.11:9100` y `100.x.y.12:9100`; son marcadores de posición y no permiten scrape hasta reemplazarlos. No hay conector Prometheus en API ni UI. |
| **P2 — media** | La UI no consulta la API | `apps/web/app/page.tsx` muestra guiones y contenido estático; `docker-compose.yml` no define servicio web. No hay vistas de servidores, eventos o estado alimentadas por datos. |
| **P2 — media — IMPLEMENTADO; integración pendiente** | Esquema PostgreSQL sin migración versionada | Se creó Alembic con revisión inicial, comparación de metadata y baseline documentado. SQLite temporal y DDL PostgreSQL offline pasaron; no se aplicó a PostgreSQL real porque Docker Engine no estaba activo. |
| **P2 — media — IMPLEMENTADO; verificación de red pendiente** | Readiness no comprobaba dependencias | `/health/live` separa liveness; `/health/ready` prueba objetos/consultas PostgreSQL y ClickHouse con timeouts, devuelve 503 genérico si falla una dependencia. Rutas/probes se probaron con mocks; faltan pruebas contra servicios reales. |
| **P2 — media — RESUELTO en ETAPA B** | Configuración del agente sin validación suficiente | Se validan credenciales, URL/puerto, HTTPS, intervalos, lotes, rutas, formatos de fuente, SQLite y el límite de outbox al iniciar. |
| **P2 — media — RESUELTO en ETAPA B** | Outbox SQLite sin cota y ACK débil | `max_outbox_bytes` limita páginas del archivo; al llenarse SQLite rechaza nuevas escrituras sin eliminar pendientes y el cursor no avanza sobre la línea no almacenada. El agente sólo borra lote tras ACK explícito con aceptación completa; fallos/parcial conservan la cola. |
| **P3 — media** | Rotación y deduplicación central incompletas | La lectura soporta cambio de inode, pero no `copytruncate` o archivos comprimidos. La deduplicación de ClickHouse sigue siendo eventual según la clave de ordenación; el outbox local deduplica por `event_id`. |
| **P3 — media** | Deduplicación de eventos no inmediata | `ReplacingMergeTree` ordena por `(server_id, source, event_time, event_id)`; el `event_id` solo converge dentro de esa clave y la fusión es eventual. Los reintentos pueden generar duplicados observables hasta la fusión. README y `docs/DATA_MODEL.md` lo advierten. |

## Inventario por componente

### API (`apps/api`)

- Implementado: health básico, heartbeat, inventario, estado de colectores, ingesta de eventos, autenticación por `X-Agent-ID` / `X-Agent-Token`, comando CLI para crear agente.
- Persistencia: SQLAlchemy con PostgreSQL; escritura de eventos mediante `clickhouse-connect`.
- ETAPA C: migraciones Alembic, comando `db-version`, liveness/readiness y probes acotados PostgreSQL/ClickHouse. `create_all` sólo se permite con opt-in de desarrollo; la imagen incluye migraciones.
- Pendiente: validar PostgreSQL/ClickHouse en un host Docker aislado, usuarios/RBAC, autenticación UI, consultas/reportes, Wazuh Indexer y conectores Suricata/CrowdSec/Prometheus. D1 Wazuh API está implementada pero no conectada a una ruta web pública. Deduplicación central fuerte sigue pendiente.
- Nota: el token generado tiene alta entropía y se almacena mediante SHA-256; la validación compara digests con `secrets.compare_digest`. La seguridad depende de que el cliente use TLS en enlaces remotos.

### Agente (`agents/sentinel-agent`)

- Implementado: heartbeat/inventario, lectura incremental JSONL, cursor SQLite, outbox con tope y reintento/ACK HTTP; unidad systemd con algunas restricciones de privilegios.
- Corregido en ETAPA A: se reconoce LF real y hay pruebas para líneas completas, parciales, continuación, rotación y reinicio.
- Corregido en ETAPA B: validación de configuración/credenciales, HTTPS remoto con verificación TLS, excepción HTTP sólo para loopback explícita y límite de almacenamiento local.
- Pendiente: envío de estado de colectores y soporte de `copytruncate`/archivos comprimidos.

### Bases de datos

- PostgreSQL: modelos `servers`, `agents` y `agent_status`; revisión inicial Alembic `20261202_0001`. No se aplicó contra base real ni se marcó baseline en una base existente.
- ClickHouse: tabla `security_events` con retención de 365 días y `ReplacingMergeTree`; no hay consultas/reportes en API.
- Las credenciales de ejemplo son marcadores de posición y deben reemplazarse antes de iniciar servicios.

### Docker Compose e infraestructura

- Servicios definidos: PostgreSQL 16, ClickHouse 24.8, Prometheus 3.1 y API; puertos publicados en loopback; ClickHouse cuenta con disco local para backups.
- Corregido en ETAPA A: declarado `prometheus_data`; Compose valida con entorno temporal derivado de `.env.example`.
- ETAPA C: healthchecks autenticados PostgreSQL/ClickHouse y readiness de API; API depende de las bases saludables.
- Compose de integración separado usa bases `sentinel_test`, almacenamiento tmpfs, red propia y puertos loopback; su ejecución sigue pendiente del daemon Docker.
- Requiere `.env`, pero el repositorio sólo contiene `.env.example`; README explica copiarlo y reemplazar los marcadores por secretos distintos.
- No hay servicio frontend ni política de límites de recursos.
- Prometheus usa destinos de ejemplo y no expone una integración de consultas en la aplicación.

### Frontend (`apps/web`)

- Scaffold Next.js 15 / React 19 con una página estática y estilos básicos.
- No implementa autenticación, navegación, consultas API, gráficos, filtros ni estados operativos.
- Build no verificable hasta instalar dependencias; el comando de build falló por ausencia de `next`.

## Verificaciones ejecutadas

| Comprobación | Resultado |
|---|---|
| Inventario del repositorio | Encontrados `apps/api`, `apps/web`, `agents/sentinel-agent`, `infra` y documentación; no se encontró `AGENTS.md` ni suite de pruebas. |
| `python -m compileall -q apps\\api\\app agents\\sentinel-agent\\agent.py` | Correcto: sintaxis Python válida. |
| `python -m unittest discover -s . -p 'test*.py'` (auditoría inicial) | 0 pruebas antes de implementar ETAPA A. |
| `python -m unittest discover -s tests -v` (ETAPA A) | 6 pruebas aprobadas para lectura JSONL y persistencia del cursor. |
| `python -m pip install -r apps/api/requirements-test.txt` | Correcto en el Python local; instaló dependencias API, Alembic y cliente HTTP de pruebas. No modificó imágenes ni instalaciones de producción. |
| `python -m unittest discover -s tests -v` (ETAPA B) | 28 pruebas aprobadas: JSONL, HTTPS/redirecciones/configuración, outbox lleno y recuperación/ACK, autenticación/revocación, heartbeat/inventario, límites de cuerpo/lote/payload y errores de almacenamiento simulados. |
| `python -m unittest discover -s tests -v` (ETAPA C) | 37 aprobadas, 1 omitida: migración/metadata SQLite temporal, comando de versión, downgrade protegido, healthchecks y fallos simulados. La omisión requiere DBs de integración Docker. |
| `python -m alembic -c apps/api/alembic.ini upgrade head --sql` | Correcto offline con dialecto PostgreSQL; generó DDL para las tres tablas, sin ejecutar contra base alguna. |
| `python -m alembic -c apps/api/alembic.ini heads` / `history --verbose` | Correcto; revisión única `20261202_0001`, padre base. |
| `docker compose config` y `docker compose -f docker-compose.integration.yml -p sentinel-integration config` | Ambas configuraciones correctas. Puertos centrales `127.0.0.1:5433/8124/9090/8000`; integración `127.0.0.1:55432/18124`. Sin servicios iniciados. |
| `docker info --format '{{.ServerVersion}}'` | No ejecutable: falta el pipe `dockerDesktopLinuxEngine`; no se levantaron servicios de integración. |
| `python -c "import sys; sys.path.insert(0, 'apps/api'); import app.main"` | Correcto; la API importa sin iniciar ni conectar servicios de base de datos. |
| `python -m compileall -q apps\\api\\app apps\\api\\migrations agents\\sentinel-agent tests` | Correcto después de ETAPA C. |
| `npm run build` (en `apps/web`) | Falló: `next` no se reconoce, dependencias no instaladas. |
| `docker compose config` (auditoría inicial) | Falló por volumen `prometheus_data` ausente y `.env` inexistente. |
| `docker compose config --format json` (después de ETAPA A) | Correcto con `.env` temporal copiado de `.env.example`; servicios y variables se resolvieron. PostgreSQL `127.0.0.1:5433`, ClickHouse `127.0.0.1:8124`, Prometheus `127.0.0.1:9090`, API `127.0.0.1:8000`; volúmenes declarados: `postgres_data`, `clickhouse_data`, `prometheus_data`. No se iniciaron contenedores. |
| Importación de dependencias (`fastapi`, `sqlalchemy`, `clickhouse_connect`, `requests`) | Correcto después de instalar requirements para pruebas. No se arrancó la API contra PostgreSQL/ClickHouse. |
| `git status --short` | Sin cambios previos reportados por Git; esta carpeta no contiene metadatos `.git`, así que la comprobación de estado no está disponible en este checkout. |

## Siguientes pasos recomendados

1. **ETAPA A completada:** lector JSONL, volumen Compose y secretos de ejemplo/documentación.
2. **ETAPA B completada:** HTTPS, límites, validación de agente, tope/ACK del outbox y 28 pruebas.
3. **ETAPA C implementada:** Alembic/baseline documentado, probes y healthchecks, Compose de integración y guías operativas. Falta correr integración real en un host Docker habilitado.
4. **ETAPA D1 implementada:** conector de sólo lectura a Wazuh API y seguimiento mínimo de sincronización. Wazuh Indexer y conectores Suricata/CrowdSec/Prometheus quedan fuera.

## Límites de esta auditoría

No se levantaron contenedores ni se ejecutaron migraciones sobre PostgreSQL real. Pruebas locales usan SQLite temporal/mocks; el SQL PostgreSQL se generó offline. Compose pasó configuración, pero integración y healthchecks reales quedan pendientes porque Docker Engine no estaba disponible. No se inició ninguna fase posterior.

## ETAPA D1 — Wazuh API

- Implementado: cliente HTTPS con TLS verificado y CA configurable, autenticación JWT en memoria, renovación por expiración/401, timeout y errores genéricos; servicio de Manager, versión, agentes, estado e inventario con filtros y paginación.
- Sólo el login JWT utiliza POST; operaciones de consulta restringidas a GET. No hay Indexer, operaciones administrativas, cambios en Wazuh ni rutas expuestas al frontend.
- Añadida tabla mínima `wazuh_integration_state` y migración aditiva `20261202_0002` para estado, versión, última sincronización exitosa y código de error. No se aplicó la migración a bases reales.
- Wazuh 4.14 ya no expone los endpoints API de vulnerabilidades antiguos, retirados desde 4.8; la consulta se declara no soportada en D1 y no se implementa Indexer.
- Pruebas mockeadas Wazuh: 9 aprobadas. Suite completa posterior a D1: 46 aprobadas, 1 omitida (47 pruebas descubiertas).
- No se contactó `sentry.tail5cb3d8.ts.net`; certificados, credenciales, permisos y disponibilidad de Wazuh 4.14.10 no se comprobaron en destino.

## ETAPA D2 — Wazuh Indexer

- Implementado cliente OpenSearch independiente de D1 con Basic Auth, TLS/CA, timeouts, comprobación `GET /`, PIT y sólo consultas de lectura al índice constante `wazuh-alerts-*`.
- Consultas filtran por ventana temporal (31 días default, máx. configurable), agente, nivel, regla, grupo/categoría e IP. Paginación usa PIT de un minuto y `search_after` con sort por timestamp y `id` del evento; los hits conservan además `_id` del documento. No se copian alertas a ClickHouse.
- Normalización conserva evento bruto y deja ausentes en null; no deduplica resultados repetidos de documentos diferentes.
- Compatibilidad documentada: Wazuh Indexer 4.14.10 corresponde a OpenSearch 2.19.6; la respuesta de API raíz puede exponer una versión de compatibilidad REST distinta.
- D2 usa mocks y no intenta conexión con el Indexer de producción. Pruebas D2 originales: 13 aprobadas; suite completa en entrega D2: 59 aprobadas, 1 omitida.
- Para el contenedor en Ubuntu se documentó relay TCP local ligado al gateway Docker, TLS passthrough y certificado SAN. No se instaló relay ni se tocó UFW, Compose, Indexer o Tailscale.
- `docker compose config --quiet` pasó con `.env.example` temporal. Se verificó que no se publica `9200`; las publicaciones existentes siguen ligadas a loopback. No se iniciaron contenedores.

## ETAPA D3 — Sincronización Wazuh → ClickHouse

- Añadido `apps/api/app/integrations/wazuh/sync`: coordinación del Indexer D2, transformación UTC, `event_id` determinista SHA-256 de índice + `_id`, escritura paginada a ClickHouse, PIT cleanup/restart y persistencia de checkpoint sólo tras ACK ClickHouse.
- Alembic `20261202_0003` añade tablas `wazuh_sync_state` y `wazuh_sync_runs`; el watermark mantiene fuente/patrón, estado, último error genérico, último éxito y contadores. El advisory lock PostgreSQL serializa los CLI. Checkpoint no avanza si falla una dependencia; tras ACK ClickHouse y fallo PostgreSQL, el replay genera la misma clave lógica.
- `security_events` preserva motor, orden de clave y TTL. Se agregaron columnas Wazuh aditivas a DDL inicial y `infra/clickhouse/migrations/002_wazuh_event_columns.sql` para instalaciones existentes. Se conserva `ReplacingMergeTree` (convergencia física eventual); conteos lógicos necesitan `uniqExact(event_id)` o `FINAL`. No se puede representar un `event_time` ausente con el esquema actual: ese evento falla la ejecución sin fabricar fecha ni adelantar checkpoint.
- La primera sincronización consulta 1 día; overlap predeterminado 300 s; página predeterminada 250 (máximo 500), rango sujeto al máximo Indexer. Sólo CLI manual; no hay worker automático ni ruta HTTP. `.env.example` añade `WAZUH_SYNC_*`.
- Pruebas D3 unitarias: 17 aprobadas en SQLite temporal y mocks; suite completa: 79 aprobadas, 1 omitida (80 casos). Alembic subió a `20261202_0003` en SQLite temporal y `alembic check` no detectó diferencias; `compileall` y la configuración de Compose principal/de integración pasaron.
- No se pudo ejecutar integración PostgreSQL/ClickHouse real: Docker Desktop Engine no estaba disponible (`dockerDesktopLinuxEngine`). No hubo llamadas reales a ClickHouse/Indexer. La prueba de integración aislada que aplica DDL e inserta/lee evento quedó preparada y pendiente de ejecución.

## ETAPA D4 — preparación de conectividad segura al Indexer

- Compose configura `wazuh_relay` como bridge de IPAM parametrizado, con IP fija de API; sólo `api` se une a esta red. El alias `WAZUH_INDEXER_TLS_NAME` resuelve al gateway y el endpoint usa HTTPS en TCP/19200. Las direcciones de `.env.example` son ilustrativas y deben auditarse contra rutas/networks reales antes de despliegue.
- Se agregó plantilla systemd para relay socat no privilegiado, limitado al gateway y a origen API `/32`, forward a `127.0.0.1:9200`, límite de conexiones, sandbox systemd y sin logging del tráfico. TLS permanece end-to-end; no se publica 9200/19200 en Compose.
- Bundle público CA se monta RO; `.gitignore` excluye certificados presentes en `infra/wazuh-ca`. PostgreSQL y ClickHouse ya no reciben `env_file: .env`; Compose define explícitamente las variables por servicio y sólo API recibe secretos Wazuh.
- Se documentaron SAN/certificado requerido, acceso mínimo de lectura, procedimiento futuro de instalación/validación/rollback del relay, recuperación y limitaciones. El certificado Indexer conocido sólo contiene SAN `127.0.0.1`, por lo que no valida el DNS objetivo; renovación queda pendiente de operación autorizada. Ningún certificado real fue modificado.
- Suite completa final: **90 aprobadas, 1 omitida (91 descubiertas)**. D4 aportó 8 pruebas estáticas; el test HTTPS local rechaza CA no confiable y acepta CA configurada. `compileall`, migraciones SQLite/Alembic, Compose principal e integración `config --quiet` pasaron.
- No se levantaron contenedores: Docker Engine no disponible (`dockerDesktopLinuxEngine`). No se probó conectividad real con el relay/Indexer, roles, firewall o certificado Ubuntu. No se tocaron Ubuntu, Wazuh, Tailscale, UFW/nftables, puertos ni datos.
- El checkout no tiene `.git`; `git status`/`git diff` no están disponibles. Se hizo revisión manual de los archivos. Riesgo residual fuera del alcance D4: el Dockerfile de API no declara `USER` y el proceso probablemente corre como root dentro del contenedor; requiere endurecimiento separado.

## D4.1 — correcciones finales de seguridad y empaquetado

- Prueba HTTPS local ampliada a un certificado con SAN DNS `wazuh-indexer.sentinel.internal`: confianza CA + hostname correcto pasa; CA confiable con hostname diferente y CA no confiable fallan. Se comprueba `CERT_REQUIRED` y `check_hostname=True`; no se usa `verify=False` ni se toca el DNS del sistema.
- `Settings` y `WazuhIndexerClient.from_settings` validan URL HTTPS de origen, hostname exacto igual a `WAZUH_INDEXER_TLS_NAME`, puerto 19200, sin credenciales embebidas y con error antes de crear el HTTP client. Compose pasa el TLS name explícitamente a FastAPI. Mensajes no incluyen input URL/secreto.
- Añadido `apps/api/.dockerignore` para bytecode, caches, pruebas, entornos, archivos locales y temporales, sin excluir `app/` ni migraciones. `.gitignore` se conservó y ahora excluye `.pyo` y `.pytest_cache` además de `__pycache__`/`.pyc`.
- Eliminados todos los directorios `__pycache__` y archivos `.pyc` después de validación. Sin fuentes ni pruebas eliminadas.
- Suite D4.1: **93 aprobadas, 1 omitida (94 descubiertas)**; las 10 pruebas D4 de configuración pasan. `compileall` pasa; los Compose principal y de integración se validan como configuración, sin arranque. Docker Engine permanece no disponible y el checkout no incluye `.git`; conexión/relay reales y diff Git siguen pendientes.

## ETAPA D5 — motor de consulta y RBAC humano

### Implementado

- Servicio de sólo lectura `apps/api/app/event_queries` sobre `security_events`, reutilizando las 20 columnas ClickHouse existentes. No se alteraron la ingesta D3, la tabla, el motor, particiones, TTL ni deduplicación.
- Modelo de respuesta normalizado conserva ids de Sentinel/Wazuh, tiempo, servidor/agente, fuente, severidad/regla/categoría, IPs, user, index/document id y evento original. Campos opcionales como puertos, protocolo, hostname, location, decoder y manager se extraen sólo si aparecen en JSON y permanecen nulos cuando faltan. Los nombres de servidores vienen del inventario Postgres; los eventos Wazuh con `server_id=0` no se asocian artificialmente.
- Endpoints GET documentados en `docs/ARCHITECTURE.md`: lista, detalle, summary, timeline, top-rules, top-ips y by-server. Todos son autenticados y de lectura. Se admiten filtros de fecha, servidor/agente, severidad, regla, categoría, IP/protocolo y texto.
- Rango UTC obligatorio de hasta 31 días por defecto, paginación máxima 200, tops limitados, timeout ClickHouse, parámetros SQL tipados y cursor keyset ligado a filtros/orden. Estadísticas usan `uniqExact(tuple(server_id, source, event_id))` para conteos lógicos; lista/detalle usan `FINAL` sólo en ventanas limitadas. No se crea tabla agregada.
- Sistema humano agregado y separado de credenciales de agente: Argon2id, cookies de sesión seguras con hash persistido, expiración/revocación, rate limit persistido, auditoría y RBAC viewer/responder/admin. Migración aditiva `20261202_0004`; bootstrap interactivo CLI sin default credentials ni registro público. Admin puede provisionar usuarios; desactivación revoca sesiones y se preserva el último admin.

### Validaciones D5

| Comprobación | Resultado | Entorno / límites |
|---|---|---|
| Consultas D5 | **9 aprobadas** | Mocks; no se contactó ClickHouse. |
| Autenticación humana/RBAC D5 | **7 aprobadas** | TestClient HTTPS y SQLite temporal; ningún proveedor de agente se reutiliza. |
| Suite completa | **109 aprobadas, 1 omitida (110 casos)** | Python local; frente a D4.1 (93 aprobadas, 1 omitida) son 16 aprobadas adicionales. La omisión es integración aislada PostgreSQL/ClickHouse. |
| `compileall`, import y OpenAPI | **Aprobado** | Python local; 7 rutas D5, sólo GET. |
| Migraciones Alembic | **Aprobado offline/temporal** | Head única `20261202_0004`, chain aplicada en SQLite de pruebas, `alembic check` sin drift y SQL PostgreSQL offline generado. Sin migraciones a DB externa. |
| Compose principal e integración `config --quiet` | **Aprobado** | Variables placeholder efímeras; no se inició ningún servicio. |
| PostgreSQL/ClickHouse reales | **Pendiente** | Docker Engine no está disponible (`dockerDesktopLinuxEngine`); no hay validación de SQL en servidor ni de rendimiento real. |
| Revisión de secretos | **Sin secreto real detectado en revisión manual de auth/docs/configuración** | No es un escáner especializado; fixtures de pruebas usan contraseñas desechables y `.env.example` contiene marcadores. |
| Git status/diff | **No disponible** | Checkout no contiene `.git`; no se inicializó. |

### Limitaciones y riesgos pendientes

1. Validar el SQL generado por el servicio contra ClickHouse aislado, incluida gramática de funciones JSON, cardinalidades y tiempos con volumen representativo; no se tiene motor Docker local activo.
2. El ORDER BY existente `(server_id, source, event_time, event_id)` no prioriza la consulta temporal global; particiones mensuales y límites de fecha reducen el alcance, pero scans agregados pueden ser caros. No se cambió el esquema en esta etapa.
3. Campos normalizados que no son columnas se calculan desde JSON por fila. Un cambio de mapping/fuentes requerirá pruebas reales antes de consolidar columnas.
4. No se aplicó `20261202_0004` a bases reales ni se creó el primer administrador en ningún entorno.
5. Sigue pendiente endurecer usuario no-root del contenedor, riesgo señalado en D4.1 y fuera del alcance D5.

No se implementó frontend/dashboard ni reportes PDF. No se conectó Wazuh real ni se desplegó en Ubuntu. D1–D4 se conservaron; no se inició D6.

## D5.1 — integridad de estadísticas y documentación

- `summary()`, timeline y desglose por servidor ahora traducen `severity=""` (y `None` defensivo donde aplica) a la etiqueta explícita `unknown`; no fabrican nivel numérico y mantienen los conteos por identidad lógica. Los valores conocidos no cambian. No se modificó D3 ni el esquema ClickHouse.
- Revisión de identidad: los conteos D5 usan `uniqExact(tuple(server_id, source, event_id))`, que preserva el espacio de identidad entre fuentes/servidores y evita que duplicados físicos/reintentos de `ReplacingMergeTree` inflen los agregados. Los grupos de categoría son multivaluados; un evento puede contar en varias categorías, sin cambiar el total global.
- Cursores documentados como Base64 + JSON versionado + huella SHA-256 sin clave; se validan estructura, tipos, límites, orden y coincidencia de huella/filtros. No hay firma/HMAC, integridad criptográfica ni autorización en el cursor.
- Documentado que `server_id=0` de Wazuh no se asocia al inventario Sentinel y que no debe inferirse una relación sólo por nombre de agente; una asociación futura requiere una relación explícita y verificable.
- No hubo cambios de ClickHouse/Alembic ni alteraciones de D3. Validación final: **11 pruebas D5 específicas aprobadas; suite completa 111 aprobadas, 1 omitida**. `compileall`, import/OpenAPI (7 GET), Alembic offline y `docker compose config --quiet` pasaron. La integración real ClickHouse/PostgreSQL quedó pendiente por Docker Engine no disponible. No hubo conexiones ni cambios de producción. Detalle en `docs/TESTING.md`.
# D6.3 — infraestructura, inventario y servidores (implementación local)

## Estado

Se añadieron consultas internas de sólo lectura para el módulo de infraestructura y se conectó la ruta Next.js `/infrastructure` a esas consultas. No se añadieron tablas ni se modificó el esquema, la ingesta D3, la autenticación de agentes o las interfaces D1–D5.1 / D6.1–D6.2.

## Componentes

- FastAPI monta seis rutas GET: resumen; lista y detalle de servidores; agentes Sentinel; agentes Wazuh; estado de integraciones.
- Todas usan la sesión humana existente y RBAC `viewer`, `responder` o `admin`. No aceptan token de agente como identidad humana. Los parámetros de búsqueda y paginación tienen límites; las respuestas llevan `Cache-Control: no-store` y las lecturas generan auditoría sin almacenar filtros ni secretos.
- La capa de servicio lee `Server`, `Agent` y `AgentStatus` existentes. El `server_id` foráneo de Agent es la única asociación Sentinel explícita utilizada. No se exponen hashes de tokens ni JSON arbitrario de estado.
- Wazuh consulta el cliente/servicio D1 existente con sus controles de TLS y timeout; la vista Wazuh es diferida y el navegador no se conecta a Wazuh. Se separan disponibilidad API, estado Manager, estado individual de agentes y última sincronización persistida.
- Prometheus, Suricata y CrowdSec se muestran como no configurados en ausencia de evidencia. No se implementaron conectores.
- La vista incluye resumen, inventario filtrable/paginado, detalle, agentes, integraciones y estados de error/degradación. La fecha se presenta en `America/Mexico_City`.

## Límites de datos y riesgos pendientes

- El modelo Server no contiene IP; tampoco hay persistidos datos de recursos (CPU, memoria, disco, uptime), tamaño de outbox/SQLite o último envío confirmado. La interfaz devuelve `null`/no disponible para esos campos, sin inferirlos.
- `Server.active` es una bandera administrativa, no un heartbeat. `AgentStatus` no tiene política de caducidad; por ello los estados operativos sin evidencia suficiente son `unknown`/pendientes y no se proclaman online/offline.
- No existe relación explícita Wazuh → Sentinel. Los agentes Wazuh aparecen no asociados; está prohibida la asociación por nombre, hostname o IP.
- La fuente D1 sólo se consulta al solicitar explícitamente la vista Wazuh; las vistas base usan el estado de sincronización guardado para evitar llamadas a Wazuh en cada carga.
- Revisión estática de secretos: sin valores de conexión incrustados en el módulo; se encontraron sólo nombres de configuración sensible y el uso server-side de sesión. El checkout no tiene `.git`, por lo que no existe diff Git verificable.
- No se conectó a Wazuh real, no se accedió a bases de producción, no se ejecutaron migraciones, ni se modificaron Ubuntu, Tailscale, firewall o servicios.

## Validación D6.3

- Backend: **118 aprobadas, 1 omitida (119 ejecutadas)** con `python -m unittest discover -s tests -v`; prueba de infraestructura: 7 casos. La omitida necesita servicios de integración PostgreSQL/ClickHouse aislados.
- Frontend: **83 aprobadas** en 7 archivos con `npm test -- --run`.
- `npx tsc --noEmit`, `npm run build` y `python -m compileall -q apps/api/app apps/api/migrations tests`: aprobados.
- Importación/OpenAPI: seis rutas de infraestructura presentes y exclusivamente GET.
- No se ejecutó Docker en esta etapa; las pruebas Wazuh usan mocks.

La etapa D6.3 quedó implementada localmente. Integraciones nuevas, enriquecimiento no respaldado por el modelo actual y despliegue siguieron fuera de alcance en esa etapa; el trabajo posterior de D6.4 se registra a continuación.

## D6.4 — administración de usuarios, roles, sesiones y auditoría

### Cambios implementados

- Nueva página Next.js `/administration`, con cuatro apartados: usuarios, roles/permisos, sesiones y auditoría. El servidor valida sesión humana y rol `admin` antes de solicitar datos; el menú sólo muestra el enlace a administradores. FastAPI vuelve a verificar rol en cada ruta.
- Las consultas usan sesión HttpOnly desde el servidor Next.js; no pasan cookies/tokens al navegador. Mutaciones muestran confirmación antes de desactivar usuarios o revocar sesiones, y el formulario deshabilita el envío mientras procesa.
- `GET /api/v1/administration/users` y `GET /users/{user_id}` proporcionan búsqueda, filtro rol/estado, ordenamiento y paginación de hasta 200. El listado heredado `/api/v1/auth/users` conserva su respuesta de lista, pero ahora limita el lote a 200. Las escrituras reutilizan `POST /api/v1/auth/users` y `PATCH /api/v1/auth/users/{user_id}`, ahora con cambio de username.
- `GET /api/v1/administration/roles` expone la matriz que corresponde a las dependencias actuales. `viewer` y `responder` pueden consultar eventos/infraestructura y administrar sus propias sesiones; hoy responder no tiene acciones adicionales. `admin` además consulta roles y administra usuarios/sesiones/auditoría.
- Sesiones: `GET /api/v1/administration/sessions` pagina y filtra por usuario/estado. Dos POST revocan una sesión o todas las sesiones de un usuario, actualizando PostgreSQL de forma efectiva. No se serializan tokens ni sus hashes.
- Auditoría: `GET /api/v1/administration/audit` filtra fechas, usuario, acción, resultado y recurso; máximo 200 elementos por página y fecha descendente por defecto. Se hace join de actor en una consulta; no se carga el historial completo. Los IDs de sesión se presentan abreviados en la interfaz.
- No se expone IP/UA porque el modelo sólo conserva el hash del origen; tampoco existe columna de correo separada. Eventos históricos sin recurso aparecen como no disponible. Los fallos de login no se presentan falsamente como acciones del usuario cuyo nombre se intentó usar.
- Los cambios de usuario y revocaciones dejan `AuthAuditEvent` sin contraseñas, tokens, cookies, hashes o secretos. Errores DB devuelven 503 genérico.

### Seguridad, esquema y operación

- Argon2id, provisión no pública, cookies y autenticación de agentes continúan en el flujo D5 existente. Se mantienen las sesiones de usuarios humanos separadas de agentes.
- Se bloquea desactivar la cuenta propia desde el panel y se impide degradar/desactivar el último administrador. La transacción de cambios usa el lock asesor PostgreSQL existente. No se elimina físicamente ningún usuario.
- Nueva migración aditiva `20261203_0005`: columnas opcionales `resource_type`/`resource_id` e índices para auditoría por acción/fecha y recurso. No altera ni borra registros anteriores; éstos conservan ambas columnas como NULL. Se subió a head y ejecutó `alembic check` en SQLite temporal. No se ejecutó en bases reales.
- Bootstrap inicial posterior (sólo tras aprobación y migración del entorno correspondiente): desde `apps/api`, `python -m app.cli bootstrap-admin`; solicita usuario y contraseña/confirmación de forma interactiva. No hay valores predeterminados ni registro público.
- No existe flujo de recuperación/restablecimiento de contraseñas. No se añadió uno inseguro; una opción futura sería un comando CLI de uso controlado que pida la contraseña de forma interactiva, use Argon2id y audite sin exponer el secreto.
- No se conectó a Wazuh, PostgreSQL o ClickHouse reales, no se inició Docker, no se desplegó y no se modificó ningún servicio de producción. Este checkout no contiene `.git`; no fue posible revisar un diff Git.

### Validación D6.4

- Backend: `python -m unittest discover -s tests -v` — **128 aprobadas, 1 omitida (129 ejecutadas)**. Incluye 9 pruebas D6.4; la omitida requiere PostgreSQL/ClickHouse de integración. También se validó que el bootstrap anote el recurso sin atribuir un actor no disponible ni guardar secretos.
- Frontend: `npm test -- --run` — **92 aprobadas** en 9 archivos.
- `npm run build` — aprobado; Next 15.5.29 generó `/administration` como página server-rendered.
- `npx tsc --noEmit` — aprobado tras terminar el build.
- `python -m compileall -q apps/api/app apps/api/migrations tests` — aprobado.
- OpenAPI — siete rutas nuevas bajo `/api/v1/administration`; lecturas GET y sólo dos POST de revocación. Las altas/cambios existentes se conservan bajo `/api/v1/auth/users` con RBAC admin.
- Migraciones temporales SQLite: upgrade a `20261203_0005` y `alembic check` sin drift.

D6.4 queda implementada localmente; no se inició D6.5.

## D6.5.1 — credenciales obligatorias en producción

- Causa raíz corregida: `Settings` tenía credenciales PostgreSQL `sentinel:sentinel` y ClickHouse `default`/vacía como valores por defecto aunque `APP_ENV` era production. La API ahora no puede inicializar su configuración productiva sin credenciales PostgreSQL y ClickHouse explícitas.
- Históricamente D6.5.1 exigía `POSTGRES_*` y `CLICKHOUSE_*` al runtime. D6.5.2.1 corrigió esa arquitectura: esas credenciales sólo bootstrap y API requiere `SENTINEL_DB_*`/`SENTINEL_CLICKHOUSE_*`; Alembic usa credenciales migrator aparte.
- Compose ahora entrega bootstrap PostgreSQL sólo al servicio DB, runtime DB sólo a API y migrator sólo al servicio de perfil `migrations`. El permiso runtime se aplica por script post-migration que excluye escritura de `alembic_version`.
- `development` mantiene SQLite local y `test` SQLite en memoria por defecto; ambos usan credenciales ClickHouse etiquetadas no productivas si no se configuran otras. Para desarrollo con PostgreSQL se proporcionan credenciales explícitas; el entorno por defecto sigue siendo `production`.
- Pruebas añadidas para variables ausentes, contraseñas vacías/espacios, credenciales débiles y marcadores, credenciales válidas, URL incoherente, separación de entornos, ausencia de secretos en errores/repr y fallo real al importar la API productiva sin variables.
- Al ejecutar la suite con `APP_ENV=test` se corrigió `db.py` para no pasar `pool_timeout` al dialecto SQLite; la opción de timeout permanece en PostgreSQL.
- Validación local final: suite backend **139 aprobadas, 1 omitida**; suite frontend **92 aprobadas**; build Next.js, TypeScript, `compileall`, OpenAPI (33 rutas) y `docker compose config --quiet` aprobados. La omisión backend requiere servicios PostgreSQL/ClickHouse de integración aislados. No se levantó Docker ni se conectó a servicios reales.
- No se accedió a Ubuntu, Azure o Wazuh real, no se ejecutaron migraciones reales, no se desplegó y no se modificó producción.

## D6.5 — auditoría final y preparación de despliegue

### Resultado

**BLOQUEADO para despliegue** hasta cerrar los hallazgos altos y validar el host/red de forma autorizada. No se encontró una credencial productiva conocida restante en la configuración local. `npm audit` reportó cero vulnerabilidades; `pip-audit` sí encontró 7 registros (4 advisories únicos) para `cryptography 46.0.7` del conjunto de requisitos de pruebas. Esa dependencia no está en los requisitos de producción instalados por la imagen API, pero el entorno de pruebas debe actualizarse y revalidarse antes del release. El estado no equivale a certificación de producción.

### Hallazgos por severidad

| Severidad | Hallazgo e impacto | Estado/acción |
|---|---|---|
| Crítica | Ninguna confirmada por auditoría estática local. | No se conectó a producción; esto no descarta riesgos del host o de runtime. |
| Alta | Next.js no tiene Dockerfile/servicio Compose; no existe un camino productivo HTTPS privado para dashboard/administradores ni un origen HTTPS server-to-server configurado entre Next y API. | Bloquea el despliegue completo hasta diseñar, empaquetar y probar la ruta sin relajar `apiBase()` ni exponer HTTP remoto. |
| Alta | Tailscale Serve no está configurado; agentes sólo podrían alcanzar el API por `127.0.0.1:8000` en host en la configuración actual. La ruta desde contenedores a Wazuh API no ha sido validada. | Bloquea tráfico remoto hasta ACL, ruta Tailnet y TLS HTTPS validados en entorno autorizado. |
| Alta | Relay Indexer no está instalado; subnet final no está auditada y certificado conocido no contiene SAN DNS esperado. | D2/D3 reales no estarán operativos hasta cerrar SAN/CA, rutas y relay passthrough. Indexer debe permanecer loopback. |
| Alta | Docker Engine no está disponible en este entorno. | No se pudieron construir imágenes, iniciar servicios ni ejecutar healthchecks reales. |
| Media | No hay lockfile/constraints Python y tags de imágenes no están fijados por digest; tags como `python:3.12-slim`, `postgres:16-alpine` y ClickHouse `24.8` pueden cambiar patch/base. | Crear pin reproducible y escanear imagen antes de release; no actualizar major automáticamente. |
| Alta (toolchain de pruebas) | `pip-audit` reporta 7 hallazgos (4 advisories únicos) en `cryptography 46.0.7`, resuelto por el rango de `apps/api/requirements-test.txt`. | No se incluye en `apps/api/requirements.txt` ni en la imagen API de producción. Actualizar conscientemente el rango/constraint de pruebas y volver a ejecutar pruebas TLS antes de aprobar el release. Véanse [GHSA-537c-gmf6-5ccf](https://github.com/advisories/GHSA-537c-gmf6-5ccf), [PYSEC-2026-3552](https://osv.dev/vulnerability/PYSEC-2026-3552), [PYSEC-2026-3553](https://osv.dev/vulnerability/PYSEC-2026-3553), [PYSEC-2026-3554](https://osv.dev/vulnerability/PYSEC-2026-3554). |
| Media | Compose carece de límites CPU/RAM y red `sentinel` no se marca `internal`; el host no se inspeccionó para estimar capacidad/egress requerido. | Definir límites y política egress tras medir carga y probar ruta privada; no asignar valores arbitrarios. |
| Media | Prometheus usa objetivos ilustrativos `100.x.y.*`; no recoge endpoints reales. | Configurar/exporters verificados antes de depender de esas métricas. |
| Media | Backups son procedimientos manuales; ClickHouse backup local empieza dentro del mismo volumen; no se ejecutaron backups/restores. | Completar copia cifrada off-host y ensayo de restauración. |
| Media | El agente no limita lote/cuerpo al empacar según `MAX_REQUEST_BODY_BYTES`; una respuesta 413 mantiene los registros por diseño y puede atascar FIFO hasta corregir lote/datos. | Operación debe alinear batch, límites y fuentes; medir evento máximo y probar recuperación en staging antes de habilitar agentes. No descartar eventos sin ACK. |
| Baja | No existe Git worktree; no se dispone de `git diff/status` para una revisión basada en historial. | Inicializar/recuperar control de versiones por el flujo del propietario antes de release; no se inicializó en D6.5. |

### Verificaciones y correcciones locales

- D6.5.1 verificada: cinco variables DB obligatorias y explícitas, PostgreSQL URL armada desde variables, valores de respaldo inseguros rechazados en production, FastAPI directo falla al importar, y secretos no aparecen en errores/repr. Desarrollo usa SQLite local, test SQLite en memoria; Compose pasa credenciales requeridas.
- Se eliminó password de argv en healthchecks ClickHouse (incluido Compose de integración); API readiness mantiene query autenticada. El API image ahora ejecuta UID/GID 10001. Compose limita logs JSON a 10 MiB × 5 archivos por servicio. `.dockerignore` web excluye todo `.env*`/artefactos aunque todavía no haya Dockerfile web.
- Puerto publicación declarada en Compose sólo `127.0.0.1`: PostgreSQL 5433, ClickHouse 8124, Prometheus 9090 y API 8000; no se publica 9200/19200. Configuración estática no sustituye revisión de firewall del host.
- Se prepararon arquitectura, checklist, runbook y hardening en `DEPLOYMENT_ARCHITECTURE.md`, `DEPLOYMENT_CHECKLIST.md`, `DEPLOYMENT_RUNBOOK.md`, `SECURITY_HARDENING.md`.

### Validación D6.5

Suite backend: **142 aprobadas, 1 omitida**; frontend **92 aprobadas**; build, TypeScript, OpenAPI, compileall, migraciones temporales, Compose config y audits de dependencias se registran en `docs/TESTING.md`. `npm audit` pasó sin hallazgos; `pip-audit` detectó advisories sólo en el conjunto de requisitos de pruebas. La prueba de integración que necesita PostgreSQL/ClickHouse Docker fue omitida; el Docker Engine no estuvo disponible. No se conectó a Ubuntu/Azure/Wazuh, no se accedió a bases reales, no se ejecutaron migraciones reales, backups, restores ni despliegues.

## D6.5.2 — correcciones de preparación para despliegue

### Cambios locales

- Se fijó `cryptography==50.0.0` sólo para pruebas, versión compatible con Python 3.12.13 usado para validar; API productiva no incorpora esa dependencia exclusiva de certificados de test. `uv pip compile --python-version 3.12 --generate-hashes` generó locks independientes para API, API+tests+agente y agente; API Dockerfile instala únicamente el lock productivo con hashes.
- Se añadió Dockerfile multi-stage Next.js 15 standalone, `npm ci`, Node 22 patch tag, usuario 10001, healthcheck y runtime reducido. Compose incluye web, loopback host port configurable y CA RO.
- FastAPI arranca sólo HTTPS en 8443 con certificado/key externos requeridos y listener publicado sólo como `127.0.0.1:8443`. Next.js usa DNS interno HTTPS y CA explícita. Healthcheck verifica CA/hostname y readiness. Tailscale Serve se mantiene como acceso host pendiente, sin contenedor Tailscale.
- Compose separa `api_postgres`, `api_clickhouse` y `web_api` (`internal: true`); Prometheus usa red separada sin targets. `wazuh_relay` sigue separado, API-only y no-internal para conexión al host/ruta Tailnet; su egress debe auditarse. No se inventaron targets Prometheus ni IPs nuevas.
- Agent Outbox SQLite agrega `blocked` aditivamente. HTTP 413 divide batches y procesa prefijos FIFO por ACK. Si un único evento recibe 413, queda preservado/bloqueado, no se reintenta sin fin y no pasan eventos posteriores. Hay guía de reanudación sin borrar datos en `RECOVERY.md`.
- No se ejecutó operación backup/restore: documentación sigue describiendo proceso futuro con destinos nuevos; sin Docker Engine no puede comprobarse integridad de PostgreSQL o ClickHouse.

### Veredicto actual

**BLOQUEADO para validación de infraestructura/despliegue**. El host de Windows no tiene Docker Engine disponible para builds, healthchecks runtime, PostgreSQL/ClickHouse aislados o restore. Faltan CA/cert API con SAN DNS+IP, confianza de CA para upstream Tailscale Serve, configuración Serve/ACL, rutas a Wazuh Manager, SAN Indexer, relay y validación de subnet en Ubuntu. No se accedió a Ubuntu, Azure, Wazuh, Tailscale o bases reales; no se modificó firewall, servicios, certificados ni volúmenes. Los resultados exactos están en `docs/TESTING.md`.

## D6.5.2.1 — separación de privilegios y healthchecks

- Causa raíz auditada: antes FastAPI recibía las mismas variables `POSTGRES_*` que crean el superusuario bootstrap oficial de PostgreSQL, y las variables `CLICKHOUSE_*` de la cuenta bootstrap con administración de accesos. El healthcheck ClickHouse invocaba `clickhouse-client` sin seleccionar la cuenta personalizada, por lo que dependía implícitamente de la identidad `default`.
- Corrección local: Compose API consume únicamente identidades runtime; añade servicio manual de migraciones PostgreSQL bajo perfil `migrations`; se agregan scripts idempotentes para crear roles en instalaciones nuevas y grants runtime PostgreSQL posteriores a Alembic excluyendo `alembic_version`. ClickHouse separa bootstrap/runtime/migrator con permisos de tabla explícitos; su bootstrap utiliza archivo temporal protegido y hash de contraseña para crear runtime/migrator sin password en argv.
- El liveness ClickHouse es HTTP `/ping`, sin autenticación ni dependencia de `default`. El readiness FastAPI conserva comprobación real con credenciales runtime y SELECT sobre `security_events`; Web depende de API healthy.
- Compatibilidad: scripts init sólo se ejecutan cuando el directorio de datos está vacío. No se actualizaron bases existentes; se documentó backup, inspección, reconciliación autorizada y prueba aislada como pasos separados. No se cambió D1–D6.4, ClickHouse schema, datos ni producción.
- Validación final local: backend **163 ejecutadas (162 aprobadas, 1 omitida)**; frontend **92 aprobadas**; Next build, TypeScript, compileall, OpenAPI (33 paths), ambas configuraciones Compose y sintaxis Bash pasaron. No se comprobó privilegio efectivo de roles en servicios reales.
- Estado de entrega: **CORREGIDO CON PRUEBAS PENDIENTES**. Docker Engine no está disponible (`dockerDesktopLinuxEngine` pipe ausente); no se construyeron/levantaron contenedores, no se probaron healthchecks o grants reales, ni se accedió a producción. Ver matriz completa en `docs/TESTING.md`.

## D4.2 — adaptación local Wazuh (resultado que sustituye los apartados D4 anteriores)

- Wazuh Manager API usa la identidad HTTPS `localhost:55000`; Indexer usa `127.0.0.1:9200`. Ambos pasan por sockets Unix de un relay local TLS-passthrough; los clientes mantienen la verificación completa de CA y nombre/IP. No se publica un puerto relay ni se modifica el listener/certificado Wazuh.
- El agente relay se ejecuta como usuario/grupo dedicados, con runtime directory `0750`, socket `0660`, límite de conexiones y acceso de API mediante GID suplementario + montaje de sólo lectura. La unidad systemd y el código son plantillas no instaladas.
- La prueba focalizada obtuvo 56 casos, 54 aprobados y 2 omitidos por falta de `socket.AF_UNIX` en Windows. La suite backend obtuvo 165 casos, 164 aprobados y 1 omitido (requiere PostgreSQL/ClickHouse aislados). `docker compose --env-file .env.example config --quiet` pasó.
- Pendiente para Ubuntu: probar el relay real y la conexión TLS desde contenedor; confirmar permisos/GID, subnet estática de `web_api` y SAN IP del certificado Sentinel; mantener CA pública correcta en cada trust store. No se cambió el `.env` real ni se inició servicio alguno.
- Riesgo de host informado por el operador: Manager API escucha en `0.0.0.0:55000` y `[::]:55000`. El relay accede sólo a loopback, pero este cambio no limita ni evalúa el acceso remoto preexistente. Se requiere validar firewall/rutas en una revisión autorizada separada.
- `.env.example` propone quitar `WAZUH_INDEXER_TLS_NAME`, `WAZUH_RELAY_SUBNET`, `WAZUH_RELAY_GATEWAY`, `WAZUH_RELAY_API_IP`; añadir/confirmar URLs locales HTTPS, paths UDS, directorio host y GID dedicados; y definir IPAM interna para `web_api`. Mantener credenciales D1/D2 y CA bundle. No aplicar al `.env` real hasta confirmar valores del host.
