# Arquitectura de Sentinel Security

## Integración Wazuh (ETAPA D1)

Sentinel consulta la instalación nativa del Manager mediante `apps/api/app/integrations/wazuh`. La integración se compone de cliente HTTP, gestión JWT, modelos de respuesta y servicio de casos de uso. El servicio recibe dependencias por inyección; no contiene credenciales de frontend ni persiste respuestas completas de Wazuh.

El cliente usa HTTPS mediante un socket Unix local, con URL de identidad `https://localhost:55000`; HTTPX conserva SNI/hostname `localhost`, valida el certificado autofirmado configurado como CA y no resuelve DNS para transportar la conexión. `WAZUH_API_SOCKET_PATH` apunta al socket montado en API. Sólo realiza GET de lectura para datos; el POST de autenticación obtiene el JWT. El servicio limita inventario a tablas conocidas y pagina las colecciones.

Las llamadas exitosas y fallidas actualizan una fila compacta en `wazuh_integration_state`: estado, versión, timestamp de sincronización exitosa y clase de error. No se copian agentes, inventario ni vulnerabilidades a PostgreSQL/ClickHouse en D1. Se añade la revisión aditiva `20261202_0002_wazuh_state`; no se aplicó a ninguna base de datos.

Endpoints del Manager verificados en la referencia de Wazuh 4.14: `GET /manager/status`, `GET /manager/info`, `GET /agents`, `GET /syscollector/{agent_id}/{table}`. Estado de un agente se deriva de `GET /agents?agents_list=...&select=...`.

Wazuh 4.14 no ofrece los endpoints API antiguos `GET /vulnerability/{agent_id}`: Wazuh los retiró en 4.8. En D1 la consulta de vulnerabilidades responde como capacidad no soportada; alertas se consultan desde Indexer.

La API de Sentinel no expone todavía estas consultas como rutas HTTP. El servicio de integración está disponible para una capa de rutas con autenticación de usuario cuando esa capacidad exista; no se reutiliza el token de agente como autorización de dashboard.

## Integración Wazuh Indexer (ETAPA D2)

El cliente independiente `apps/api/app/integrations/wazuh/indexer` consulta `wazuh-alerts-*` con OpenSearch REST API. Usa Basic Auth independiente de Wazuh API D1. Sus operaciones HTTP son `GET /` para disponibilidad, `POST /<index>/_search/point_in_time` para abrir un snapshot, `POST /_search` para consultas y `DELETE /_search/point_in_time` únicamente para liberar un PIT de lectura al terminar; no modifica ni elimina documentos o mappings. PIT expira con `keep_alive=1m`.

Wazuh 4.14.10 se distribuye con OpenSearch 2.19.6 ([prueba de paquete Wazuh 4.14.10](https://github.com/wazuh/wazuh/issues/40600)). Los query DSL, PIT y `search_after` usados están documentados para [OpenSearch 2.19](https://docs.opensearch.org/2.19/search-plugins/searching-data/point-in-time/) y [paginación](https://docs.opensearch.org/2.19/search-plugins/searching-data/paginate/). El endpoint raíz puede reportar una versión REST de compatibilidad (por ejemplo `7.10.2` en el ejemplo oficial); Sentinel conserva el valor informado y no lo confunde con la versión del paquete. El mapping de Wazuh 4.14.10 declara `timestamp` como fecha, `rule.id` y `rule.groups` y usa `id` en datos de alerta ([template 4.14.10](https://raw.githubusercontent.com/wazuh/wazuh/v4.14.10/extensions/elasticsearch/7.x/wazuh-template.json)). El paquete instalado debe verificarse en el host al preparar operación.

La consulta exige rango temporal máximo configurable (31 días predeterminado), página de hasta 500 alertas y filtros opcionales de agente, nivel, regla, categoría e IP. `timestamp`, `id` del evento Wazuh y `_index` (metadata sortable) dan orden por fecha y desempate. OpenSearch no permite ordenar eficientemente por `_id`; cada resultado conserva `_id` como `wazuh_document_id` y el nombre de índice para desambiguarlo. PIT + `search_after` conserva un snapshot mientras se recorre. Si una página contiene valores repetidos en los campos de orden, el servicio conserva los documentos y omite el cursor en vez de arriesgar omisiones. Las alertas repetidas se mantienen como documentos distintos; D2 no deduplica ni almacena en ClickHouse.

Normalización conserva el documento original en `raw_event` y asigna `null` cuando faltan campos. La coordinación y el almacenamiento están implementados en D3.

### Ruta local a Wazuh nativo (D4.2)

Sentinel y Wazuh se comunican en el mismo Ubuntu. Los clientes D1/D2 configuran estas identidades HTTPS y acceden por socket Unix con `httpx.HTTPTransport(uds=...)`:

- Manager API: `https://localhost:55000`, certificado SAN DNS `localhost`, socket `/run/wazuh-relay/wazuh-api.sock`.
- Indexer: `https://127.0.0.1:9200`, certificado SAN IP `127.0.0.1`, socket `/run/wazuh-relay/wazuh-indexer.sock`.

Un relay host-side transporta bytes TLS desde esos sockets a `127.0.0.1` y puertos nativos. No resuelve nombres para la conexión Wazuh, no termina TLS, no publica puertos, no usa `network_mode: host` y no recibe credenciales. El directorio host es `0750`, sockets `0660`, API se añade al GID dedicado y monta el directorio de sólo lectura. Sólo API monta los sockets. El Indexer permanece en loopback.

El operador informó que ambas cadenas validan con sus identidades locales: Manager API usa su `server.crt` autofirmado como CA y SAN `localhost`; Indexer usa `root-ca.pem` y SAN IP `127.0.0.1`. Sentinel no releyó los archivos en Ubuntu. No se modifican certificados de Wazuh.

La Manager API reportó listener existente `0.0.0.0:55000` y `[::]:55000`. El relay no amplía ese listener; el estado efectivo de exposición depende del firewall/rutas y queda como riesgo operativo a revisar por el administrador. Esta adaptación no cambia firewall ni Wazuh.

Next.js→FastAPI ahora usa HTTPS a la IP estática de API en `web_api`; el certificado Sentinel necesita SAN IP `127.0.0.1` y la IP interna configurada. El certificado actual de Sentinel aún no fue inspeccionado, por lo que este enlace requiere validación pendiente antes del arranque. Las publicaciones host continúan en loopback; Tailscale Serve puede conservar el acceso remoto al dashboard/agentes sin ser usado para Sentinel→Wazuh.

Configuración, pruebas locales y pasos pendientes del relay se detallan en `docs/D4_PREPARATION.md`.

## Sincronización a ClickHouse (ETAPA D3)

`apps/api/app/integrations/wazuh/sync` coordina los clientes D2 y ClickHouse sin duplicar transporte Wazuh. Sólo se ejecuta por CLI (`python -m app.cli wazuh-sync run|status`); no inicia tareas al arrancar FastAPI ni durante una petición. El primer recorrido consulta el último `WAZUH_SYNC_INITIAL_HISTORY_DAYS` (1 día por defecto); recorridos siguientes empiezan en el watermark confirmado menos `WAZUH_SYNC_OVERLAP_SECONDS` (300 segundos por defecto). Cada ventana respeta `WAZUH_INDEXER_MAX_RANGE_DAYS`, cada lote se limita a `WAZUH_SYNC_PAGE_SIZE` (250, máximo 500) y PIT se mantiene por consulta. `search_after` itera las páginas. El PIT se cierra al acabar; si expira, se reinicia desde el inicio de esa ventana acotada y se repiten lotes idempotentemente.

La revisión Alembic `20261202_0003` agrega `wazuh_sync_state` (una fila por fuente/patrón, watermark y contadores del último resultado) y `wazuh_sync_runs` (ventana, estado, marcas de tiempo, contadores y código de error por ejecución). Las tablas son aditivas y la migración es forward-only. PostgreSQL serializa ejecuciones con advisory lock. El checkpoint sólo se actualiza después de que ClickHouse confirme todas las páginas; PostgreSQL y ClickHouse no son una transacción coordinada. Ante error se conserva el watermark previo y la siguiente ejecución repite la ventana con solapamiento. Si ClickHouse confirmó y el commit de PostgreSQL falla, repetir usa la misma clave lógica.

`security_events` conserva columnas y retención existentes. DDL fresh incorpora las columnas Wazuh; instalaciones existentes deben aplicar explícitamente `infra/clickhouse/migrations/002_wazuh_event_columns.sql` tras revisar la base destino. `event_id` es SHA-256 de `index_name + NUL + document_id`; eventos con IDs distintos sobreviven aunque sus contenidos coincidan. `event_time` es el timestamp del evento; `wazuh_ingestion_time` conserva `@timestamp` cuando existe; `ingested_at` registra ingestión de Sentinel. `ReplacingMergeTree` elimina duplicados físicos de forma eventual y agrupa por su ORDER BY existente `(server_id, source, event_time, event_id)`. Para conteos lógicos se usa `uniqExact(event_id)`; para leer una fila vigente se puede usar `FINAL` o agregación equivalente. `events_inserted` cuenta filas confirmadas por ClickHouse, incluso reintentos; `events_reprocessed` incluye filas de solapamiento, intentos repetidos y scans reiniciados por PIT expirado.

## Motor de consulta de eventos (D5)

El motor D5 consulta la tabla existente `security_events`; no replica la ingesta, no agrega tablas y no cambia el DDL. La ruta es:

```mermaid
flowchart LR
  CH[ClickHouse security_events] --> QS[ClickHouseEventQueryService]
  QS --> API[FastAPI /api/v1/events]
  API --> C[Consumidores autenticados de Sentinel]
```

`EventRecord` entrega una vista común con `event_id`, `event_time`, `agent_id`, `server_id`/nombre asociado, fuente, severidad/nivel, regla, categoría, IPs, puertos, protocolo, hostname, username, location, decoder, manager, nombre de índice, documento Wazuh y `raw_event`. Puertos y otros campos que no son columnas se extraen de forma conservadora del JSON fuente (`raw_event`, con fallback a `payload`); se dejan nulos si faltan. Los nombres de servidores se resuelven desde el inventario PostgreSQL. Los eventos Wazuh con `server_id=0` todavía no están asociados al inventario Sentinel. No se debe inferir una asociación sólo a partir de `agent_name`; una futura asociación debe apoyarse en una relación explícita y verificable.

Los endpoints GET son `/api/v1/events`, `/{event_id}`, `/summary`, `/timeline`, `/top-rules`, `/top-ips` y `/by-server`. Todos exigen sesión de usuario humano y un rol viewer, responder o admin. La consulta devuelve respuestas `no-store`. Se aceptan fechas UTC con offset, rango obligatorio y acotado por `EVENT_QUERY_MAX_RANGE_DAYS` (31 días por defecto); página 50 por defecto/200 máxima, tops 10 por defecto/100 máximo y distribución por servidor hasta 500. Filtros: servidor, agente, severidad, regla, categoría, IP de origen/destino, protocolo y texto sobre payload.

La lista usa keyset cursor codificado con la tupla ordenada `(event_time, server_id, source, event_id)` y huella SHA-256 de filtros/orden. Al decodificar valida Base64/JSON, versión, forma y tipos de campos, orden, límites y que la huella corresponda a la consulta actual. Esto detecta cursores malformados y evita reutilizar uno con filtros/orden distintos si no se recalcula la huella. **No lleva HMAC ni firma:** Base64 y una huella sin clave no impiden que alguien construya otro cursor consistente. El cursor no es autenticación ni autorización; los endpoints siempre requieren sesión y RBAC. Top rules permite ordenar por volumen o severidad. La distribución por servidor selecciona los N servidores de mayor volumen y devuelve su desglose de severidad. ClickHouse recibe parámetros tipados; los nombres/expresiones SQL dinámicos son constantes de código. La lista/detalle leen `FINAL` dentro de una ventana acotada para devolver una fila reemplazada; estadísticas usan `uniqExact(tuple(server_id, source, event_id))` para contar identidades lógicas sin imponer `FINAL` a los scans agregados. Esto usa más memoria que aproximaciones; se acota por fecha/timeout. Cliente y query tienen timeout configurado y errores externos genéricos.

En `summary`, la cadena de severidad vacía (incluido un valor nulo defensivo) se presenta en `by_severity` como `unknown`. Timeline y desglose por servidor usan la misma etiqueta. No se asigna un nivel numérico; los niveles presentes conservan su valor original. Los agregados cuentan `uniqExact(tuple(server_id, source, event_id))`, por lo que reintentos con la misma identidad lógica no inflan cada agrupación. Las categorías son multivaluadas; un evento que pertenezca a varias categorías se cuenta una vez en cada categoría, así que sus filas no deben sumarse para recuperar el total global.

Limitaciones: el ORDER BY existente comienza con servidor/fuente antes de `event_time`, así que consultas globales temporales pueden leer más granulos dentro de las particiones mensuales; no se cambia el orden ni se crea una tabla agregada en D5. Algunas extracciones JSON se calculan por consulta y pueden ser costosas. Top IP sólo representa frecuencia observada, no reputación ni malicia. No hay exportación ni dashboard en D5. ClickHouse real no estuvo disponible localmente, por lo que el SQL requiere validación posterior en instancia aislada.

## Usuarios humanos y RBAC (D5)

La autenticación humana es independiente de `agents`/tokens de agente. `users` guarda un hash Argon2id, username normalizado, rol, estado y fechas; `user_sessions` guarda sólo el hash SHA-256 de un token aleatorio, expiración y revocación. `auth_audit_events` guarda acciones/outcomes y hashes de identificador/origen; `login_attempts` soporta rate limit persistido. La revisión aditiva `20261202_0004` crea estas tablas y no se aplicó a bases reales.

Login entrega cookie `HttpOnly`, `Secure`, `SameSite=Strict`, revocable y de duración configurable. Logout y revocación individual invalidan la sesión; desactivar usuario revoca todas sus sesiones. Las escrituras de auth requieren origen same-origin. No existe signup. Primer admin se crea sólo con `python -m app.cli bootstrap-admin`, que solicita username/password de forma interactiva; no hay cuenta o contraseña predeterminadas. Admin puede provisionar y gestionar usuarios. Viewer/responder/admin tienen acceso de lectura a D5; no hay rutas de mutación o borrado de eventos. El CLI también ofrece `create-user`, `set-user-active` y `set-user-role` con protección del último admin.

El esquema anterior requiere `event_time` no nulo por partición/ordenación. Un resultado sin timestamp se rechaza, la ejecución falla y el checkpoint no avanza; no se fabrica una fecha. Los campos opcionales nuevos son Nullable; `category` vacía indica ausente. En columnas heredadas requeridas, `agent_id=''` y `server_id=0` son marcadores explícitos “no mapeado” para alertas de Wazuh y no identificadores leídos del evento. `payload` y `raw_event` contienen el JSON original; `ingested_at` es hora UTC de Sentinel, mientras `event_time` es timestamp Wazuh.

La primera migración histórica está limitada a 1 día por defecto. Se pueden ejecutar rangos manuales ISO-8601 con zona horaria; no hay backfill ilimitado ni worker automático. Ver `docs/DEPLOYMENT.md` y `docs/RECOVERY.md` para migraciones, CLI y recuperación.
## D6.3 — Infrastructure & Servers

The Next.js route `/infrastructure` is server-rendered and uses the existing HttpOnly human session. It requests Sentinel data through FastAPI from the server process; browser code never receives the session token. The route exposes summary, paginated server inventory, server detail, Sentinel agents, Wazuh agents, and integration status under `/api/v1/infrastructure`. Every operation is GET and uses the existing `viewer`/`responder`/`admin` RBAC dependency. Read access is recorded as hashed identity/source metadata in the existing audit table; query values and secrets are not logged.

The inventory reads `servers`, `agents`, and `agent_status`; no table or migration was added. `Server.active` is presented as administrative enablement, not liveness. Since the schema has no heartbeat expiry threshold, a server with a previously observed heartbeat is `unknown`, a server with no current non-revoked agent heartbeat is `pending`, and disabled servers remain `unknown`; the API does not claim `online`, `offline`, or `stale`. IP, OS version, successful event-send time, pending SQLite queue count, CPU, memory, disk, and uptime remain null because they are not persisted by the current agent/backend path. Collector details JSON is not returned; only its name, status, and stored update time are exposed.

Wazuh agent queries use the D1 `WazuhService` and `WazuhClient`, with their existing JWT refresh, CA verification, and timeout configuration. The Next route loads Wazuh only when a user opens the Wazuh section. It queries agents, active/disconnected totals, Manager daemons, and version through the D1 GET methods. API connectivity and daemon state are separate values. D1 integration health and D3 Indexer synchronization are read from `wazuh_integration_state` and `wazuh_sync_state` for the integrations cards. Sentinel does not persist a Wazuh-agent snapshot, so summary Wazuh counts stay null until the explicit live query. Wazuh agents have no explicit inventory FK; they are shown as unassociated, without hostname/name/IP matching.

Prometheus, Suricata, and CrowdSec have no configured read path in this backend and are reported as `not_configured`. Sentinel Agent is `unknown` when agents are registered because there is no liveness threshold. No new integration or operational status is inferred.
