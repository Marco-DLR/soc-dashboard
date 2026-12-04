# Seguridad

## Auditoría de preparación D6.5

El resultado histórico de D6.5 confirmó que el checkout no tiene worktree Git; el audit encontró que el healthcheck ClickHouse pasaba el password como argumento y API ejecutaba como root. Se corrigieron localmente: healthcheck sin secreto en argv, API UID/GID 10001 y rotación de stdout/stderr Compose a 10 MiB × 5 por servicio. Ningún cambio se desplegó.

Estado actual D6.5.2: Next.js standalone y FastAPI HTTPS están empaquetados en Compose local; Tailscale Serve/ACL, CA/certificados API, rutas Wazuh y relay aún no están instalados ni validados. Docker Engine no estuvo disponible para builds o backups/restores de integración. El Indexer continúa loopback y el certificado conocido no tiene SAN DNS compatible. Detalles: [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md), [DEPLOYMENT_ARCHITECTURE.md](DEPLOYMENT_ARCHITECTURE.md) y [SECURITY_HARDENING.md](SECURITY_HARDENING.md).

## Credenciales obligatorias de producción

`APP_ENV` sigue siendo `production` por defecto. En ese entorno, `Settings` exige las credenciales runtime `SENTINEL_DB_USER`, `SENTINEL_DB_PASSWORD`, `SENTINEL_DB_NAME`, `SENTINEL_CLICKHOUSE_USER` y `SENTINEL_CLICKHOUSE_PASSWORD`. Las variables `POSTGRES_*` y `CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD` sólo configuran bootstrap y no son fallback para la API. Settings rechaza valores vacíos, placeholders, secretos comunes, usuario ClickHouse `default` y secretos ClickHouse que no cumplan el formato URL-safe del inicializador. Errores y repr no incluyen valores secretos.

La URL PostgreSQL de FastAPI se construye en memoria sólo con `SENTINEL_DB_*`, `POSTGRES_HOST` y `POSTGRES_PORT`; no hay fallback a la identidad bootstrap. Si se proporciona `DATABASE_URL` por compatibilidad, debe coincidir con la identidad runtime. Compose pasa `POSTGRES_*` sólo al servicio PostgreSQL y `SENTINEL_DB_*` a API. Protege `.env` o usa el gestor de secretos del entorno; `.env.example` contiene placeholders no funcionales.

Los campos que contienen contraseñas o la URL con credenciales se excluyen de `repr(Settings)`; los errores de validación ocultan entradas y no interpolan valores secretos.

`development` y `test` permiten SQLite local (`development`) o en memoria (`test`) y credenciales ClickHouse etiquetadas para pruebas cuando no se especifican otras; esos valores no son usados por `production`. Para conectar desarrollo a PostgreSQL, proporciona las variables runtime explícitas. Mantén los entornos separados y no copies credenciales de producción a pruebas.

## Acceso de Sentinel a Wazuh API

Configura estas variables únicamente en el entorno de backend (por ejemplo, `.env` protegido o el gestor de secretos de despliegue):

| Variable | Uso |
|---|---|
| `WAZUH_API_URL` | Origen HTTPS del Manager; ejemplo `https://sentry.tail5cb3d8.ts.net:55000`. |
| `WAZUH_API_USERNAME` | Usuario API de sólo lectura creado/autorizado por el administrador de Wazuh. |
| `WAZUH_API_PASSWORD` | Secreto de ese usuario. |
| `WAZUH_API_CA_BUNDLE` | Opcional: ruta dentro del contenedor/host a un bundle CA que confíe en el certificado del Manager. Vacío utiliza el almacén de confianza del sistema. |
| `WAZUH_API_TIMEOUT_SECONDS` | Timeout de las solicitudes, entre >0 y 120 segundos; predeterminado 10. |

No se deben publicar estas variables al frontend ni incluirlas en imágenes, repositorio, trazas o logs. El ejemplo de entorno contiene marcadores, nunca credenciales funcionales. Asigna a la cuenta Wazuh los permisos de lectura mínimos para manager, agentes y syscollector; no uses una cuenta administrativa.

El cliente rechaza URL HTTP, credenciales embebidas en la URL y `verify=False`. Verifica certificados por defecto y usa la CA indicada cuando se configure. Los redirects están desactivados para no reenviar JWT a otro origen. Tokens JWT viven sólo en memoria, se renuevan antes de expirar y se vuelven a solicitar una vez si la API devuelve 401. Los mensajes de error son genéricos y no incluyen cuerpos de respuesta ni secretos.

Sólo se admiten operaciones GET de consulta; la única operación POST es el endpoint de autenticación JWT. No se ejecutan operaciones de control, cambios ni registro/baja de agentes. En D1 no se inicia conexión al servidor real; valida primero la CA y conectividad dentro de la red privada Tailscale en un entorno autorizado.

## Acceso de Sentinel a Wazuh Indexer (D2)

Variables exclusivas del backend:

| Variable | Uso |
|---|---|
| `WAZUH_INDEXER_URL` | Origen HTTPS del relay local controlado. No publicar `:9200`; el hostname debe ser idéntico al SAN DNS del certificado y a `WAZUH_INDEXER_TLS_NAME`. |
| `WAZUH_INDEXER_TLS_NAME` | Nombre DNS exacto usado por el certificado TLS y `extra_hosts`; debe coincidir exactamente con el hostname de URL. |
| `WAZUH_INDEXER_USERNAME` / `WAZUH_INDEXER_PASSWORD` | Credenciales separadas de la API; crea una identidad de sólo lectura para `wazuh-alerts-*`. |
| `WAZUH_INDEXER_CA_BUNDLE` | Bundle CA opcional, ruta vista por el backend. En Compose debe apuntar a `/run/sentinel-ca/...`; el directorio de host se monta como solo lectura. Vacío usa el almacén del sistema. |
| `WAZUH_INDEXER_TIMEOUT_SECONDS` | Timeout de HTTP, predeterminado 10 segundos, permitido >0 a 120. |
| `WAZUH_INDEXER_MAX_RANGE_DAYS` | Ventana temporal máxima por consulta; predeterminado 31 días, rango 1–365. |

TLS verifica cadena y hostname siempre; `verify=False`, HTTP, redirects y URLs con credenciales están prohibidos. Basic Auth no se guarda en PostgreSQL ni se devuelve al frontend. Mensajes de error no incluyen respuestas, URL de credenciales o secretos. Se limita la ruta cliente a root status, apertura de PIT, `_search` y cierre de PIT para liberar el contexto de lectura. La búsqueda usa HTTP POST porque OpenSearch implementa `_search`/PIT con ese verbo, pero el cuerpo sólo contiene consultas; no se implementan APIs de indexación, bulk, mappings o administración.

Al construir `Settings` y al crear el cliente desde configuración se valida HTTPS, hostname idéntico a `WAZUH_INDEXER_TLS_NAME`, puerto `19200`, ausencia de credenciales embebidas y URL de origen sin ruta/query. Los mensajes de validación no interpolan la URL ni secretos. La configuración incorrecta falla antes de inicializar el cliente HTTP.

Indexer está ligado a `127.0.0.1:9200` en Ubuntu y no se publica. Compose prepara una red bridge dedicada sólo para API y una resolución del SAN DNS al gateway auditado. La plantilla relay enlaza únicamente `gateway:19200`, permite la IP fija de API `/32` y reenvía al loopback `127.0.0.1:9200`; ejecuta sin privilegios y sin logging de payload. TLS continúa extremo a extremo. El certificado conocido actualmente carece del SAN DNS requerido, por lo que la conexión segura no estará operativa hasta renovarlo de forma autorizada con CA de confianza y validar SAN/cadena. D4 no instala el relay ni modifica UFW, Tailscale, Indexer o certificados. La configuración de desarrollo usa mocks y un servidor TLS local con certificado temporal.

La muestra de subnet y direcciones no representa una decisión de producción: antes de despliegue se debe comprobar que no se solape con rutas del host, Docker, LAN o Tailscale. `WAZUH_CA_HOST_DIR` sólo contiene CA públicas; `.gitignore` excluye sus archivos, excepto el README. PostgreSQL y ClickHouse reciben sólo sus variables específicas; sólo API recibe credenciales Wazuh.

## Sincronización manual (D3)

La sincronización corre sólo en CLI y sólo se conecta a Wazuh Indexer por el cliente D2 con HTTPS, CA configurable y timeout. Las ejecuciones usan advisory lock PostgreSQL para evitar concurrencia, páginas de hasta 500 alertas, rangos de fecha acotados y reintentos limitados. El punto de control no avanza si falla Indexer, la validación de un evento o la confirmación de ClickHouse.

`raw_event` conserva el evento fuente; controla el acceso/retención de ClickHouse porque puede contener IPs y nombres de usuario. La tabla mantiene retención de 365 días. Nunca deben incluirse credenciales o tokens en `raw_event`; errores del conector guardan sólo el nombre de clase de excepción.

La migración de columnas ClickHouse es explícita y aditiva. D3 no ejecutó migraciones en producción, no activó la ruta relay al Indexer, no levantó servicios ni inició una sincronización real. Para ejecutar manualmente contra un entorno autorizado, primero aplica los esquemas de forma revisada y verifica una cuenta Indexer con permisos de lectura para `wazuh-alerts-*`.

## Usuarios humanos y acceso D5

Los tokens de agentes continúan autenticando sólo las rutas de ingestión/operación de agentes. Para humanos se usa `sentinel_session`, independiente, opaco y aleatorio; PostgreSQL almacena únicamente su SHA-256, nunca el token de sesión. Contraseñas se validan de 12 a 128 caracteres y se almacenan con Argon2id (`argon2-cffi`); el hash dummy reduce diferencias temporales para nombres inexistentes. No se exponen hashes, contraseñas ni tokens en respuestas. La cookie es `HttpOnly; Secure; SameSite=Strict; Path=/api/v1`; por eso el acceso humano requiere HTTPS también en entornos de prueba/desarrollo web.

No hay registro público. Login/logout, provisioning, cambios de estado/rol y revocación requieren `Origin` same-origin. `AUTH_SESSION_LIFETIME_MINUTES` controla expiración (480 por defecto, 5–1440); `AUTH_LOGIN_WINDOW_MINUTES`/`AUTH_LOGIN_MAX_ATTEMPTS` limitan intentos fallidos por usuario y origen (15 minutos/5 intentos por defecto), con contadores persistidos y origen/usuario hasheados. PostgreSQL es necesario en producción: advisory locks serializan limitación por claves y bootstrap/último administrador entre workers. `AUTH_RATE_LIMIT_RETENTION_HOURS` depura intentos antiguos durante logins (24 por defecto).

Los roles son `viewer`, `responder` y `admin`. D5 es exclusivamente de lectura para los tres, y las rutas de eventos aceptan sólo GET; la autorización reside en FastAPI. Las respuestas de eventos/autenticación llevan `Cache-Control: no-store`. Admin gestiona usuarios, no alertas. Desactivar a una persona revoca todas sus sesiones. No se puede desactivar/degradar al último administrador.

No hay registro público ni credenciales predeterminadas. El primer admin se inicializa interactivamente:

```bash
docker compose exec api python -m app.cli bootstrap-admin
```

El comando solicita username/password sin incluirlos en argumentos, shell history o scripts; exige que todavía no exista un administrador y audita la operación. Para más cuentas se usa `python -m app.cli create-user --username operador@example.invalid --role viewer`; también pide contraseña y confirmación. `set-user-active` y `set-user-role` registran auditoría, protegen al último admin y revocan sesiones al desactivar. Ejecuta bootstrap sólo tras aplicar la revisión Alembic actual (D6.4: `20261203_0005`) en el entorno destino mediante el procedimiento de despliegue controlado. No se ha aplicado en producción.

`auth_audit_events` guarda acciones y resultados con hashes de username/origen; `login_attempts` conserva hashes y fechas. No se registra contraseña, cookie ni token. El acceso a `raw_event` puede exponer IPs y usernames; respeta el TTL ClickHouse de 365 días y limita acceso a los roles autorizados. Un top de IP indica frecuencia, no malicia.

## Consultas D5

Las consultas usan ClickHouse de sólo lectura, fechas UTC obligatorias y rango limitado por `EVENT_QUERY_MAX_RANGE_DAYS` (31 por defecto); página máxima `EVENT_QUERY_MAX_PAGE_SIZE` (200) y timeout `EVENT_QUERY_TIMEOUT_SECONDS` (10). El cursor contiene la tupla de orden y una huella SHA-256 sin clave de filtros/orden. El servidor comprueba formato/codificación, versión, tipos y límites de campos, que el orden sea válido y que la huella coincida con la consulta. No hay HMAC ni firma: el cursor es modificable por quien lo reconstruya y no ofrece integridad criptográfica. No es secreto ni sustituye sesión, autorización o RBAC. Las condiciones se envían mediante parámetros tipados de ClickHouse.
## D6.3 — infraestructura de solo lectura

Los endpoints `/api/v1/infrastructure/*` requieren sesión humana válida y uno de los roles `viewer`, `responder` o `admin`. Solo se publican operaciones GET. Los encabezados de agente no autentican usuarios humanos y no conceden acceso a estas rutas. FastAPI aplica RBAC; no depende de la navegación del frontend.

La llamada D1 a Wazuh se inicia desde el servidor cuando el usuario solicita la sección Wazuh. Reutiliza `WazuhService`/`WazuhClient`, que mantienen TLS verificado, CA configurable, timeout, renovación JWT y errores genéricos. Ningún secreto/token se serializa al frontend. Las respuestas llevan `Cache-Control: no-store`. Errores del Manager/API no incluyen URL, credenciales ni respuesta remota.

Las consultas de lectura se auditan con acción/outcome y hashes de usuario/origen en la tabla de auditoría ya existente; no se registran filtros, direcciones IP en claro, credenciales ni payloads. La auditoría es el único efecto de escritura asociado a las lecturas; no se modifican servidores, agentes ni integraciones.

No se infiere liveness con `Server.active` ni con un umbral inventado. Los agentes Wazuh se mantienen sin asociación con inventario Sentinel hasta que exista una FK/relación explícita; no se correlacionan por hostname, nombre o IP. Las credenciales D1 permanecen exclusivamente en configuración del backend.

## D6.4 — administración de identidad

La página `/administration` exige sesión humana y rol admin en el servidor web; cada endpoint repite RBAC en FastAPI. `viewer` y `responder` no pueden consultar usuarios, matriz de roles, sesiones globales ni auditoría. Los tokens de agentes no satisfacen la dependencia de usuario humano. Las lecturas administrativas son paginadas y `no-store`.

La administración reutiliza Argon2id y el almacenamiento de sesiones de D5. No se devuelve ni registra contraseña, hash de contraseña, token de sesión ni hash del token. Las mutaciones usan la cookie HttpOnly desde Server Actions; las operaciones de desactivación/revocación piden confirmación y sólo muestran éxito después de la respuesta del servidor. Desactivar una cuenta revoca sus sesiones; los endpoints de revocación invalidan la fila PostgreSQL. No hay borrado físico.

La protección del último administrador usa el advisory lock de PostgreSQL antes de contar administradores activos. La cuenta activa que realiza la operación no puede desactivarse a sí misma. Duplicados, auto-desactivación y cambios rechazados del último admin se registran cuando la base está disponible.

`auth_audit_events` no almacena IP en claro: `source_hash` no se presenta como dirección. Email y user-agent no existen como campos en el modelo actual. La migración `20261203_0005` añade campos opcionales para recurso e índices; registros históricos conservan NULL.

No existe recuperación/restablecimiento de contraseña. No debe modificarse directamente `password_hash`; la solución futura recomendada es un comando local protegido que solicite el nuevo secreto interactivamente, aplique Argon2id, revoque sesiones y audite el cambio sin registrar el secreto.

## D6.5.2.1 — Identidades de mínimo privilegio

| Identidad | Uso | Permisos | Contenedor que la recibe |
|---|---|---|---|
| PostgreSQL bootstrap (`POSTGRES_USER`/`POSTGRES_PASSWORD`) | Inicialización oficial de un PGDATA vacío; es superusuario de bootstrap de la imagen | Inicialización solamente; no runtime | PostgreSQL únicamente |
| PostgreSQL runtime (`SENTINEL_DB_USER`/`SENTINEL_DB_PASSWORD`) | FastAPI | CONNECT, USAGE en `public`, SELECT/INSERT/UPDATE en tablas app y USAGE/SELECT de secuencias. Sin DELETE, CREATE, CREATEDB, CREATEROLE ni SUPERUSER; sin DML en `alembic_version` | API |
| PostgreSQL migrator (`SENTINEL_MIGRATOR_USER`/`SENTINEL_MIGRATOR_PASSWORD`) | Alembic en ejecución manual | CONNECT, USAGE/CREATE en `public`; no SUPERUSER, CREATEDB ni CREATEROLE | Servicio `migrator`, perfil `migrations` |
| ClickHouse bootstrap (`CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD`) | Inicializar usuarios y esquema | Acceso administrativo habilitado por el mecanismo de bootstrap | ClickHouse únicamente |
| ClickHouse runtime (`SENTINEL_CLICKHOUSE_USER`/`SENTINEL_CLICKHOUSE_PASSWORD`) | Consultar e ingerir eventos | SELECT e INSERT en `security_events`; sin usuario/roles/grants/DDL | API |
| ClickHouse migrator (`SENTINEL_CLICKHOUSE_MIGRATOR_USER`/`...PASSWORD`) | DDL explícito aprobado | CREATE TABLE y ALTER TABLE sólo en la base Sentinel; no administra usuarios ni grants | No se entrega a API; uso manual cuando un DDL aprobado lo requiera |

PostgreSQL y ClickHouse reciben sus identidades de bootstrap sólo en sus respectivos servicios de inicialización. FastAPI no recibe ninguna variable bootstrap ni credenciales migrator. Las contraseñas no se imprimen; el inicializador PostgreSQL usa `format(%I/%L)` y el ClickHouse genera un archivo temporal de cliente `0600`, borrado al finalizar, evitando la contraseña en argv. El usuario ClickHouse se crea con SHA-256 y permisos directos mínimos. El usuario `default` no se usa.

Los scripts se ejecutan automáticamente sólo para almacenamiento vacío. Tras cada upgrade, un comando separado como bootstrap aplica los grants runtime a tablas de aplicación actuales y excluye explícitamente `alembic_version`; nuevas tablas requieren repetir este grant. Para una base ya inicializada, cambiar `.env` no crea ni altera usuarios: primero hacer backup verificado, revisar nombres/roles/grants y esquema, ejecutar manualmente la reconciliación con credenciales bootstrap en una ventana autorizada, y comprobar permisos efectivos antes de cambiar la identidad de API. Objetos existentes deben tener un propietario migrator compatible para futuras alteraciones; validar cualquier cambio de owner en copia restaurada. Durante operaciones de password DDL, mantener logging PostgreSQL sin sentencias que incluyan contraseñas. No ejecutar este procedimiento desde esta etapa ni contra datos reales.

ClickHouse Compose `/ping` es sólo liveness del proceso y no usa `default` ni secretos. La readiness de FastAPI se conecta usando la identidad runtime real y consulta `security_events`; un error de autenticación mantiene API en `not_ready` y evita que Web quede healthy. El API puede arrancar tras el ping de ClickHouse incluso si runtime está mal configurado, para devolver estado degradado en vez de que un healthcheck sin autenticación bloquee el proceso.

## D6.5.2 — TLS de despliegue y software fijado

FastAPI publica únicamente HTTPS en el puerto de contenedor 8443. Docker enlaza el listener en loopback host 8443; Next.js conecta por la red interna `web_api` a `https://api.sentinel.internal:8443`, con CA pública montada RO y hostname verificado por Node. El healthcheck valida el mismo CA/SAN. El certificado de API debe contener SAN DNS `api.sentinel.internal` y SAN IP `127.0.0.1` para el upstream local de Tailscale Serve. La CA, cert y clave son artefactos externos; la clave debe ser legible sólo por la identidad operativa API UID/GID 10001. Esta etapa no creó ni instaló certificados.

La entrada pública sigue pendiente: Tailscale Serve debe ofrecer HTTPS privado para dashboard y agentes y conectar a bindings loopback. El diseño objetivo reenvía dashboard a `http://127.0.0.1:3000` y los endpoints de agentes a `https://127.0.0.1:8443`; el upstream TLS debe validar CA y SAN, sin opciones inseguras. La CLI oficial documenta el upstream HTTPS `https://localhost:8443` y requiere un certificado válido ([Tailscale Serve CLI](https://tailscale.com/docs/reference/tailscale-cli/serve)). No hay Tailscale dentro de Docker, no se abre puerto público ni se configuró ACL real.

Redes Compose: `api_postgres`, `api_clickhouse` y `web_api` son internas y separan DBs entre sí y de la web; `monitoring` es independiente y sin scrape targets; `wazuh_relay` se mantiene bridge no-internal para el relay host y posible ruta privada al Manager. Esta última podría permitir egress NAT general; el tráfico permitido debe auditarse/limitarse en el host en una etapa autorizada. PostgreSQL/ClickHouse/Prometheus/API/web host bindings usan loopback. El API y la web son no-root; Docker logs rotan y los datos mantienen volúmenes con nombre.

Los locks `apps/api/requirements.lock`, `apps/api/requirements-test.lock` y `agents/sentinel-agent/requirements.lock` fijan transitivas con hashes, separados por runtime. `cryptography==50.0.0` sólo está en test lock y los tres pasaron `pip-audit` en D6.5.2. `requirements-test.txt` incluye la dependencia del agente para hacer reproducible la suite completa. Los locks no incluyen la herramienta `uv`; ésta sólo se usa para regenerarlos.

Ante HTTP 413, el agente reduce el batch manteniendo FIFO y sólo borra con ACK completo. Un evento unitario rechazado se conserva como `blocked=1`, no se repite cada ciclo y detiene eventos posteriores. No se registran bodies ni tokens; ver procedimiento manual no destructivo de recuperación en `RECOVERY.md`.
