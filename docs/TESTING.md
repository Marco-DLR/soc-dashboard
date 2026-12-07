# Pruebas y validaciones

## D6.5.2.1 — privilegios y healthchecks

Las pruebas estáticas verifican separación Compose, nombres de identidades, scripts de init, comandos healthcheck, permisos declarados y que migraciones usen una cuenta distinta. Las pruebas de roles efectivos en PostgreSQL y grants reales ClickHouse están incluidas en `tests/test_operational_integration.py`; sólo se ejecutan con servicios temporales aislados, `SENTINEL_RUN_INTEGRATION=1`, las tres URLs loopback PostgreSQL (bootstrap/runtime/migrator) y credenciales ClickHouse runtime/migrator. No apuntar esos valores a servicios compartidos.

El servicio PostgreSQL de `docker-compose.integration.yml` usa tmpfs y roles separados. Después de arrancarlo, ejecutar las pruebas con URL de runtime para consultas API, URL de migrator para Alembic, URL bootstrap para otorgar permisos runtime (no para operaciones normales), y usuario/password ClickHouse runtime más migrator. El healthcheck ClickHouse es `/ping` sin autenticación; la prueba `api_main.check_clickhouse()` confirma SELECT real autenticado sobre `security_events`. Para validar comportamiento de contenedor se requieren `docker compose -f docker-compose.integration.yml up -d` y `docker compose ps`; limpiar sólo servicios/volúmenes temporales de integración tras conservar logs necesarios.

### Resultados de D6.5.2.1

| Prueba | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Suite backend completa `APP_ENV=test; python -m unittest discover -s tests` | **163 ejecutadas: 162 aprobadas, 1 omitida** | Windows, Python 3.12.13, SQLite temporal y mocks | La omitida es integración real PostgreSQL/ClickHouse; no se conectó a base compartida. La suite imprimió una advertencia deprecada de Starlette/httpx, sin fallo. |
| Configuración y separación de identidades | **Aprobado** | Pruebas estáticas y configuración Pydantic | API no recibe variables bootstrap/migrator; Settings no acepta bootstrap como fallback; roles/grants/init y healthchecks cubiertos estáticamente. |
| Migraciones / baseline | **Aprobado en SQLite temporal** | Alembic local | Upgrade a `20261203_0005` y `alembic check`; no valida roles ni DDL PostgreSQL real. |
| Healthchecks de servicio | **Configuración aprobada** | YAML/Compose estático | `/ping` para ClickHouse liveness; readiness API consulta `security_events` con credenciales de Settings. Sin Docker no se probó en proceso ClickHouse real. |
| Pruebas de privilegios efectivos PostgreSQL/ClickHouse | **Pendientes** | Integración aislada | Incluidas en `tests/test_operational_integration.py`; requieren Docker Engine. |
| Suite frontend `npm test -- --run` | **92 aprobadas, 0 fallidas** | Vitest 4.1.12 | 9 archivos. |
| `npm run build` | **Aprobado** | Next.js 15.5.29 / React 19 | Build de producción standalone completado. |
| `npx tsc --noEmit` | **Aprobado (exit 0)** | TypeScript | Sin salida de errores. |
| `compileall` / OpenAPI | **Aprobado** | Python 3.12.13 | Sin errores; 33 paths. |
| `docker compose --env-file .env.example config --quiet` | **Aprobado** | Compose local | Configuración principal válida. |
| Compose de integración con seis secretos temporales no productivos | **Aprobado** | Compose local | Interpolación/YAML válidos; no se iniciaron los servicios. |
| Sintaxis Bash de scripts de inicialización/operación | **Aprobado** | Bash disponible en Windows | `bash -n` para ClickHouse init y grant PostgreSQL. No ejecuta los comandos SQL. |
| Docker Engine | **No disponible** | Docker Desktop/Windows | `docker info` falló: no existe `dockerDesktopLinuxEngine` pipe. No se construyeron imágenes ni se ejecutaron contenedores, healthchecks, grants efectivos o backup/restore. |

Resultado de etapa: **CORREGIDO CON PRUEBAS PENDIENTES**. Las correcciones están implementadas localmente; no considerar permisos efectivos ni salud de contenedores aprobados hasta ejecutar la suite de integración contra servicios desechables.

## D6.5 — auditoría local de preparación

Fecha de ejecución: 2026-12-03, Windows, sin acceso a servicios de producción.

| Validación | Resultado | Observaciones |
|---|---|---|
| Suite backend `APP_ENV=test; python -m unittest discover -s tests` | **142 aprobadas, 1 omitida** | Incluye tests de credenciales, Compose sin secretos en healthcheck, API no-root y exclusiones Docker web. La omisión necesita PostgreSQL/ClickHouse de integración aislados. |
| Suite frontend `npm test -- --run` | **92 aprobadas** | 9 archivos, Vitest/React Testing Library. |
| `npm run build` | **Aprobado** | Next.js 15.5.29; build local de la aplicación. |
| `npx tsc --noEmit` | **Aprobado** | Sin errores TypeScript. |
| `python -m compileall -q apps/api/app apps/api/migrations tests` | **Aprobado** | API, migraciones y tests. |
| OpenAPI | **Aprobado, 33 paths** | Importación local de `app.main`. |
| Migraciones | **Aprobadas en SQLite temporal** | Upgrade/head y `alembic check`; no se usó PostgreSQL real. |
| Compose principal e integración `config --quiet` | **Aprobado** | Parsing local; no se inició ningún contenedor. Docker Engine no disponible. |
| `npm audit` completo | **0 vulnerabilidades conocidas** | 262 dependencias detectadas en lock (15 prod, 209 dev, 104 opcionales según metadata npm). |
| `uvx --from pip-audit pip-audit ...` | **Falla: 7 hallazgos (4 advisories únicos)** | `cryptography 46.0.7` satisface el rango de `apps/api/requirements-test.txt` y tiene advisories conocidos. No aparece en `apps/api/requirements.txt` ni se instala en la imagen API de producción. Se dejó sin cambiar el rango para evitar una actualización mayor no aprobada; debe corregirse y volver a ejecutar la suite TLS antes de release. |
| Docker image build, contenedores, healthchecks reales y red | **Pendiente/no ejecutable** | Docker Engine unavailable; `docker compose config` no prueba runtime. |
| Wazuh/Tailscale/host real, backup/restore | **No ejecutado** | Prohibido por alcance D6.5; deberá validarse con autorización futura. |

La suite completa omitió 1 prueba de integración porque requiere servicios aislados reales. No significa que PostgreSQL/ClickHouse reales hayan sido aprobados. `pip-audit` se ejecutó temporalmente vía `uvx` (sin añadirlo al proyecto); detectó advisories para la dependencia de pruebas `cryptography` descrita arriba. `npm audit` no encontró vulnerabilidades. El escaneo estático encontró sólo cadenas de credenciales sintéticas en tests `api.test.ts`; no encontró literal de secreto en código/configuración productiva. El scanner estático no reemplaza un escaneo de imagen ni revisión del host.

## D6.5.2 — correcciones y validación local

La tabla anterior es el corte de D6.5 y conserva sus resultados históricos. En D6.5.2 se corrigió `cryptography` y se repitieron las validaciones relevantes:

| Validación | Resultado | Entorno / observaciones |
|---|---|---|
| Suite backend completa | **154 aprobadas, 1 omitida (155 casos)** | Python 3.12.13 limpio `.venv-d652`; test de integración DB omitido por no haber Docker Engine. Starlette imprime aviso deprecado de `httpx` en TestClient, no falla. |
| Agente HTTP 413/Outbox | **Incluido en suite; aprobado** | Mocks: división 4→2+2 y ACK FIFO, evento individual persistido como bloqueado, no repetición tras reconstrucción, upgrade aditivo de SQLite anterior. |
| TLS Wazuh Indexer D4 | **19 aprobadas** | CA/SAN válido, hostname incorrecto, CA no confiable, errores, timeout y consultas sólo lectura; servidor TLS local/mocks, no Wazuh real. |
| API TLS real/runner | **6 aprobadas** | Uvicorn local con CA temporal y SAN acepta CA+hostname válidos, rechaza hostname distinto y CA errónea; también prueba fallo cerrado de configuración. No se construyó/ejecutó contenedor. |
| Frontend `npm test -- --run` | **92 aprobadas** | 9 archivos; Vitest/React Testing Library. |
| `npx tsc --noEmit` / `npm run build` | **Aprobados** | Next.js 15.5.29 standalone; build local pasó tras activar `output: standalone`. |
| `npm audit --audit-level=low` | **0 vulnerabilidades** | `package-lock.json` conservado. |
| `pip-audit` API, test y agente locks | **0 vulnerabilidades conocidas en cada lock** | Locks con hash generados por uv; tests usan `cryptography==50.0.0`. No se ocultaron advisories. |
| `compileall`, import/OpenAPI | **Aprobados; 33 paths** | Python 3.12.13; `app.main` importó en `APP_ENV=test`. |
| Migraciones | **Aprobadas en SQLite temporal** | La suite informa `No new upgrade operations detected`; no se usó PostgreSQL real. |
| Compose principal/integración | **`config --quiet` aprobado** | Puertos publicados comprobados: web 3000, API 8443, PostgreSQL 5433, ClickHouse 8124 y Prometheus 9090, todos host `127.0.0.1`; 9200/19200/55000 no publicados. |
| Build/run de imágenes, healthchecks runtime, DB integración y backup/restore | **No ejecutado** | Docker CLI existe, pero Docker Engine no responde. No declarar imágenes/servicios/restores probados. |
| Ubuntu, Azure, Wazuh, Tailscale Serve/ACL, relay | **No ejecutado** | No hubo conexiones, cambios en producción o pruebas de infraestructura real. |

### Lockfiles Python

Regeneración local (uv se usa como herramienta de desarrollo, no runtime):

```powershell
uv pip compile apps/api/requirements.txt --python-version 3.12 --generate-hashes -o apps/api/requirements.lock
uv pip compile apps/api/requirements-test.txt --python-version 3.12 --generate-hashes -o apps/api/requirements-test.lock
uv pip compile agents/sentinel-agent/requirements.txt --python-version 3.12 --generate-hashes -o agents/sentinel-agent/requirements.lock
```

El Dockerfile API instala sólo `requirements.lock` con `--require-hashes`; los tests instalan `requirements-test.lock`, que incluye la dependencia del agente. La omisión de integración y la imposibilidad de build/backup/restore por falta de Docker mantienen el estado global **BLOQUEADO**.

## Configuración para pruebas locales

La configuración predeterminada de la API es `production` y ahora falla al importar si faltan credenciales obligatorias. Para ejecutar las pruebas aisladas, establece explícitamente `APP_ENV=test` antes de iniciar Python. En PowerShell:

```powershell
$env:APP_ENV = "test"
python -m unittest discover -s tests -v
```

La suite prueba `Settings` con `_env_file=None` para aislar variables; una prueba de subprocess elimina las variables PostgreSQL/ClickHouse y confirma que importar la configuración de producción falla con un mensaje sin secretos. Las pruebas de integración siguen usando las variables `SENTINEL_TEST_*` y los servicios desechables descritos abajo.

## Suite local

Instala dependencias de API y test y ejecuta desde la raíz:

```bash
python -m pip install -r apps/api/requirements-test.txt
python -m unittest discover -s tests -v
```

Las pruebas unitarias usan `unittest`, `httpx`, TestClient, mocks y SQLite/archivos temporales. Cubren agente, autenticación, límites de API, healthchecks, comandos de migración, equivalencia de metadatos y protección contra downgrade destructivo. No requieren PostgreSQL/ClickHouse activos.

La suite `tests/test_wazuh_integration.py` utiliza `httpx.MockTransport` y SQLite temporal. Comprueba autenticación, renovación anticipada y tras 401, errores HTTP, timeout, respuestas incompletas, rechazo de TLS desactivado, paginación, lista vacía, estado desconectado, filtro de inventario, estado/última sincronización y capacidad de vulnerabilidades no disponible. No realiza solicitudes a la red ni requiere Wazuh en Windows.

La suite `tests/test_wazuh_indexer.py` reexporta pruebas ubicadas en `apps/api/app/integrations/wazuh/indexer/tests`. Usa MockTransport y verifica Basic Auth, TLS/CA, errores HTTP, conexión/timeout, índice ausente, filtros, orden, PIT + `search_after`, eventos vacíos/incompletos/repetidos y normalización. No consulta el Indexer real.

### D6.5.1 — validación de credenciales productivas

`tests/test_production_configuration.py` cubre variables PostgreSQL y ClickHouse ausentes, vacías, de espacios, marcadores y valores débiles; credenciales válidas; construcción/consistencia de `DATABASE_URL`; entornos de desarrollo/prueba; entorno predeterminado productivo; y fallo de importación directa con variables productivas ausentes. La prueba de subprocess confirma que el error no devuelve un valor de secreto. Ejecuta con `APP_ENV=test` según la sección de configuración local.

Resultados D6.5.1 (Windows local, 2026-12-03): `python -m unittest discover -s tests` con `APP_ENV=test` — **139 aprobadas, 1 omitida**; `npm test -- --run` — **92 aprobadas**; `npm run build` — aprobado (Next.js 15.5.29); `npx tsc --noEmit` — aprobado; `python -m compileall -q apps/api/app apps/api/migrations tests` — aprobado; importación/OpenAPI — **33 rutas**; `docker compose --env-file .env.example config --quiet` — aprobado con Docker Compose v5.6.0. La prueba omitida requiere servicios de integración PostgreSQL/ClickHouse aislados. Docker no se inició, y no hubo conexiones a servicios reales ni cambios de producción.

## Pruebas de integración aisladas

`docker-compose.integration.yml` define PostgreSQL y ClickHouse desechables: bases `sentinel_test`, almacenes `tmpfs`, red privada del proyecto y puertos sólo en loopback (`55432`, `18124`). La suite verifica que el URL y el host sean loopback y que las bases tengan exactamente el nombre `sentinel_test`; no apunta a nombres de bases de producción.

En PowerShell, genera secretos de prueba independientes y arranca sólo el proyecto aislado:

```powershell
$env:SENTINEL_IT_POSTGRES_BOOTSTRAP_PASSWORD = (openssl rand -hex 32)
$env:SENTINEL_IT_POSTGRES_PASSWORD = (openssl rand -hex 32) # runtime
$env:SENTINEL_IT_POSTGRES_MIGRATOR_PASSWORD = (openssl rand -hex 32)
$env:SENTINEL_IT_CLICKHOUSE_BOOTSTRAP_PASSWORD = (openssl rand -hex 32)
$env:SENTINEL_IT_CLICKHOUSE_PASSWORD = (openssl rand -hex 32) # runtime
$env:SENTINEL_IT_CLICKHOUSE_MIGRATOR_PASSWORD = (openssl rand -hex 32)
$env:SENTINEL_RUN_INTEGRATION = "1"
$env:SENTINEL_TEST_BOOTSTRAP_DATABASE_URL = "postgresql+psycopg://sentinel_it_bootstrap:$($env:SENTINEL_IT_POSTGRES_BOOTSTRAP_PASSWORD)@127.0.0.1:55432/sentinel_test"
$env:SENTINEL_TEST_DATABASE_URL = "postgresql+psycopg://sentinel_it:$($env:SENTINEL_IT_POSTGRES_PASSWORD)@127.0.0.1:55432/sentinel_test"
$env:SENTINEL_TEST_MIGRATOR_DATABASE_URL = "postgresql+psycopg://sentinel_it_migrator:$($env:SENTINEL_IT_POSTGRES_MIGRATOR_PASSWORD)@127.0.0.1:55432/sentinel_test"
$env:SENTINEL_TEST_CLICKHOUSE_HOST = "127.0.0.1"
$env:SENTINEL_TEST_CLICKHOUSE_PORT = "18124"
$env:SENTINEL_TEST_CLICKHOUSE_USER = "sentinel_it"
$env:SENTINEL_TEST_CLICKHOUSE_PASSWORD = $env:SENTINEL_IT_CLICKHOUSE_PASSWORD
$env:SENTINEL_TEST_CLICKHOUSE_MIGRATOR_USER = "sentinel_it_migrator"
$env:SENTINEL_TEST_CLICKHOUSE_MIGRATOR_PASSWORD = $env:SENTINEL_IT_CLICKHOUSE_MIGRATOR_PASSWORD
$env:SENTINEL_TEST_CLICKHOUSE_DATABASE = "sentinel_test"
docker compose -f docker-compose.integration.yml -p sentinel-integration up -d --wait
python -m unittest discover -s tests -p test_operational_integration.py -v
docker compose -f docker-compose.integration.yml -p sentinel-integration down
```

La suite aplica Alembic sólo a esa base, revisa autogenerate, inserta/consulta filas PostgreSQL, consulta ClickHouse e ingiere un evento por FastAPI con autenticación/revocación real. `tmpfs` se elimina al detener/eliminar el proyecto; no agregues un `.env` productivo a estos comandos.

Si Docker no está disponible, el módulo de integración se marca como omitido por falta de `SENTINEL_RUN_INTEGRATION`. Eso **no** cuenta como una prueba real de PostgreSQL/ClickHouse.

## Migraciones y configuración

```bash
python -m alembic -c apps/api/alembic.ini heads
python -m alembic -c apps/api/alembic.ini history --verbose
python -m alembic -c apps/api/alembic.ini upgrade head --sql
```

`upgrade --sql` sólo genera SQL offline; no aplica cambios. La suite también aplica la revisión en SQLite temporal y ejecuta `alembic check` comparando modelos y esquema. Esto valida el script/configuración, pero no reemplaza el upgrade en PostgreSQL aislado.

## Límites de API y agente

En `.env`: `MAX_BATCH_SIZE` (1,000 por defecto, máximo 10,000), `MAX_REQUEST_BODY_BYTES` (8 MiB, rango 1 KiB–64 MiB) y `MAX_EVENT_PAYLOAD_BYTES` (1 MiB, máximo 64 MiB y no mayor que el cuerpo). Los excesos responden HTTP 413.

Para Wazuh, define `WAZUH_API_URL`, `WAZUH_API_USERNAME`, `WAZUH_API_PASSWORD`, y opcionalmente `WAZUH_API_CA_BUNDLE` y `WAZUH_API_TIMEOUT_SECONDS`; detalles y ejemplo en `docs/SECURITY.md`. Las pruebas usan mocks: no prueban conectividad ni validez de certificado del host real.

En agente: `interval_seconds` 1–3,600; `batch_size` entre 1 y `max_batch_size`; `max_batches_per_cycle` de 1 a 100 (10 por defecto); `max_outbox_bytes` 64 KiB–4 GiB, con 256 MiB por defecto. Cada ciclo recolecta primero y después puede enviar hasta `batch_size × max_batches_per_cycle` eventos, siempre en lotes confirmados por ACK. Al llenarse, el agente conserva la cola/cursor y aún intenta enviar eventos confirmables. Este límite no impide crecimiento si la API no está disponible o la entrada supera sostenidamente el ritmo de envío.

HTTP sólo se permite para loopback con `allow_insecure_localhost: true`; TLS remoto verifica certificados y rechaza redirecciones.

## ETAPA D5 — consultas y autenticación humana

Pruebas unitarias/mocks:

```powershell
$env:PYTHONDONTWRITEBYTECODE = "1"
python -m unittest tests.test_d5_event_queries tests.test_d5_human_auth -v
python -m unittest discover -s tests -v
```

`test_d5_event_queries.py` cubre rangos UTC, parámetros SQL, filtros, cursor keyset, resumen/deduplicación lógica, severidad vacía y conocida, timeline y desglose por servidor con `unknown`, comparación temporal, orden de reglas por severidad, top reglas/red, errores ClickHouse y campos opcionales. La huella de cursor no es una firma: las pruebas validan estructura y enlace a filtros, no resistencia criptográfica a manipulación. `test_d5_human_auth.py` usa SQLite temporal/TestClient sobre HTTPS simulado: hash Argon2id, login válido/inválido, rate limit y auditoría, expiración, usuario inactivo, logout y revocación individual, provisioning/RBAC/último admin, bootstrap único, acceso anónimo y separación de credenciales de agentes. D5 no usa una base ClickHouse simulada que pueda validar gramática real: el servicio se cubre con mocks y el test de integración ClickHouse requiere Compose activo.

La migración `20261202_0004` es aditiva. La suite temporal ejecuta el chain Alembic completo y revisa metadata sin drift; `alembic heads`/`upgrade head --sql` valida generación PostgreSQL offline. No se aplicó la revisión a ninguna base externa. Para probar consultas ClickHouse reales se requiere el servicio aislado descrito arriba; Docker Engine no estaba disponible en esta ejecución.

Resultados D5 en este checkout:

| Prueba | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| D5 consultas `python -m unittest tests.test_d5_event_queries -v` | **9 aprobadas** | Python local, mocks | ClickHouse no contactado. |
| D5 auth/RBAC `python -m unittest tests.test_d5_human_auth -v` | **7 aprobadas** | Python local, SQLite temporal y TestClient HTTPS | Incluye revocación de sesión individual. |
| Suite completa `python -m unittest discover -s tests -v` | **109 aprobadas, 1 omitida (110 casos)** | Python local | Una omitida requiere servicios Docker/PostgreSQL/ClickHouse aislados. Frente a la base D4.1 de 93 aprobadas + 1 omitida, hay 16 casos aprobados adicionales; las suites D5 suman 16 pruebas. |
| `compileall` | **Aprobado** | Python local | API, migraciones y pruebas. Los `.pyc` generados se eliminaron después. |
| Import de FastAPI/OpenAPI | **Aprobado** | Python local | Importó `app.main`; encontró siete rutas D5 y todas son GET. |
| Alembic `heads` y `upgrade head --sql` | **Aprobado** | PostgreSQL dialect offline | Head única `20261202_0004`; SQL de migración generado, no ejecutado en una DB real. La suite también informa `No new upgrade operations detected`. |
| Compose principal/integración `config --quiet` | **Aprobado** | Docker Compose CLI con placeholders efímeros | Ambos archivos resolvieron sin crear `.env`; no se inició ningún servicio. `docker info` no pudo conectar con Docker Engine (`dockerDesktopLinuxEngine` ausente). |
| ClickHouse/PostgreSQL reales, consulta e ingestión FastAPI integrada | **Pendiente** | Requiere Docker Engine | No se declaran aprobadas conexiones, sintaxis de consultas en servidor ni migración PostgreSQL real. |
| Wazuh real / despliegue Ubuntu | **No ejecutado** | Ninguno | Respetadas las restricciones de D5; no se contactó producción. |
| Revisión de secretos | **Sin hallazgos obvios en archivos de auth/docs revisados** | Revisión local | No es un escáner dedicado; credenciales de prueba aparecen sólo en fixtures unitarios. |
| Git status/diff | **No disponible** | Checkout local | Este checkout no contiene `.git`; no se inicializó. |

## D5.1 — correcciones de estadísticas

| Validación | Resultado | Observaciones |
|---|---:|---|
| `python -m unittest tests.test_d5_event_queries -v` | **11 aprobadas** | Severidad vacía → `unknown`, severidad conocida, `uniqExact` en total/grupos, timeline y desglose por servidor. |
| `python -m unittest discover -s tests -v` | **111 aprobadas, 1 omitida (112 casos)** | La omitida requiere servicios PostgreSQL/ClickHouse aislados. Las pruebas existentes de D1, D2, D3 y D4 también pasan. |
| `python -m compileall -q apps/api/app apps/api/migrations tests` | **Aprobado** | Compilación local. |
| Import + OpenAPI | **Aprobado** | 7 rutas de eventos, todas GET; importó `app.main`. |
| Alembic | **Aprobado** | Head `20261202_0004`; chain temporal/autogenerate en suite y SQL PostgreSQL offline generado. D5.1 no añade migración. |
| `docker compose config --quiet` y Compose de integración | **Aprobado** | Variables efímeras; se validó configuración, no se iniciaron servicios. |
| Integración real PostgreSQL/ClickHouse | **Pendiente** | Docker Engine no está disponible; sin validación de SQL en servidor o rendimiento real. |
| Wazuh real / producción | **No ejecutado** | No se conectó ni se modificó producción. |

## Resultados de esta etapa

| Prueba | Resultado | Entorno utilizado | Observaciones |
|---|---|---|---|
| Suite completa ETAPA C `python -m unittest discover -s tests -v` | **37 aprobadas, 1 omitida** | Python local | Resultado histórico anterior a D1; la omisión requiere servicios aislados activos. |
| Migración inicial, consulta de versión, `alembic check`, downgrade protegido | **Aprobado** | SQLite temporal | Creó tablas/índices, comparó modelos sin drift, mostró `20261202_0001`; downgrade falló de forma segura y conservó tablas. No valida PostgreSQL. |
| `alembic heads`, `history --verbose`, `upgrade head --sql` | **Aprobado** | Configuración Alembic local, dialecto PostgreSQL offline | Hay una sola revisión head; generó DDL para las tres tablas y no mostró `DROP`. No ejecutó DDL contra base de datos. |
| `docker compose config` principal e integración | **Aprobado** | Docker Compose, sin daemon | Ambas configuraciones pasan; puertos centrales `5433/8124/9090/8000` y de prueba `55432/18124` están ligados a `127.0.0.1`. |
| Suite de integración PostgreSQL/ClickHouse/FastAPI | **No ejecutada** | Docker Compose aislado | Docker CLI disponible, pero Docker Engine no responde: falta el pipe `dockerDesktopLinuxEngine`. No se declaran aprobadas conexiones, inserts o migraciones PostgreSQL/ClickHouse reales. |
| Healthcheck con dependencias reales activas | **Pendiente** | Requiere PostgreSQL y ClickHouse de integración | Liveness/readiness y sus respuestas 200/503 se probaron con mocks; las funciones de probe tienen pruebas unitarias. No hay comprobación de red real. |
| `compileall` e importación de API | **Aprobado** | Python local | Compiló `apps/api/app`, migraciones y suite; `import app.main` pasó sin conectar servicios. |

## Resultados de ETAPA D1

| Prueba | Resultado | Entorno utilizado | Observaciones |
|---|---|---|---|
| Pruebas Wazuh `test_wazuh_integration.py` | **9 aprobadas** | Python local, MockTransport y SQLite | Cubre JWT, expiración, refresh por 401, credenciales rechazadas, HTTP, timeout, paginación, respuestas parciales, agentes vacíos/desconectados y TLS. |
| Suite completa tras D1 `python -m unittest discover -s tests -v` | **46 aprobadas, 1 omitida** | Python local | 47 casos ejecutados; la omisión es la integración PostgreSQL/ClickHouse que requiere Docker Engine activo. |
| Migración `20261202_0002` offline | **Aprobado** | Alembic, dialecto PostgreSQL offline | Agrega únicamente tabla de estado; no se aplicó a base alguna. |
| Wazuh real 4.14.10 | **No ejecutada** | Ninguno | Se evitó conectar con el host Tailscale/producción. |

## Resultados de ETAPA D2

| Prueba | Resultado | Entorno utilizado | Observaciones |
|---|---|---|---|
| Pruebas de Wazuh Indexer | **15 aprobadas** | Python local, HTTPX MockTransport | Basic Auth, TLS/CA, cierre de PIT, fallos de conexión, timeout, HTTP, índice ausente, PIT expirado, filtros, paginación, normalización e IDs repetidos. Sin tráfico real. |
| Suite completa tras D2 | **61 aprobadas, 1 omitida** | Python local | Resultado histórico actualizado tras añadir pruebas D2 de cleanup/PIT expiry; la omitida requiere integración PostgreSQL/ClickHouse. |
| `compileall` | **Aprobado** | Python local | API, migraciones y pruebas. |
| `docker compose config --quiet` | **Aprobado** | Docker Compose, sin levantar contenedores | Se usó `.env.example` como `.env` temporal y se retiró al terminar. Puertos publicados: loopback `5433`, `8124`, `9090`, `8000`; no se publica `9200`. |
| Conexión con Wazuh Indexer real | **No ejecutada** | Ninguno | Se usaron mocks; no se intentó acceder al host Ubuntu/Tailscale ni se validaron credenciales, CA o mappings de destino. |

Los resultados definitivos de etapa también se registran en `docs/PROJECT_AUDIT.md`.

## ETAPA D4 — conectividad preparada, sin despliegue

Las nuevas pruebas estáticas validan pertenencia exclusiva de API a la red relay, valores IPAM configurables, alineación URL/SAN/alias, CA montada RO, separación de entorno por servicio, ausencia de puertos de Indexer publicados y restricciones de la plantilla systemd/socat. La prueba TLS local genera certificados efímeros: verifica que el cliente rechaza una cadena no confiable y acepta el certificado cuando la CA correcta está configurada. No contacta Wazuh ni usa certificados reales.

| Prueba | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Suite completa al cerrar D4 | **90 aprobadas, 1 omitida** (91 descubiertas) | Python local, mocks, SQLite temporal y TLS loopback | Resultado histórico antes de D4.1. |
| TLS loopback D4 | **Aprobado** | Servidor HTTPS loopback, certificado efímero | El test inicial cubría CA no confiable y CA configurada; la prueba SAN DNS ampliada se reporta en D4.1 debajo. |
| `python -m compileall -q apps\api\app apps\api\migrations agents\sentinel-agent tests` | **Aprobado** | Python local | Sin errores de sintaxis. |
| Suite Alembic/migraciones (incluida en suite completa) | **Aprobado** | SQLite temporal | Migraciones hasta `20261202_0003`, tabla versionada, `alembic check` sin cambios pendientes; no se usó PostgreSQL real. |
| `docker compose --env-file .env.example config --quiet` | **Aprobado** | Docker Compose CLI, sin daemon | Validación de modelo Compose; no inició contenedores. |
| Compose de integración con dos passwords de prueba efímeros en entorno de proceso | **Aprobado** | Docker Compose CLI, sin daemon | Configuración resuelta; los valores sólo fueron marcadores de prueba y no se guardaron en archivos. |
| `docker info` / Docker Engine | **No ejecutable** | Windows Docker Desktop | Falta `dockerDesktopLinuxEngine`; no se levantaron redes/contenedores ni se validó el relay desde un contenedor. |
| Conectividad/TLS a Wazuh real, relay en Ubuntu, reglas firewall | **No ejecutada** | Ninguno | Intencional: D4 no conecta a producción ni modifica Ubuntu, Wazuh, certificados, firewall o Tailscale. |
| `git diff` | **No disponible** | Checkout local | La carpeta no contiene `.git`; revisados manualmente archivos modificados, pero no puede generarse diff de Git. |

Una invocación inicial de la configuración Compose de integración sin variables de contraseña falló de forma esperada por las validaciones `:?` de Compose; se repitió con credenciales efímeras en variables del proceso y pasó. No se afirma validación funcional de red ni de integración de servicio.

## D4.1 — seguridad TLS y empaquetado

| Prueba | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| TLS SAN DNS, CA confiable, hostname correcto | **Aprobado** | HTTPS loopback y certificado temporal | SAN `wazuh-indexer.sentinel.internal`; validación `CERT_REQUIRED` y hostname habilitada. |
| TLS con CA confiable y hostname incorrecto | **Rechazado como se esperaba** | HTTPS loopback, mismo certificado y CA | No se desactivó la verificación. |
| TLS con CA no confiable | **Rechazado como se esperaba** | HTTPS loopback, certificado efímero | No se realizó conexión externa. |
| Endpoint configurado (HTTPS, hostname exacto, puerto 19200, sin userinfo) | **Aprobado** | Pydantic local | Casos inválidos fallan al cargar Settings; `from_settings` también rechaza antes de crear el cliente HTTP. Error sin credenciales ni URL completa. |
| `test_d4_configuration.py` | **10 aprobadas** | Python local + PyYAML | Incluye consistencia de Compose y exclusiones de `.dockerignore`/`.gitignore`. |
| Suite completa `python -m unittest discover -s tests -q` | **93 aprobadas, 1 omitida** (94 descubiertas) | Python local, mocks, SQLite temporal y TLS loopback | La prueba omitida requiere PostgreSQL/ClickHouse aislados con Docker Engine. |
| `compileall` | **Aprobado** | Python local | Generó bytecode durante la comprobación; luego se eliminaron todos los `__pycache__` y `.pyc`. |
| Docker Compose | **Configuración aprobada; runtime no disponible** | Docker CLI en Windows | `config --quiet` pasa; Docker Engine no responde al pipe `dockerDesktopLinuxEngine`, no se inició la imagen. |
| Revisión de secretos y Git | **Sin secretos; Git no disponible** | Revisión estática local | Sin claves privadas ni secretos Wazuh no-placeholder. No existe `.git`, no fue posible generar status/diff. |

## ETAPA D3 — sincronización Wazuh a ClickHouse

`apps/api/app/integrations/wazuh/sync/tests` usa SQLite en memoria y mocks del Indexer/insert de ClickHouse. Cubre rango histórico acotado, checkpoint incremental y overlap, tardíos, PIT/search_after, expiración/reinicio, reintentos, fallos antes/después del ACK ClickHouse, reinicio del servicio, ids deterministas, documentos distintos con mismo contenido, campos opcionales, UTC, rango vacío, autenticación y fallos de paginación.

La prueba de fallo de commit simula la confirmación de ClickHouse seguida por error PostgreSQL; verifica que el watermark no avance y que una repetición entregue la misma clave lógica. Esto no reemplaza la integración real. `OperationalIntegrationTests` incluye una prueba preparada para migrar PostgreSQL, aplicar el DDL ClickHouse aditivo e insertar/leer un evento mediante sincronizador mockeado; no se ejecutó por falta del Docker Engine.

Comandos operativos (no ejecutar en este entorno si `.env` apunta a producción):

```powershell
docker compose exec api python -m app.cli wazuh-sync status
docker compose exec api python -m app.cli wazuh-sync run
docker compose exec api python -m app.cli wazuh-sync run --from 2026-12-01T00:00:00Z --to 2026-12-02T00:00:00Z
```

Resultados D3:

| Prueba | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Pruebas unitarias D3 | **17 aprobadas** | Python local, SQLite en memoria y mocks | Sin conexiones de red ni servicios reales. |
| Suite completa `python -m unittest discover -s tests -v` | **79 aprobadas, 1 omitida** | Python local | 80 pruebas descubiertas; la omitida requiere PostgreSQL/ClickHouse aislados. |
| Migración Alembic a `20261202_0003` y `alembic check` | **Aprobado** | SQLite temporal | La prueba de migraciones subió a head y comprobó que no hay cambios autogenerate pendientes. |
| `compileall` | **Aprobado** | Python local | API, migraciones y pruebas. |
| `docker compose config --quiet` y `docker compose -f docker-compose.integration.yml config --quiet` | **Aprobado** | Docker Compose, sin contenedores | `.env.example` temporal retirado y passwords desechables sólo en entorno de validación. Puertos de integración sólo loopback `55432`/`18124`; no se publica 9200. |
| ClickHouse/PostgreSQL integración D3 | **No ejecutada** | Docker Compose aislado | `docker info` no pudo conectar con Docker Desktop (`dockerDesktopLinuxEngine` no disponible); no se levantaron servicios. |
| Wazuh Indexer producción | **No ejecutada** | Ninguno | No se intentó conexión al host/Tailscale ni al relay. |

## D6.1.1 — endurecimiento y validación del dashboard

| Validación | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Frontend `npm test` | **33 aprobadas** | Vitest 4.1.12, React Testing Library, jsdom | Login renderizado y login/logout; sesión válida/expirada; viewer/admin; HTTP 401/403; datos vacíos; errores y estado degradado; rango; fixtures tipados con esquemas D5, `unknown` y `server_id=0`. |
| `npx tsc --noEmit` | **Aprobado** | TypeScript del frontend | Ejecutado después de finalizar el build de Next para evitar regeneración concurrente de `.next/types`. |
| `npm run build` | **Aprobado** | Next.js 15.5.29 / React 19 | Compilación, tipos, generación de rutas y build de producción local. |
| Suite completa `python -m unittest discover -s tests -v` | **112 aprobadas, 1 omitida** | Python local, SQLite temporal y mocks | La omisión requiere PostgreSQL/ClickHouse aislados; no se conectó a producción. `pytest` no está instalado; el runner de la suite de este repositorio es `unittest`. |
| Importación y OpenAPI | **Aprobado** | FastAPI local | 7 rutas D5 bajo `/api/v1/events`, todas GET. |
| `npm audit --audit-level=moderate` | **0 vulnerabilidades** | Dependencias web instaladas | PostCSS fijado por override a 8.5.34 y Vitest actualizado a 4.1.12; `package-lock.json` conservado. |
| Revisión de secretos | **Sin secretos de conexión incrustados** | Revisión estática frontend | No hay `NEXT_PUBLIC_*`; las referencias a password/token corresponden al flujo de sesión server-side y fixtures de prueba. |
| Linter | **No configurado** | `apps/web/package.json` | No existe script ni herramienta de lint declarada. |
| Integración real con ClickHouse/Wazuh / cambios de producción | **No ejecutada** | Ninguno | El dashboard fue probado con fixtures de los esquemas D5; no se abrió conexión a servicios reales. |

El origen de FastAPI requiere HTTPS salvo loopback HTTP en desarrollo; rechaza userinfo, query, fragmento y path. Los rangos se envían como ISO-8601 UTC y toda presentación de fecha usa `America/Mexico_City`. El dashboard separa la comprobación de sesión FastAPI del estado de consultas D5, etiqueta los 503 como indisponibilidad de ClickHouse y conserva resultados parciales junto con errores por panel. Una respuesta vacía exitosa se muestra como estado vacío normal.

## D6.2 — explorador e investigación de eventos

| Validación | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Pruebas frontend `npm test -- --run` | **65 aprobadas** | Vitest 4.1.12, React Testing Library, jsdom | Incluye D6.1 y Events: acceso con sesión, roles, parámetros D5, filtros individuales/combinados, reinicio de cursor, keyset, detalle/raw_event, `unknown`, `server_id=0`, errores de conexión/401/403/503/422, vacíos, degradación parcial (incluido detalle), copias, zona horaria CDMX y CSS responsive. |
| `npm run build` | **Aprobado** | Next.js 15.5.29 / React 19 | Compilación de producción local; ruta `/events` server-rendered. |
| `npx tsc --noEmit` | **Aprobado** | TypeScript del frontend | Ejecutado tras completar el build. |
| Suite backend `python -m unittest discover -s tests -v` | **112 aprobadas, 1 omitida** | Python local, SQLite temporal y mocks | Se conservan D1–D5.1; omisión requiere PostgreSQL/ClickHouse aislados con Docker. No se cambió backend en D6.2. |
| Linter independiente | **No configurado** | `apps/web/package.json` | No existe script de lint declarado. |
| ClickHouse/Wazuh real o despliegue | **No ejecutado** | Ninguno | Se usaron fixtures D5 y mocks; no se conectó a producción ni se modificaron servicios. |

La ruta `/events` resuelve la sesión en el servidor y consulta los endpoints de lectura existentes de D5. Los filtros se convierten a UTC al llamar FastAPI y se muestran en `America/Mexico_City`. La navegación usa el cursor keyset entregado por la API; cambiar filtros elimina el cursor. El detalle preserva `raw_event` como texto JSON, sin interpretarlo ni ejecutarlo. El estado de degradación contabiliza los resultados activos (lista, resumen y detalle si se seleccionó un evento); una respuesta vacía exitosa se presenta como vacía y no como error.

## D6.3 — infraestructura, inventario y servidores

| Validación | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Suite backend `python -m unittest discover -s tests -v` | **118 aprobadas, 1 omitida (119 ejecutadas)** | Python local, SQLite temporal y mocks | Incluye 7 pruebas nuevas de infraestructura; no se conectó a Wazuh real. La omisión requiere PostgreSQL/ClickHouse aislados. |
| Pruebas frontend `npm test -- --run` | **83 aprobadas** | Vitest 4.1.12, React Testing Library, jsdom | 7 archivos; incluye sesión, RBAC, navegación/paginación, respuestas parciales, Wazuh diferido y datos incompletos. |
| `npx tsc --noEmit` | **Aprobado** | TypeScript frontend | Sin errores de tipos. |
| `npm run build` | **Aprobado** | Next.js 15.5.29 / React 19 | Build de producción local; `/infrastructure` es server-rendered. |
| `python -m compileall -q apps/api/app apps/api/migrations tests` | **Aprobado** | Python local | API, migraciones y pruebas. |
| Importación y OpenAPI | **Aprobado** | FastAPI local | Se verificaron los 6 endpoints de infraestructura como GET; no hay métodos de escritura para este módulo. |
| Migraciones | **Sin cambios** | Revisión del código | D6.3 reutiliza tablas/modelos existentes; no agrega migraciones ni las ejecuta contra bases externas. |
| Wazuh D1 real / PostgreSQL / ClickHouse | **No ejecutado** | Ninguno | Wazuh se sustituyó por mocks. No hubo conexiones a producción ni despliegues. |
| Revisión estática de secretos frontend | **Sin secretos de conexión incrustados** | `rg` en infraestructura API/Next.js | La búsqueda encontró referencias a configuración de credenciales D1 en backend y al token de sesión usado server-side; no hay valores de credenciales embebidos. |
| Git status/diff | **No disponible** | Checkout local | El directorio de trabajo no contiene `.git`; no se inicializó. |

Las pruebas frontend y backend se ejecutaron después de los cambios finales. No se inició Docker para esta etapa. Los estados que dependen de conectividad o de datos persistidos que no existen se presentan como no disponibles/desconocidos, no como observaciones reales.

## D6.4 — administración

| Validación | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Suite backend `python -m unittest discover -s tests -v` | **128 aprobadas, 1 omitida (129 ejecutadas)** | Windows local, SQLite temporal, mocks | Incluye 9 pruebas D6.4: RBAC por rol, usuario anónimo y encabezados de agente, creación/duplicados/Argon2id, actualización y activación, último admin/self-deactivation, roles, revocación efectiva de sesiones, filtros/auditoría/ocultamiento y error DB. También se prueba auditoría de recurso en bootstrap. La omisión requiere PostgreSQL/ClickHouse aislados. |
| Pruebas frontend `npm test -- --run` | **92 aprobadas** | Vitest 4.1.12, React Testing Library, jsdom | 9 archivos; pruebas D6.4 cubren pantalla y acceso, usuarios/filtros, matriz de roles, sesiones, auditoría, error/vacío y confirmaciones. |
| `npm run build` | **Aprobado** | Next.js 15.5.29 / React 19 | `/administration` server-rendered. |
| `npx tsc --noEmit` | **Aprobado** | TypeScript frontend | Ejecutado después del build para evitar conflicto de `.next/types`. Se añadió `@types/react-dom` para el estado pending de React 19 Forms. |
| `python -m compileall -q apps/api/app apps/api/migrations tests` | **Aprobado** | Python local | Backend, migraciones y pruebas. |
| OpenAPI | **Aprobado** | FastAPI local | 7 rutas admin: GET de consultas, POST sólo para revocar sesiones; las rutas existentes de altas/cambios de usuario están en `/api/v1/auth/users`. RBAC sólo admin en administración. |
| Migración `20261203_0005` | **Aprobada en SQLite temporal** | Alembic local | `upgrade head` y `alembic check`: sin drift; cabecera `20261203_0005`. Añade campos opcionales e índices, sin migración/despliegue real. |
| Wazuh, servicios reales, Docker y producción | **No ejecutados** | Ninguno | Sin conexiones ni cambios de producción. |

La interfaz omite email, IP y user-agent porque el modelo vigente no los conserva como datos consultables. Las IP de origen siguen almacenadas como hash. No hay mecanismo seguro existente para resetear contraseñas; está documentado como pendiente, sin manipular hashes manualmente.

## D4.2 — transporte local Wazuh sobre sockets Unix

| Validación | Resultado | Entorno | Observaciones |
|---|---:|---|---|
| Pruebas focalizadas configuración, D1, D2, TLS y transporte local | **56 ejecutadas, 54 aprobadas, 2 omitidas** | Windows local, mocks/servidores TLS temporales | Los dos casos TLS extremo a extremo sobre socket Unix se omitieron porque `socket.AF_UNIX` no está disponible en este runtime Windows. Los casos TCP TLS de identidad/cadena sí se ejecutaron. |
| Suite backend `python -m unittest discover -s tests -q` | **165 ejecutadas, 164 aprobadas, 1 omitida** | Windows local, SQLite temporal y mocks | Alembic temporal llegó a `20261203_0005`; no hubo nuevas operaciones de upgrade. La omitida requiere PostgreSQL/ClickHouse aislados. |
| `docker compose --env-file .env.example config --quiet` | **Aprobado** | Compose local, validación estática | No inicia servicios, no necesita daemon y no valida permisos reales del socket/host. |
| Pruebas UDS reales en Linux/Ubuntu | **Pendiente** | No ejecutada | Debe verificar TLS/SNI/hostname a través del relay y permisos del bind mount; no se accedió al host de producción. |

### 2026-12-07 — drenaje acotado del Outbox del agente

- `tests.test_agent_jsonl`: **22 aprobadas**. Incluye recolección durante backlog, envío de múltiples lotes ACK-confirmados con límite por ciclo, cursor inode/offset, timestamp original, reintentos, ACK y HTTP 413.
- Suite backend completa: **166 ejecutadas: 163 aprobadas, 2 fallidas y 1 omitida**. Los dos fallos están en `test_d4_configuration.py` y no tocan el agente: una prueba espera publicación sólo en loopback, mientras el `docker-compose.yml` actual publica web en `192.168.1.69`; otra espera que `web` sólo use `web_api`, mientras Compose también conecta `web_ingress`. No se modificó Compose por estar fuera del alcance de este cambio.
- `compileall` de `agents/sentinel-agent/agent.py` y `tests/test_agent_jsonl.py`: aprobado.
- No se inició Compose ni se accedió a una base SQLite real.
