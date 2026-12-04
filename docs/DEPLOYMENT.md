# Despliegue y operación

## Alcance y red

Sentinel centraliza eventos; no instala ni sustituye Wazuh, Suricata, CrowdSec o Prometheus. Wazuh permanece instalado de forma nativa y fuera de Docker. Sus APIs/Indexer no se exponen a Internet.

PostgreSQL, ClickHouse, Prometheus, Next.js y FastAPI se publican sólo en loopback (`127.0.0.1`). El API usa TLS en el puerto host 8443 y está firmado por una CA configurada; Next.js conecta por HTTPS a la IP estática interna de API, cuya identidad debe aparecer como SAN IP en el certificado. Los agentes y administradores deben llegar por Tailscale Serve privado. No cambies bindings a interfaces públicas ni publiques bases de datos.

## Preparación

Requisitos: Docker Engine/Compose, almacenamiento persistente para PostgreSQL y ClickHouse, acceso privado Tailscale entre nodos, y un `.env` con secretos distintos. Desde la raíz:

```bash
install -m 600 .env.example .env
openssl rand -hex 32
openssl rand -hex 32
```

Usa identidades separadas para bootstrap, runtime y migraciones. PostgreSQL: `POSTGRES_USER`/`POSTGRES_PASSWORD` sólo inicializan el servidor; FastAPI usa `SENTINEL_DB_USER`/`SENTINEL_DB_PASSWORD`/`SENTINEL_DB_NAME`; Alembic usa `SENTINEL_MIGRATOR_USER`/`SENTINEL_MIGRATOR_PASSWORD`. ClickHouse: `CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD` son sólo bootstrap; FastAPI usa `SENTINEL_CLICKHOUSE_USER`/`SENTINEL_CLICKHOUSE_PASSWORD`; el usuario opcional migrator se reserva para DDL aprobado. La API falla cerrada si faltan sus credenciales runtime. Usa secretos aleatorios independientes, generados hexadecimales (ClickHouse acepta secretos URL-safe de 32–128 caracteres), protege `.env` como modo `0600`, no lo imprimas ni subas a Git.

La imagen multi-stage de Next.js standalone y el servicio Compose existen, y el diseño TLS de API está preparado. La topología sigue bloqueada: no se construyeron imágenes, no se verificó el certificado API con SAN IP/CA instalada, Tailscale Serve no está configurado y el relay UDS aún no se instaló ni validó en Ubuntu. Consulta [DEPLOYMENT_ARCHITECTURE.md](DEPLOYMENT_ARCHITECTURE.md), [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md) y [DEPLOYMENT_RUNBOOK.md](DEPLOYMENT_RUNBOOK.md). Ninguno confirma cambios en Ubuntu.

## Primera instalación

Antes de ejecutar migraciones, confirma que la base PostgreSQL es realmente nueva y vacía. Para una base existente creada por versiones anteriores, sigue primero [DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md#adoptar-con-seguridad-una-base-existente).

```bash
docker compose up -d postgres clickhouse prometheus
docker compose ps
docker compose build api web
# Sólo base nueva y vacía:
docker compose --profile migrations run --rm migrator alembic upgrade head
docker compose exec -T postgres sh /opt/sentinel-postgres-ops/apply_runtime_grants.sh
docker compose up -d api web
docker compose ps
```

La API sólo queda saludable cuando PostgreSQL y ClickHouse aceptan consultas sobre sus objetos operativos. Crea agentes después de verificar el esquema:

```bash
docker compose exec api python -m app.cli db-version
docker compose exec api python -m app.cli create-agent \
  --server-name azure-staging-01 --environment staging --hostname azure-staging-01
```

Guarda el token del agente de forma segura; la API sólo guarda su hash.

## Operación Wazuh D3 (manual, sin worker)

D3 no sincroniza automáticamente al arrancar el API. El Indexer debe estar configurado con HTTPS, CA y una cuenta de sólo lectura; `WAZUH_API_URL` y `WAZUH_INDEXER_URL` usan las identidades TLS originales `https://localhost:55000` y `https://127.0.0.1:9200` a través del relay de sockets Unix descrito en [ARCHITECTURE.md](ARCHITECTURE.md). La configuración D4.2 del relay es sólo preparación: el servicio no está instalado ni activado. Para desarrollo local, usa mocks; no configures la URL de producción ni ejecutes estos comandos contra un entorno real como parte de pruebas.

Antes de una ejecución autorizada, aplica la migración PostgreSQL y el DDL aditivo ClickHouse de forma explícita y revisada:

```bash
docker compose --profile migrations run --rm migrator alembic upgrade head
docker compose exec -T postgres sh /opt/sentinel-postgres-ops/apply_runtime_grants.sh
docker compose exec -it clickhouse sh -lc 'clickhouse-client --user "$SENTINEL_CLICKHOUSE_MIGRATOR_USER" --database "$CLICKHOUSE_DB" --ask-password --queries-file /opt/sentinel-clickhouse-migrations/002_wazuh_event_columns.sql'
```

El DDL ClickHouse agrega columnas con `IF NOT EXISTS`; no elimina ni recrea objetos. Verifica el esquema (`DESCRIBE TABLE security_events`) y la migración (`python -m app.cli db-version`) antes de usar la sincronización.

La ejecución es manual y una sola a la vez (PostgreSQL advisory lock). Por defecto procesa un día al inicio; después continúa desde el watermark confirmado con 300 segundos de solapamiento. Ajusta `WAZUH_SYNC_INITIAL_HISTORY_DAYS`, `WAZUH_SYNC_OVERLAP_SECONDS`, `WAZUH_SYNC_PAGE_SIZE` (máximo 500), `WAZUH_SYNC_MAX_RETRIES`, `WAZUH_SYNC_CLICKHOUSE_TIMEOUT_SECONDS` y los valores D2 de Indexer en `.env` antes de iniciar el API. Cada rango manual debe tener zona horaria y caber en `WAZUH_INDEXER_MAX_RANGE_DAYS`.

```bash
docker compose exec api python -m app.cli wazuh-sync status
docker compose exec api python -m app.cli wazuh-sync run
docker compose exec api python -m app.cli wazuh-sync run --from 2026-12-01T00:00:00Z --to 2026-12-02T00:00:00Z
```

El resultado sólo incluye contadores, rango, watermark y run ID. No se expone una ruta HTTP ni un dashboard para ejecutar este trabajo.

## Salud

```bash
curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/live
curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/ready
docker compose ps
```

`/health/live` prueba el proceso API sin consultar dependencias. `/health/ready` y el alias `/health` comprueban conexión y consulta de PostgreSQL y ClickHouse, usan timeouts y devuelven 503 con estados genéricos si falta una dependencia. No incluyen URL, contraseñas ni excepciones internas. Compose healthcheck verifica CA, SAN IP y readiness mediante HTTPS. No uses `curl -k`.

## Inicio y parada

```bash
docker compose stop
docker compose start
docker compose down
```

`down` elimina contenedores/red, pero conserva volúmenes con nombre. No uses `docker compose down -v` en un entorno con datos que deban conservarse. Confirma salud antes de reabrir acceso a agentes.

## Actualización

1. Revisa el release y las migraciones pendientes; toma y verifica backups según [RECOVERY.md](RECOVERY.md).
2. Para cambios de esquema, detén la API/ingesta o aplica el orden compatible definido por la migración. No interrumpas ingestión sin considerar la outbox local de agentes.
3. Construye la imagen nueva y aplica sólo migraciones revisadas:

   ```bash
   docker compose build api web
   docker compose --profile migrations run --rm migrator alembic upgrade head
   docker compose up -d api
   ```

4. Verifica `db-version`, healthchecks, logs sin secretos y que los agentes reanuden la entrega.
5. Si falla, conserva bases y volúmenes. Corrige hacia adelante o restaura en una instancia separada para validación; no ejecutes un downgrade que borre datos.

No se deben aplicar migraciones automáticamente durante startup de producción. Las migraciones se ejecutan como paso operativo explícito.

## Sockets Unix locales de Wazuh (Ubuntu; instalación futura autorizada)

El diseño D4.2 sustituye el relay TCP `gateway:19200` por dos sockets Unix TLS-passthrough. No instales el servicio hasta revisar certificados Sentinel, IPAM, GID y permisos conforme a [D4_PREPARATION.md](D4_PREPARATION.md).

- Manager API: `https://localhost:55000` → `/run/wazuh-relay/wazuh-api.sock` → `127.0.0.1:55000`; TLS verifica `localhost`.
- Indexer: `https://127.0.0.1:9200` → `/run/wazuh-relay/wazuh-indexer.sock` → `127.0.0.1:9200`; TLS verifica IP SAN `127.0.0.1`.
- El host relay corre con usuario/grupo dedicados. Runtime directory `0750`, socket `0660`; API recibe el GID como grupo suplementario y monta el directorio RO. No publica listener TCP ni altera la escucha Wazuh.
- Compose necesita `WAZUH_SOCKET_HOST_DIR`, `WAZUH_SOCKET_GID` y paths socket, además de IPAM interna estática para `web_api`. `.env.example` incluye sólo valores ilustrativos.
- Se conserva el montaje CA RO: copia/provisiona exclusivamente certificados públicos. Para API Manager, confía en su `server.crt` autofirmado; para Indexer, en `root-ca.pem`. No copiar claves privadas.

El resultado reportado para el Manager API es `0.0.0.0:55000` y `[::]:55000`; verifica la política actual de firewall/rutas. Esta etapa no cambia la exposición preexistente. No publicar el puerto Indexer `9200` ni crear reglas firewall nuevas.

Para retirar el relay en una futura ventana autorizada: detener/deshabilitar únicamente `sentinel-wazuh-local-relay.service`, conservar certificados/CA y datos, retirar el bind mount/GID sólo al recrear API controladamente, y comprobar que desaparecieron los sockets. No usar `docker compose down -v`, borrar volúmenes, tocar firewall ni modificar Wazuh.
