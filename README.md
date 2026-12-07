# Sentinel Security

Plataforma para centralizar, normalizar, consultar y reportar información de seguridad e infraestructura. Wazuh sigue siendo el sistema de detección; Sentinel no reemplaza Wazuh, Suricata, CrowdSec ni Prometheus.

## Componentes

- Next.js 15 / React 19, aplicación standalone y renderizado server-side.
- FastAPI con autenticación independiente de agentes y usuarios humanos, RBAC y API HTTPS.
- PostgreSQL para inventario, sesiones, auditoría y estado operativo.
- ClickHouse para eventos normalizados e históricos.
- Agente Python/systemd con outbox SQLite persistente, ACK e ingestión incremental JSONL.
- Clientes de sólo lectura Wazuh Manager API e Indexer; D3 sigue siendo una sincronización manual.

## Configuración y despliegue

El despliegue en Ubuntu **sigue bloqueado hasta cerrar los pendientes** de [DEPLOYMENT_CHECKLIST.md](docs/DEPLOYMENT_CHECKLIST.md). En particular, el build/healthcheck real en Docker, backups con restauración aislada, certificados, Tailscale Serve, ACL, rutas al Wazuh nativo y relay Indexer requieren validación en el host autorizado. No se ha conectado ni desplegado este checkout en producción. Sigue estos pasos sólo durante una ventana aprobada; no subas `.env`, claves ni credenciales reales.

### Instalación inicial en Ubuntu

Ejecuta desde la raíz del repositorio en el host Linux que operará Sentinel. Antes de continuar, confirma la versión de Docker/Compose, capacidad y espacio, redes/rutas existentes, puertos y ventana de mantenimiento. Wazuh debe permanecer nativo; no expongas PostgreSQL, ClickHouse, Prometheus, API, Indexer ni relay a interfaces públicas.

1. **Obtener el release aprobado y preparar secretos.** Usa la URL y versión/tag reales del repositorio privado. No uses una rama de desarrollo como release. Crea `.env` con permisos restringidos y sustituye todos los `REPLACE_*` por valores únicos aleatorios. Las identidades bootstrap/runtime/migrator de PostgreSQL y ClickHouse requieren secretos independientes; agrega credenciales Wazuh de sólo lectura. No imprimas el archivo ni lo pases como argumento.

   ```bash
   git clone <URL_DEL_REPOSITORIO> sentinel-security
   cd sentinel-security
   git checkout <TAG_O_COMMIT_APROBADO>
   install -m 600 .env.example .env
   sudoedit .env
   ```

   Genera cada secreto con un generador criptográfico aprobado, por ejemplo `openssl rand -hex 32`, y copia cada resultado directamente al campo correspondiente usando un editor seguro. No reutilices secretos. Deja `APP_ENV=production` y `AUTO_CREATE_SCHEMA=false`.

2. **Provisionar TLS y revisar red.** Instala los archivos autorizados en las rutas definidas en `.env`: certificado/clave API de Sentinel y CA pública. El certificado Sentinel debe incluir SAN IP `127.0.0.1` y la IP interna `SENTINEL_API_CONTAINER_IP`; no depende de SAN DNS para web→API. La clave debe poder leerla UID/GID `10001`. Antes de definir la IPAM interna `SENTINEL_WEB_API_SUBNET`, comprueba que no se solape con LAN, Docker, Tailscale o Azure. El relay UDS de Wazuh aún no está instalado. Conserva Tailscale Serve para usuarios/agentes remotos y valida su upstream TLS según [DEPLOYMENT_RUNBOOK.md](docs/DEPLOYMENT_RUNBOOK.md).

3. **Revisar el estado y respaldar las bases.** Determina si PostgreSQL y ClickHouse contienen datos. Antes de migrar o actualizar, crea backups externos y valida restauración en servicios aislados conforme a [RECOVERY.md](docs/RECOVERY.md). Para una base existente, sigue el procedimiento de baseline de [DATABASE_MIGRATIONS.md](docs/DATABASE_MIGRATIONS.md); no asumas que está vacía ni ejecutes `create_all` como actualización.

4. **Validar configuración y construir imágenes.** `config --quiet` valida sintaxis e interpolación; no valida certificados, credenciales remotas, rutas ni firewall.

   ```bash
   docker compose --env-file .env config --quiet
   docker compose build api web
   ```

5. **Iniciar sólo las dependencias y comprobar salud.** Los puertos host de base de datos, Prometheus, API y web se enlazan a loopback; comprueba el Compose efectivo antes de abrir acceso privado.

   ```bash
   docker compose up -d postgres clickhouse prometheus
   docker compose ps
   ```

   No continúes hasta que PostgreSQL y ClickHouse estén saludables y los backups estén verificados. No uses `docker compose down -v`.

6. **Consultar versión y aplicar migraciones explícitamente.** Primero inspecciona la versión actual; si hay esquema existente, compáralo con la migración y adopta baseline sólo con el procedimiento documentado. Aplica Alembic únicamente tras revisar backup, esquema y release.

   ```bash
   docker compose --profile migrations run --rm migrator alembic current
   docker compose --profile migrations run --rm migrator alembic upgrade head
   docker compose exec -T postgres sh /opt/sentinel-postgres-ops/apply_runtime_grants.sh
   docker compose run --rm api python -m app.cli db-version
   ```

   Si hay que instalar el esquema aditivo de eventos de D3, revisa y ejecuta la instrucción manual correspondiente en [DEPLOYMENT.md](docs/DEPLOYMENT.md); no es una sincronización automática.

7. **Iniciar API y frontend, y verificar HTTPS/readiness.**

   ```bash
   docker compose up -d api web
   docker compose ps
   curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/live
   curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/ready
   ```

   No uses `curl -k`. `/health/live` comprueba el proceso; `/health/ready` además consulta PostgreSQL y ClickHouse. Revisa logs redacted y confirma que no haya puertos publicados fuera de loopback.

8. **Crear el primer administrador y habilitar tráfico gradualmente.** Después de validar migraciones y readiness, crea el administrador de forma interactiva; no existe usuario/contraseña predeterminados ni registro público.

   ```bash
   docker compose exec api python -m app.cli bootstrap-admin
   ```

   Configura o valida Tailscale Serve en el host y sus ACL conforme al runbook. Prueba login/RBAC, recuperación, ingestión y ACK del agente y certificados desde dispositivos autorizados. Habilita agentes gradualmente. La sincronización D3 con Wazuh Indexer es manual y sólo debe ejecutarse tras validar la conexión de lectura aprobada.

Los pasos de actualización, parada, rollback, relay, backup y recuperación están en [DEPLOYMENT.md](docs/DEPLOYMENT.md), [DEPLOYMENT_RUNBOOK.md](docs/DEPLOYMENT_RUNBOOK.md), [DATABASE_MIGRATIONS.md](docs/DATABASE_MIGRATIONS.md) y [RECOVERY.md](docs/RECOVERY.md). El estado de pruebas y bloqueos está en [TESTING.md](docs/TESTING.md).

## Agente Linux

Instala Python 3.11+, crea usuario dedicado, e instala dependencias verificadas:

```bash
python -m pip install --require-hashes -r agents/sentinel-agent/requirements.lock
```

Usa `systemd/sentinel-agent.service` y `/etc/sentinel-agent/config.json` con propietario dedicado y permisos `0600`. Configura URL HTTPS privada proporcionada por Tailscale Serve, token único del agente, rutas JSONL absolutas, `state_db` absoluto y `batch_size` acorde con `MAX_BATCH_SIZE`. `max_batches_per_cycle` limita cuántos lotes confirmados se envían en cada ciclo (10 por defecto, de 1 a 100); el agente recolecta primero y luego procesa hasta ese límite, por lo que el envío acelerado no impide la siguiente recolección.

El agente conserva en SQLite los eventos sin ACK. Ante HTTP 413 reduce el tamaño de lote; si un evento individual sigue siendo rechazado, lo conserva marcado y pausa FIFO hasta corregir límites y seguir [RECOVERY.md](docs/RECOVERY.md). No borres la cola ni saltes registros para recuperar.

## Desarrollo y pruebas

Desde un entorno virtual limpio Python 3.12, en PowerShell:

```bash
python -m pip install --require-hashes -r apps/api/requirements-test.lock
$env:APP_ENV="test"
python -m unittest discover -s tests -v
```

En Bash, usa `export APP_ENV=test` antes de ejecutar la suite.

Para frontend, desde `apps/web`:

```bash
npm ci
npm test -- --run
npx tsc --noEmit
npm run build
```

Los resultados de D6.5.2, auditorías de paquetes y pruebas que requieren Docker están en [TESTING.md](docs/TESTING.md). Las pruebas locales no conectan con producción. Configuración de seguridad en [SECURITY.md](docs/SECURITY.md).
