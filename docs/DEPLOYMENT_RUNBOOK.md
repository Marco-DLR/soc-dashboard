# Runbook futuro de despliegue y operación

**Preparación para una ventana futura aprobada. No ejecutar estos pasos durante D6.5.2.** No usar `docker compose down -v`, no borrar volúmenes y no aplicar migraciones sin backup validado.

## Identidades de base (D6.5.2.1)

Define credenciales distintas para cada identidad listada en `.env.example`. Bootstrap PostgreSQL/ClickHouse permanece sólo en el servicio de base. runtime se entrega a API. Migrator PostgreSQL se invoca como tarea manual con `docker compose --profile migrations run --rm migrator alembic upgrade head`; el proceso API no recibe sus variables. ClickHouse migrator sólo se usa en operaciones DDL aprobadas y nunca se suministra a API. Los scripts de init son automáticos sólo con volúmenes nuevos. Para datos existentes, no recrear volúmenes: backup, inspección de estado actual, reconciliación aditiva de roles/grants con bootstrap por un operador autorizado, prueba de permisos en copia aislada y cambio controlado de credenciales.

## 1. Requisitos previos del host

1. Cerrar los bloqueos de [DEPLOYMENT_CHECKLIST.md](DEPLOYMENT_CHECKLIST.md).
2. Revisar rutas IPv4, redes Docker, Tailscale, listeners, capacidad, disco y firewall en modo sólo lectura antes de escoger relay IPAM.
3. Confirmar Docker/Compose aprobados, permisos de la cuenta operativa y ventana de mantenimiento.
4. Preservar Wazuh nativo; Indexer debe continuar enlazado a `127.0.0.1:9200`.
5. Inspeccionar el certificado Sentinel vigente. Debe validar SAN IP `127.0.0.1` para healthcheck/Tailscale Serve y el IP fijo de API en `web_api` para Next.js. Montar CA RO y clave legible por UID 10001. El estado actual del certificado no está confirmado; detenerse si SAN/cadena no coinciden.

## 2. Instalación y secretos

Desde la raíz, crear `.env` protegido y editarlo con herramienta segura:

```bash
install -m 600 .env.example .env
sudoedit .env
```

Completar credenciales únicas de PostgreSQL, ClickHouse, Wazuh API/Indexer, rutas de CA y paths host de la clave/cert API. Sustituir todo `REPLACE_*`; no imprimir `.env` ni guardar secretos en argumentos o shell history. Mantener `APP_ENV=production` y `AUTO_CREATE_SCHEMA=false`. `.env.example` es plantilla: las IPAM internas de `web_api`, host socket directory y GID son ejemplos y no configuraciones aprobadas.

La API arma PostgreSQL URL desde las variables DB. Wazuh sólo recibe identidades de lectura mínima. Certificado y clave API se montan como bind read-only; CA sólo pública. No copiar una clave privada CA al contenedor. No incluir certificados/secretos en Git o imágenes.

## 3. Validación de configuración

```bash
docker compose --env-file .env config --quiet
docker compose ps
```

Config valida sintaxis/interpolación, no existencia de rutas, TLS, credenciales remotas, firewall ni estado del host. Confirmar host binds loopback y que no se publican DB, 9200 o 19200.

## 4. Persistencia y migraciones

Determinar si PostgreSQL/ClickHouse son nuevos o contienen datos. Tomar backup externo y validar restauración aislada. Seguir [DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md); nunca asumir una base vacía ni baseline sin comparación.

En ventana aprobada, iniciar sólo dependencias:

```bash
docker compose up -d postgres clickhouse prometheus
docker compose ps
```

Aplicar Alembic explícitamente tras revisar la migración:

```bash
docker compose --profile migrations run --rm migrator alembic current
docker compose --profile migrations run --rm migrator alembic upgrade head
docker compose exec -T postgres sh /opt/sentinel-postgres-ops/apply_runtime_grants.sh
docker compose run --rm api python -m app.cli db-version
```

Los comandos son ejemplos de una ventana futura; no se ejecutaron en D6.5.2. Migraciones forward-only; el rollback del esquema no implica downgrade.

## 5. Wazuh Indexer y Manager

Los clientes conectan localmente mediante sockets Unix y TLS passthrough; ver [D4_PREPARATION.md](D4_PREPARATION.md). Manager API usa `https://localhost:55000` y certificado SAN `localhost`; Indexer usa `https://127.0.0.1:9200` y certificado IP SAN loopback. CA pública y sockets se montan RO en API. D3 sigue manual.

No instales el relay hasta crear el usuario/grupo dedicados, confirmar GID, revisar permisos y verificar certificados Sentinel/Wazuh. El relay sólo reenvía a los puertos loopback existentes; no expone TCP. Manager API tiene listener wildcard según la inspección reportada; confirma el control de acceso host existente sin cambiarlo como parte de este runbook.

## 6. Inicio y comprobación de API/web

El servicio FastAPI presenta sólo HTTPS en contenedor 8443 y publica `127.0.0.1:${SENTINEL_API_HOST_PORT}` (8443 por defecto). Readiness verifica TLS (CA + SAN IP) y consulta PostgreSQL/ClickHouse. El web runtime standalone publica `127.0.0.1:${SENTINEL_WEB_HOST_PORT}` (3000 por defecto), ejecuta como no-root y llama API sobre `web_api` con HTTPS y CA verificada.

Para prueba local desde el host:

```bash
curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/live
curl --fail --cacert ./secrets/api/ca.pem https://127.0.0.1:8443/health/ready
docker compose ps
```

No uses `curl -k`. Crear admin inicial interactivamente sólo después de migrar y validar:

```bash
docker compose exec api python -m app.cli bootstrap-admin
```

### Tailscale Serve en el host

Serve aún no está configurado. En una fase autorizada, el diseño previsto enruta dashboard hacia `http://127.0.0.1:3000` y las rutas de agente `/api/v1/agents/*` hacia `https://127.0.0.1:8443`. El API upstream debe validar la CA y el SAN IP `127.0.0.1`; no usar un modo upstream inseguro. Seleccionar la sintaxis compatible con la versión instalada, revisar `tailscale serve status`, probar el handshake con CA y comprobar ACL para administradores/agentes. No instalar Tailscale en contenedores. El nombre Tailnet servido debe ser confirmado en host; no asumir que el DNS informado del Wazuh Manager también es el endpoint de Sentinel.

## 7. Prueba gradual

1. Probar login/RBAC, cookie HttpOnly, Origin y consulta D5 desde cliente autorizado.
2. Validar TLS del API desde Next, healthcheck y upstream Tailscale Serve; verificar CA/SAN sin omitir validación.
3. Registrar agente por procedimiento autorizado, con token individual y config/SQLite mode `0600`; confirmar ACK/outbox.
4. Probar Wazuh API e Indexer read-only en staging aprobado antes de cualquier consulta real.
5. Revisar readiness, auditoría, logs redacted, disco, backup, certificados y agentes. Habilitar de forma gradual.

## 8. Actualización

1. Revisar release, locks, Dockerfiles, SBOM, vulnerabilidades y migraciones.
2. Tomar backups externos, verificar checksums y restaurar en servicios nuevos.
3. Construir imágenes de digest aprobado; aplicar migraciones explícitas compatibles.
4. Confirmar `db-version`, healthchecks TLS/DB, login y recuperación de outbox.
5. Mantener versión previa y volúmenes intactos hasta finalizar observación.

## 9. Rollback y recuperación

- Antes de migrar: volver a imágenes previas fijadas; conservar volúmenes y secretos.
- Después de migrar: no ejecutar downgrade. Corregir hacia adelante o restaurar backups en servicios nuevos, verificar y planear cutover aparte.
- Relay/TLS: seguir [D4_PREPARATION.md](D4_PREPARATION.md); si falla, detener únicamente la unidad Sentinel y conservar sockets/certificados hasta confirmar el estado. No retirar listeners ni reglas de red, no tocar Wazuh/Indexer y no borrar certificados.
- PostgreSQL/ClickHouse: seguir [RECOVERY.md](RECOVERY.md); no sobrescribir el origen.
- Agente: no borrar `state_db`; eventos sin ACK y filas bloqueadas por 413 se conservan. Seguir el procedimiento de recuperación de outbox antes de reintentar.
- Nunca usar `docker compose down -v`, borrar volúmenes o quitar reglas globales del firewall como rollback.

Registrar operador, hora UTC, release, imágenes, backups, healthchecks, cambios de tráfico, evidencia TLS y decisión de rollback.
