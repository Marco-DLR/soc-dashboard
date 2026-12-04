# Checklist previo a validación de infraestructura y despliegue

D6.5.2 prepara artefactos locales, pero no despliega ni valida el servidor Ubuntu. No habilitar tráfico hasta resolver los puntos pendientes.

## Preparación local D6.5.2

- [x] Dockerfile multi-stage standalone de Next.js, usuario no-root, healthcheck y contexto limpio.
- [x] Servicio web agregado a Compose, publicado sólo en loopback del host.
- [x] Next.js → FastAPI por HTTPS dentro de `web_api`, con IP estática/SAN IP y CA explícitos.
- [x] API en HTTPS, puerto host loopback 8443, TLS validado también por healthcheck.
- [x] Redes API/datos internas; web_api usa IPAM interna estática y Wazuh utiliza sockets Unix montados en API.
- [x] Prometheus local/test/producción sin targets externos inventados.
- [x] `cryptography==50.0.0` fijado en tests; locks Python con hashes separados para API, pruebas y agente.
- [x] El agente reduce lotes tras HTTP 413; evento individual irrecuperable se conserva y bloquea FIFO en SQLite.
- [x] Rotación de logs, restart policies, persistencia, API UID/GID 10001 y mounts certificados RO.
- [x] Compose, pruebas backend/frontend, TLS, auditorías de paquetes y configuraciones validadas según `docs/TESTING.md`.
- [ ] Docker Engine: build e inicio real de imágenes/healthchecks pendientes; no disponible en este entorno.
- [ ] PostgreSQL y ClickHouse: backup/restore aislado pendiente; requiere Docker Engine.

## Corrección local D6.5.2.1

- [x] API separada de identidades PostgreSQL/ClickHouse bootstrap y migrator.
- [x] Rol PostgreSQL migrator aislado con perfil Compose manual; grants de runtime excluyen escrituras en `alembic_version`.
- [x] Runtime ClickHouse con SELECT/INSERT de `security_events`; migrator DDL distinto y sin gestión de usuarios.
- [x] Scripts de inicialización seguros/idempotentes, no destructivos y documentados como init-only para volúmenes vacíos.
- [x] ClickHouse liveness `/ping`; API readiness valida autenticación y tabla con runtime real.
- [ ] Ejecución de roles/grants efectivos y healthchecks dentro de contenedores sigue pendiente hasta tener Docker Engine.

## Bloqueos del host Ubuntu y Tailscale

- [ ] Revisar versión/arquitectura de Ubuntu, Docker/Compose, capacidad, espacio, mantenimiento y cuenta operativa.
- [ ] Inspeccionar rutas, redes Docker, Tailscale, listeners y firewall en modo sólo lectura antes de escoger subnet/IPAM estática de `web_api`.
- [ ] Verificar/provisionar certificado Sentinel con SAN IP `127.0.0.1` y `SENTINEL_API_CONTAINER_IP`; proteger key para UID/GID 10001 y validar CA en web, API y upstream Serve. El certificado actual aún no fue inspeccionado.
- [ ] Configurar Tailscale Serve HTTPS para dashboard hacia `127.0.0.1:3000` y agente hacia `https://127.0.0.1:8443`; validar TLS del upstream sin desactivar verificación.
- [ ] Definir ACL de identidad para administradores y agentes, y probar conectividad desde dispositivo autorizado.
- [ ] Confirmar que la IPAM interna `web_api` no colisiona con Docker, LAN, Tailscale ni Azure; valores del `.env.example` son sólo ejemplos.
- [ ] Crear/provisionar los sockets Unix del relay Wazuh con grupo dedicado/GID verificado, directorio `0750` y sockets `0660`; API sólo recibe montaje RO.
- [ ] Mantener Wazuh Manager API en su listener actual sin cambios; verificar política firewall/rutas porque el listener informado es wildcard `0.0.0.0`/`::`.
- [x] Operador confirmó Indexer loopback `127.0.0.1:9200`, SAN IP y CA válidos; mantenerlos sin cambios.
- [ ] Confirmar puertos externos cerrados; DB, ClickHouse, Prometheus, API y web deben permanecer enlazados a loopback.
- [ ] Confirmar que Compose no publica puertos Wazuh ni relay TCP; el acceso de Wazuh usa sockets UDS montados en API.

## Secretos y datos

- [ ] Definir credenciales independientes para PostgreSQL bootstrap/runtime/migrator y ClickHouse bootstrap/runtime/migrator; no reutilizar usuarios ni secretos.
- [ ] En data directories nuevos, verificar finalización del init y auditar `pg_roles`, `has_table_privilege` y `SHOW GRANTS` antes de habilitar API.
- [ ] En instalaciones existentes, no asumir que cambiar `.env` aplica roles. Crear backup verificado, revisar esquema/roles/grants y ejecutar reconciliación manual aprobada en ventana controlada.
- [ ] Aplicar Alembic con `docker compose --profile migrations run --rm migrator ...`; mantener la identidad migrator fuera de API.
- [ ] Verificar ClickHouse `/ping` como liveness y API `/health/ready` con autenticación runtime real.

- [ ] Crear `.env` protegido modo `0600`, fuera del repositorio, a partir de valores nuevos; nunca usar `.env.example` como configuración.
- [ ] Completar credenciales únicas DB, Wazuh API/Indexer y agentes; no poner tokens/secretos en logs o argumentos.
- [ ] Crear API TLS key fuera del repo; asegurar propietario/permisos compatibles con UID 10001. Montar cert y CA en modo sólo lectura.
- [ ] Confirmar Dockerfiles/contextos no copian `.env`, secretos, node_modules, `.next`, tests ni artefactos; escanear imágenes cuando Docker esté disponible.
- [ ] Determinar si las bases son nuevas o existentes; no asumir vacías ni usar `create_all` como upgrade.
- [ ] Tomar backup PostgreSQL y ClickHouse fuera del host/volumen origen, verificar checksum y restaurar en bases nuevas aisladas antes de cutover.
- [ ] Revisar migraciones, baseline, retención ClickHouse, capacidad de volúmenes y rollback forward-only.
- [ ] Revisar la cola del agente y no saltar/eliminar filas bloqueadas por 413; seguir `RECOVERY.md`.

## Prometheus y capacidad

- [ ] Seleccionar mediante `PROMETHEUS_CONFIG_HOST_FILE` una configuración revisada con exporters existentes; el ejemplo de producción no contiene targets.
- [ ] Medir recursos/disco y definir límites CPU/memoria/espacio antes de producción; no se fijaron límites arbitrarios localmente.
- [ ] Aprobar digests de imágenes para el release y escanear imagen, SBOM y dependencias en CI.

## Habilitación controlada

- [ ] `docker compose --env-file .env config --quiet`; no compartir la salida completa si contiene entorno sensible.
- [ ] Construir imagen API y web; comprobar usuarios no-root, healthchecks y puertos sólo loopback.
- [ ] Hacer migración revisada y explícita después de backup validado; ejecutar `db-version` y readiness.
- [ ] Crear admin inicial interactivamente, verificar RBAC/CSRF/origin y acceso sin datos de prueba.
- [ ] Probar login/dashboard, ingestión agente, ACK, 413, cola/reinicio, TLS, Wazuh API y relay con mocks/staging autorizado antes de tráfico real.
- [ ] Habilitar agentes gradualmente, observar logs redacted, disco, colas, certificados, backups y auditoría.

## Resultado de D6.5.2

**BLOQUEADO para despliegue** hasta ejecutar builds, healthchecks y ensayos de backup/restore en Docker aislado y validar rutas/TLS/Tailscale/relay en un host autorizado. D6.5.2 no accedió a Ubuntu, Azure ni Wazuh y no modificó producción.
