# Backup y recuperación

## D6.5.2.1 — Separación de usuarios en volúmenes existentes

Los scripts `infra/postgres/init/010_sentinel_roles.sql` y `infra/clickhouse/init/002_sentinel_users.sh` sólo corren automáticamente cuando sus volúmenes están vacíos. No borrar ni recrear volúmenes para que corran: esto destruiría datos. Antes de cambiar credenciales en un servicio existente, obtener backup verificado, conectar de forma interactiva como la identidad bootstrap, revisar el esquema/usuarios/grants existentes, crear los roles runtime/migrator con el procedimiento revisado y confirmar permisos. Ejecutar la aplicación en paralelo con nueva identidad primero en entorno aislado, validar readiness y consultas/escrituras necesarias, y sólo entonces planificar rotación/cutover con rollback documentado. Mantener bootstrap fuera de API. No ejecutar reconciliación contra producción sin autorización y ventana aprobada.

Para una adopción PostgreSQL aprobada, configura temporalmente `POSTGRES_USER`/`POSTGRES_PASSWORD` con la cuenta bootstrap que realmente existe (no la cambies suponiendo que la imagen recreará el rol), revisa el archivo y la base destino y ejecuta el init SQL manualmente por `psql` dentro del servicio. Después de comparar la lista de tablas y owners contra un backup restaurado, ejecuta el upgrade con migrator, transfiere sólo owners de objetos Sentinel revisados si Alembic necesita alterarlos, y aplica `apply_runtime_grants.sh`. Para ClickHouse, conserva la cuenta bootstrap que realmente es válida y ejecuta el script de roles manualmente sólo después de revisar sus grants/identificadores. No utilices los comandos de adopción hasta que host, base y backup hayan sido confirmados; no tocan datos de evento, pero sí cambian roles/grants.

Las variables PostgreSQL están disponibles sólo dentro del contenedor DB. No imprimas `env`, `docker compose config` completo o comandos con expansión de secretos. El script PostgreSQL suprime el resultado SQL generado. Mantén `log_statement=none` para la operación de creación/rotación de roles; una política de logging de sentencias DDL debe revisarse para asegurar que no escriba sentencias `ALTER ROLE ... PASSWORD`.

El migrator PostgreSQL se usa mediante `docker compose --profile migrations run --rm migrator alembic upgrade head`. No desplegar credenciales migrator al servicio API. Para DDL ClickHouse aprobado, utilizar su identidad migrator de forma interactiva mediante config protegido/gestor de secretos; no pasar contraseñas como argumentos. La cuenta runtime no debe ganar CREATE/ALTER para resolver fallos.

## Relay TCP Wazuh (preparación D4)

El relay aún no se instaló en Ubuntu. Si se instala en una fase aprobada y falla, la recuperación inicial es retirar sólo el servicio relay y su regla firewall específica; Wazuh Indexer permanece en `127.0.0.1:9200` y no debe requerir cambio. Conserva el unit original, los valores auditados de red y evidencia del estado previo antes de instalar. Para volver atrás, detén/deshabilita el unit, elimina únicamente la regla exacta creada para gateway:19200 desde la IP API, retira el unit y recarga systemd; revierte la red dedicada/alias/mount CA de API y recrea sólo ese contenedor. No borres volúmenes, certificados, datos ni reglas globales. Procedimientos detallados y plantilla: [D4_PREPARATION.md](D4_PREPARATION.md).

La preparación exige certificado Indexer con SAN DNS coincidente y CA confiable. Si una futura renovación TLS falla, restaura los archivos de certificado respaldados siguiendo el procedimiento Wazuh en ventana aprobada; no deshabilites la validación TLS ni sustituyas el bundle por uno no verificado.

## Principios

- Mantén copias cifradas fuera del host y del volumen origen, con retención y acceso restringido.
- Registra fecha, revisión Alembic, versión de imagen y checksum. Realiza restauraciones de práctica en una instancia aislada.
- PostgreSQL y ClickHouse no forman una transacción coordinada. Para un punto consistente entre ambos, pausa agentes y escrituras antes de capturar las dos copias; el agente conserva temporalmente la outbox SQLite.
- Restaura en bases/servicios nuevos. No sobrescribas ni limpies una base existente como primer paso.

## Backup PostgreSQL

El formato custom de `pg_dump` incluye esquema y datos de una base:

```bash
mkdir -p /mnt/sentinel-backups/postgres
umask 077
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc' \
  > /mnt/sentinel-backups/postgres/sentinel-$(date -u +%Y%m%dT%H%M%SZ).dump
sha256sum /mnt/sentinel-backups/postgres/*.dump
```

Restringe permisos del directorio y copia el dump a almacenamiento externo cifrado. No guardes en él una copia de `.env` sin cifrar.

## Restaurar PostgreSQL a una base aparte

El siguiente ejemplo crea una base de recuperación nueva; no usa `--clean`, `--if-exists` ni elimina objetos:

```bash
docker compose exec postgres sh -c 'createdb -U "$POSTGRES_USER" sentinel_restore'
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d sentinel_restore --no-owner' \
  < /mnt/sentinel-backups/postgres/sentinel-YYYYMMDDTHHMMSSZ.dump
docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d sentinel_restore -c "\\dt"'
```

Verifica tablas, conteos de filas, integridad referencial y `alembic_version`. Mantén la base original intacta. Una vez validada, planifica aparte una conexión/cutover controlada.

## Backup ClickHouse

Compose monta `infra/clickhouse/backup_disk.xml`, que configura el disco `backups` dentro del volumen ClickHouse. Abre el cliente interactivo para que el password se solicite sin ponerlo en la línea de comandos:

```bash
docker compose exec -it clickhouse sh -lc 'exec clickhouse-client --user "$CLICKHOUSE_USER" --database "$CLICKHOUSE_DB" --ask-password'
```

En el prompt ejecuta un identificador único y sal:

```sql
BACKUP DATABASE sentinel TO Disk('backups', 'sentinel_YYYYMMDD_HHMMSS');
EXIT;
```

El disco de backup reside en el mismo volumen local que los datos y **no protege por sí solo contra la pérdida de ese volumen/host**. Copia el directorio del backup fuera del host; por ejemplo, en Bash:

```bash
mkdir -p /mnt/sentinel-backups/clickhouse
container_id=$(docker compose ps -q clickhouse)
docker cp "$container_id:/var/lib/clickhouse/backups/sentinel_YYYYMMDD_HHMMSS" \
  /mnt/sentinel-backups/clickhouse/
tar -C /mnt/sentinel-backups/clickhouse -czf \
  /mnt/sentinel-backups/clickhouse/sentinel_YYYYMMDD_HHMMSS.tar.gz sentinel_YYYYMMDD_HHMMSS
sha256sum /mnt/sentinel-backups/clickhouse/sentinel_YYYYMMDD_HHMMSS.tar.gz
```

Protege y replica ese archivo fuera del host. El SQL `BACKUP`/`RESTORE` y los discos locales están descritos en la [documentación oficial de ClickHouse](https://clickhouse.com/docs/operations/backup).

## Restaurar ClickHouse en una base aparte

1. Copia el archivo al servidor y extrae el directorio del backup en una ubicación temporal.
2. Copia el directorio a ClickHouse y ajusta el propietario para el usuario del servidor:

   ```bash
   container_id=$(docker compose ps -q clickhouse)
   docker cp /mnt/sentinel-backups/clickhouse/sentinel_YYYYMMDD_HHMMSS \
     "$container_id:/var/lib/clickhouse/backups/"
   docker compose exec clickhouse chown -R clickhouse:clickhouse \
     /var/lib/clickhouse/backups/sentinel_YYYYMMDD_HHMMSS
   ```

3. En el cliente ClickHouse, restaura a un nombre nuevo:

   ```sql
   RESTORE DATABASE sentinel_restore
   FROM Disk('backups', 'sentinel_YYYYMMDD_HHMMSS');
   SELECT count() FROM sentinel_restore.security_events;
   ```

Compara conteos por partición/periodo y valida muestras antes de planificar un cutover. No restaures encima del `sentinel` actual durante una primera verificación. La tabla tiene TTL; considera si los datos restaurados ya exceden la retención.

## Recuperación tras interrupción

1. Mantén el endpoint de agentes cerrado hasta que las dependencias estén listas.
2. Ejecuta `docker compose ps`; comprueba `/health/live` y `/health/ready`. Un 503 de readiness muestra sólo qué dependencia no está disponible.
3. Recupera PostgreSQL/ClickHouse desde sus copias separadas si el volumen está dañado; primero restaura a nombres nuevos y valida.
4. Comprueba la revisión con `docker compose run --rm api python -m app.cli db-version`. Si la base requiere una migración pendiente, revisa backup y aplica sólo la revisión autorizada.
5. Inicia API y verifica readiness. Después habilita el proxy HTTPS por Tailscale y los agentes.
6. Los agentes conservan los eventos pendientes en SQLite mientras la API no responde y reintentan; no borres su `state_db`. Verifica que los ACK permitan drenar la cola.

No se ejecutó ningún backup o restore durante D6.5; valida estos procedimientos primero en el stack de integración desechable. El backup ClickHouse dentro de `Disk('backups', ...)` está en el mismo volumen y no cuenta como copia de recuperación hasta exportarlo fuera del host y validar checksum/restauración.

## Recuperación de la sincronización Wazuh (D3)

- El watermark de `wazuh_sync_state` sólo avanza después de confirmación completa de ClickHouse. Si falla Indexer, transformación, lote ClickHouse o commit PostgreSQL, el watermark confirmado anterior se conserva; revisa `wazuh-sync status` y vuelve a ejecutar tras resolver la causa. El código guardado es sólo la clase de error, sin mensajes remotos.
- Si el proceso cae después de que ClickHouse aceptó un lote, repite el rango. La clave SHA-256 de índice y `_id` hace que el reprocesamiento represente la misma fila lógica. ClickHouse no ofrece transacción conjunta con PostgreSQL; `ReplacingMergeTree` converge físicamente de forma eventual. Usa `uniqExact(event_id)` para métricas lógicas o `FINAL`/agregación para valores vigentes.
- Si un PIT caduca, el servicio lo cierra cuando puede y reinicia la ventana temporal completa, limitada por `WAZUH_INDEXER_MAX_RANGE_DAYS`. Los lotes ya aceptados se reinsertan idempotentemente. `WAZUH_SYNC_MAX_RETRIES` limita reintentos; después queda ejecución fallida y checkpoint sin avanzar.
- La ejecución no sostiene un lock huérfano tras caída: PostgreSQL libera el advisory lock al cerrar la conexión. Un estado `running` visible después de un cierre abrupto se reemplaza por el siguiente intento manual. No edites ni adelantes manualmente el watermark sin revisar los registros `wazuh_sync_runs` y las filas ClickHouse.
- Un evento sin `event_time` falla de manera cerrada porque la clave de partición/orden actual exige timestamp; no se inventa fecha. Campos opcionales permanecen NULL (categoría ausente se guarda como arreglo vacío), y los marcadores heredados `agent_id=''`, `server_id=0` significan no mapeado.
- Si una ejecución agotó reintentos, resuelve primero certificados, credenciales, conectividad privada, disponibilidad de ClickHouse o discrepancia de esquema. No actives relay ni abras puertos para “probar”. D3 no se conectó a producción y estos pasos deben ensayarse en el stack aislado antes de autorizar un destino real.

## Agente: recuperación de lotes HTTP 413 (D6.5.2)

El agente divide el prefijo FIFO en mitades si el POST de lote recibe 413. Cada sublote sólo se elimina tras ACK completo. El tamaño reducido queda como hint durante el proceso; tras reinicio puede volver al batch configurado, pero reducirá progresivamente otra vez si hace falta.

Si un evento individual recibe 413, el agente marca esa fila `blocked=1` en SQLite y no reintenta la misma fila en ciclos posteriores. La fila y su body se conservan; no se envían eventos posteriores para mantener FIFO. El error registrado no incluye payload ni token. Verifica y corrige los límites compatibles del servidor antes de reanudar.

Inspección operacional sin mostrar el body:

```sql
SELECT id, event_id, created_at, blocked FROM outbox WHERE blocked = 1 ORDER BY id;
```

Después de corregir los límites y guardar una copia protegida del `state_db`, el operador puede desmarcar sólo la fila bloqueada más antigua:

```sql
UPDATE outbox SET blocked = 0
WHERE id = (SELECT id FROM outbox WHERE blocked = 1 ORDER BY id LIMIT 1);
```

No ejecutar el `UPDATE` mientras el evento siga excediendo el límite: volverá a quedar bloqueado. No borrar, saltar ni editar silenciosamente la fila. Al iniciar, el agente agrega la columna `blocked` a una base SQLite antigua sin eliminar datos. Pruebas con mocks cubren 413, división/ACK FIFO, evento individual, persistencia tras recrear el agente y upgrade aditivo; no hubo servicio API remoto.
