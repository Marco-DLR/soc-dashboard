# Migraciones PostgreSQL

## Política

Alembic es el único mecanismo de actualización de esquema en producción. La migración inicial `20261202_0001` refleja `servers`, `agents` y `agent_status` de `app/models.py`, incluidos tipos, nulabilidad, claves foráneas e índices. Se comparó contra `Base.metadata` con `alembic check` sobre una base SQLite temporal; todavía debe probarse en un PostgreSQL de integración aislado.

El arranque de producción usa `APP_ENV=production` y `AUTO_CREATE_SCHEMA=false`. `create_all` sólo se conserva para desarrollo local si se establece explícitamente `APP_ENV=development` y `AUTO_CREATE_SCHEMA=true`. `app.cli create-agent` ya no crea tablas; primero requiere esquema migrado/baselined.

Para un entorno local desechable, coloca estos valores en la configuración de desarrollo (no reutilices el `.env` productivo):

```dotenv
APP_ENV=development
AUTO_CREATE_SCHEMA=true
```

El `create_all` de desarrollo sólo crea objetos faltantes; no es un migrador ni altera objetos existentes.

La migración inicial sólo crea objetos. Su `downgrade` está bloqueado para evitar borrar tablas y datos. Las correcciones posteriores deben avanzar con nuevas revisiones; revisa cada cambio para impedir `DROP`, truncados o pérdida de columnas/datos.

## Base nueva y vacía

Confirma primero que se trata de una base de datos nueva y sin tablas de aplicación. Con las variables de conexión cargadas desde `.env` o el entorno:

```bash
python -m alembic -c apps/api/alembic.ini upgrade head
python -m alembic -c apps/api/alembic.ini current
python -m app.cli db-version
```

En Docker Compose, después de que PostgreSQL y ClickHouse estén saludables:

```bash
docker compose --profile migrations run --rm migrator alembic upgrade head
docker compose --profile migrations run --rm migrator alembic current
docker compose run --rm api python -m app.cli db-version
```

`db-version` imprime la revisión de `alembic_version` o `unbaselined (no alembic_version revision)`. No imprime URL ni credenciales.

## Adoptar con seguridad una base existente

La implementación anterior ejecutaba `Base.metadata.create_all()` al iniciar. Esa operación pudo haber creado tablas, pero no marca una revisión Alembic. **No ejecutes `upgrade head` a ciegas sobre esa base:** la migración inicial intenta crear los objetos existentes y se detendrá con conflicto.

Procedimiento para una base existente, sólo con autorización y una ventana controlada:

1. Asegura una copia de seguridad verificada y registra una restauración posible antes de cambiar `alembic_version`.
2. Apunta la herramienta a la base exacta que se va a adoptar; confirma host, nombre y entorno. Nunca uses producción durante pruebas.
3. Revisa tablas, columnas, tipos, nulabilidad, claves foráneas e índices frente a los modelos actuales. No borres ni renombres objetos para forzar una coincidencia.
4. Ejecuta `python -m alembic -c apps/api/alembic.ini check`. Sólo continúa si indica `No new upgrade operations detected`.
5. Confirma que no haya una revisión previa y que el esquema coincide exactamente con `20261202_0001`. Entonces `python -m alembic -c apps/api/alembic.ini stamp 20261202_0001` registra el baseline sin ejecutar el `upgrade` de creación.
6. Verifica `alembic current`, `python -m app.cli db-version`, vuelve a ejecutar `alembic check` y comprueba consultas de aplicación.

`stamp` escribe la tabla de versión; no altera los datos de negocio. Si hay diferencias, revisión Alembic previa, objetos parcialmente creados o cualquier duda, **detente**: prepara una migración de reconciliación no destructiva en una copia restaurada y valida antes de adoptar. No uses `stamp head` para ocultar drift.

## Crear y revisar una migración

Autogenerate compara los modelos con la base configurada. Hazlo en una base desechable o de desarrollo cuyo esquema refleje el estado actual; nunca apuntes autogenerate a producción.

```bash
python -m alembic -c apps/api/alembic.ini revision --autogenerate -m "describe cambio"
```

Revisa la revisión generada manualmente. Alembic no detecta todos los cambios de datos, renombres semánticos ni transformaciones. Asegura que no contenga operaciones destructivas; añade backfills seguros como pasos explícitos cuando se requieran. Valida contra una base temporal:

```bash
python -m alembic -c apps/api/alembic.ini upgrade head
python -m alembic -c apps/api/alembic.ini check
python -m alembic -c apps/api/alembic.ini current
```

Comandos útiles: `history --verbose`, `heads`, `current`, `check`, `upgrade head`. `downgrade` de la revisión inicial falla intencionalmente; no lo uses como estrategia de rollback. Para recuperar una versión anterior, restaura una copia en una base aparte y valida antes de cualquier cambio de conexión.

## Variables

Alembic se ejecuta en el servicio de perfil `migrations`, que recibe únicamente `SENTINEL_MIGRATOR_USER`, `SENTINEL_MIGRATOR_PASSWORD`, `SENTINEL_DB_NAME`, `POSTGRES_HOST` y `POSTGRES_PORT`. La API recibe exclusivamente la identidad runtime `SENTINEL_DB_USER`/`SENTINEL_DB_PASSWORD` y no contiene las credenciales migrator ni bootstrap. No se guardan contraseñas en `alembic.ini` ni en archivos de migración. Para migrar, usa `docker compose --profile migrations run --rm migrator`; no ejecutes Alembic en el contenedor API. `.env` se lee desde el directorio de trabajo.

El servicio `migrator` activa `SENTINEL_MIGRATION_MODE=true`, construye la conexión con su propia identidad y no exige credenciales ClickHouse. PostgreSQL bootstrap crea los roles runtime/migrator en una base vacía; runtime inicialmente recibe CONNECT/USAGE, mientras migrator recibe CREATE en `public`. Ambos carecen de SUPERUSER/CREATEDB/CREATEROLE. El esquema `public` se mantiene para compatibilidad con las migraciones existentes.

Tras una migración revisada, aplica los permisos de runtime como una operación explícita de bootstrap, sin que el proceso API reciba esas credenciales:

```bash
docker compose exec -T postgres sh /opt/sentinel-postgres-ops/apply_runtime_grants.sh
```

El script otorga SELECT/INSERT/UPDATE y permisos de secuencias a las tablas actuales de aplicación, excluyendo deliberadamente `alembic_version`. Repetirlo tras cada migración que añada tablas. No confiere DELETE ni DDL al runtime.

Los scripts de `/docker-entrypoint-initdb.d` se ejecutan automáticamente sólo cuando PGDATA se inicializa vacío. Para adoptar una instalación ya inicializada, nunca borres/recrees el volumen ni asumas que cambiar `.env` basta. Después de backup verificado, comparar roles/esquema; una operación aprobada puede ejecutar el script de roles manualmente usando `psql` como bootstrap en la base indicada, con variables de entorno protegidas. El script crea/actualiza roles, no toca objetos ni filas; comprobar `pg_roles`, privilegios en `public`, grants de tablas/secuencias y migración en copia aislada antes de cambiar el usuario runtime. Los objetos existentes que sean propiedad de otra cuenta deberán transferirse al migrator únicamente tras revisar las tablas/secuencias y validar una copia restaurada; no se deben conceder roles administrativos ni asumir ownership. Detenerse ante diferencia de esquema o grants inesperados.

Antes de la adopción, mantén `POSTGRES_USER`/`POSTGRES_PASSWORD` apuntando a la identidad bootstrap ya existente y confirma desde una sesión de sólo lectura que corresponde a la base esperada. Sólo después del backup y revisión autorizada puede ejecutarse el SQL init manualmente desde el contenedor PostgreSQL; no alteres owner de tablas de manera global. Alembic requiere que el migrator sea owner de los objetos que luego deba alterar, por lo que cualquier transferencia se valida tabla/secuencia por tabla/secuencia en copia restaurada. Durante creación/rotación de passwords PostgreSQL, mantén `log_statement=none` o una configuración que excluya secretos DDL; el init SQL no imprime su SQL de password, pero el logging del servidor es un control aparte.

## D6.5 — preparación operativa

La cadena local revisada es lineal: `20261202_0001` → `0002` → `0003` → `0004` → `20261203_0005` (head). Las cinco migraciones crean estructuras iniciales, estados/checkpoints y auditoría; `0005` sólo añade dos columnas nullable e índices. Sus funciones `downgrade()` fallan de forma intencional para evitar rollbacks destructivos. La suite validó el historial y `alembic check` sobre SQLite temporal; el engine PostgreSQL/Docker no estaba disponible, así que compatibilidad ejecutada en PostgreSQL real aislado sigue pendiente.

No se hizo baseline ni migración contra ninguna base existente. Antes de despliegue, identificar esquema/versión del destino, obtener backup restaurable, comparar el esquema, y sólo entonces seguir el procedimiento de baseline/upgrade aprobado. La sección de Runbook detalla este gate.

### D6.4 — `20261203_0005`

La revisión `20261203_0005` añade a `auth_audit_events` las columnas nullable `resource_type` y `resource_id`, más índices para acción/fecha y recurso. No actualiza ni elimina filas históricas; los eventos previos quedan con valores NULL. Se comprobó localmente en SQLite temporal con `upgrade head` y `alembic check`. Antes de aplicarla a cualquier entorno compartido se requiere aprobación, backup verificado y el procedimiento normal de revisión; no se ha aplicado en producción.
