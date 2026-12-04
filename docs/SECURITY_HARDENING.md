# Endurecimiento de seguridad para producción

## D6.5.2.1 — Privilegios de bases y healthchecks

`POSTGRES_USER`/`POSTGRES_PASSWORD` y `CLICKHOUSE_USER`/`CLICKHOUSE_PASSWORD` son identidades bootstrap de sus servicios de base de datos y nunca se envían a la API. FastAPI consume `SENTINEL_DB_USER`/`SENTINEL_DB_PASSWORD` y `SENTINEL_CLICKHOUSE_USER`/`SENTINEL_CLICKHOUSE_PASSWORD`. Alembic se ejecuta con el servicio perfilado `migrator`, separado de API; utiliza `SENTINEL_MIGRATOR_USER`/`SENTINEL_MIGRATOR_PASSWORD`. PostgreSQL runtime recibe SELECT/INSERT/UPDATE en las tablas de aplicación tras aplicar los grants manuales y permisos de secuencias, excluyendo `alembic_version`; no tiene permisos DDL/admin. PostgreSQL migrator puede crear objetos en `public`, pero no roles, bases ni ser superuser. ClickHouse runtime sólo SELECT/INSERT en `security_events`; su migrator obtiene CREATE/ALTER de tablas en esa base sin privilegios de usuarios/grants.

Los scripts de init usan roles idempotentes y sólo corren automáticamente con un volumen nuevo. PostgreSQL construye SQL dinámico con `format(%I/%L)` y suprime el SQL generado para no imprimir credenciales. ClickHouse limita identificadores y secretos, usa hashes SHA-256 y archivos temporales protegidos para cliente/consultas bootstrap; ni contraseña ni hash van en argv y se desactiva query logging en esa sesión. Las bases existentes requieren backup y reconciliación explícita; editar variables no crea roles en un data directory existente.

ClickHouse Compose verifica `/ping` sin autenticación como liveness. FastAPI readiness autentica como runtime y ejecuta una consulta a `security_events`, además de comprobar PostgreSQL. Web espera por API readiness. Ningún check usa la cuenta ClickHouse `default`.

## Estado verificado localmente

- Usuarios humanos usan Argon2id; sesiones opacas revocables y cookie HttpOnly/Secure/SameSite Strict; roles se aplican en FastAPI. Tokens de agente son independientes.
- Configuración `production` exige credenciales explícitas runtime y construye la URL con `SENTINEL_DB_*`; no hay fallback a bootstrap, usuario ClickHouse `default` ni contraseña vacía.
- PostgreSQL, ClickHouse, Prometheus, Next.js y FastAPI están enlazados sólo a loopback del host en Compose. FastAPI tiene listener HTTPS en 8443; Wazuh Indexer no tiene port mapping.
- TLS está verificado en clientes D1/D2, agente, Next.js→FastAPI y healthcheck. D1/D2 usan identidades locales `localhost`/`127.0.0.1` por UDS; TLS sigue validado. El certificado Sentinel para web→API requiere SAN IP `127.0.0.1` y la IP interna estática de API; el certificado actual aún no se inspeccionó.
- El API container usa UID/GID 10001. PostgreSQL, ClickHouse y Prometheus usan las identidades no-root de sus imágenes oficiales (validar en la versión/digest que se apruebe).
- Rotación local de stdout/stderr Docker configurada a 10 MiB x 5 archivos por servicio. ClickHouse healthcheck usa `/ping` como liveness sin credenciales; el readiness autenticado de FastAPI valida el usuario runtime y la tabla.
- API Dockerfile copia explícitamente código, lock y migraciones, no `.env`; Docker contexts excluyen secretos y artefactos. El frontend usa Next.js standalone multi-stage, `npm ci` y UID/GID 10001; el runtime no contiene herramientas de desarrollo.
- Locks Python independientes para API, tests (incluyendo dependencias de pruebas del agente) y agente fijan dependencias transitivas con hashes. `cryptography==50.0.0` existe sólo en el lock de tests; pip-audit no encontró vulnerabilidades en ninguno de los tres locks.

## Hallazgos ordenados

| Severidad | Hallazgo | Tratamiento |
|---|---|---|
| Alta / bloqueo de despliegue | Tailscale Serve y ACL para dashboard/agentes no están configurados ni probados. El certificado/CA API requerido no existe en este checkout ni está instalado en el host trust store. | Crear/provisionar certificado Sentinel con SAN IP para 127.0.0.1 y la IP estática interna de API, y configurar el upstream HTTPS verificado en una ventana autorizada; mantener loopback bindings. |
| Alta / bloqueo de Wazuh | Relay UDS aún no está instalado ni validado en Ubuntu. El certificado Indexer reportado por el operador sí valida la identidad IP 127.0.0.1; falta probar el transporte UDS en Linux. | Auditar rutas, emitir certificado aprobado y probar TLS passthrough desde API en ventana posterior. |
| Media | Docker Engine no está disponible: los Dockerfiles, usuarios, mounts, healthchecks y red Compose sólo se validaron estáticamente/config. | Construir y ejecutar imágenes/healthchecks en staging; revisar permisos reales de la clave TLS del API bajo UID 10001. |
| Media | Tags versionados no están fijados por digest para Postgres, ClickHouse, Prometheus, Python y Node; no hay escaneo de imagen/SBOM. | Fijar digests aprobados y generar SBOM/escaneo en CI antes del release. |
| Media | No hay límites CPU/RAM explícitos; valores adecuados dependen de disco, volumen de eventos y capacidad del host aún no auditada. | Medir y definir límites antes de producción para evitar OOM o agotamiento de disco. |
| Alta | Wazuh Manager API tiene listener wildcard `0.0.0.0:55000`/`[::]:55000` según los resultados del operador; el relay nuevo sólo accede a loopback y no cambia firewall/listener. | Verificar política host existente para descartar exposición no autorizada; cualquier cambio queda separado y requiere autorización. |
| Alta / pendiente | El certificado Sentinel actual aún no fue inspeccionado para SAN IP y no se validó la IPAM `web_api` en Ubuntu. | Confirmar CA/SAN IP `127.0.0.1` y `SENTINEL_API_CONTAINER_IP`, y auditar subnet antes de iniciar Compose. |
| Media | Prometheus no tiene scrape targets configurados; bridge `monitoring` es no-internal para un futuro scrape autorizado. | Mantener vacío hasta verificar exporters, rutas y egress; no asumir métricas remotas. |
| Baja | El acceso operativo depende de gestionar `.env` en host; variables de entorno son legibles por usuarios con privilegios Docker/host. | Proteger archivo `0600`, usuario de despliegue, backup cifrado; considerar secrets files/manager en un diseño posterior. |
| Baja | El directorio de CA está vacío en este checkout; no puede probarse cadena de producción. | Montar sólo certificados CA públicos y validar su fingerprint/cadena fuera de esta etapa. |

## Validación D6.5.2

`cryptography 50.0.0` quedó fijada exactamente en requisitos de prueba y los locks API/test/agente contienen hashes. `pip-audit` finalizó sin vulnerabilidades conocidas en cada lock; `npm audit` previo se mantuvo en cero y el package-lock no cambió. El motor Docker no respondió, así que builds y healthchecks de contenedor, pruebas de red/Tailscale y restauraciones reales de DB siguen pendientes. Estado: **BLOQUEADO** hasta completar esos pasos sin producción.

## Reglas de secreto y logging

- No versionar `.env`, tokens, contraseñas, claves privadas o CA privada. El API image hace `COPY` explícito; el frontend `.dockerignore` excluye `.env*` aunque no haya imagen web.
- No escribir credenciales dentro de URL/CLI. `DATABASE_URL` productiva se deriva de variables; si se pasa manualmente debe concordar y se rechazan parámetros/query.
- El `.env.example` contiene marcadores no funcionales y valores de red explícitamente ejemplares; no usarlo como configuración productiva.
- API healthchecks no serializan conexión ni excepciones. PostgreSQL check usa sólo username/database no sensibles. ClickHouse Compose healthcheck no recibe password; el endpoint de readiness verifica autenticación real con el cliente y devuelve estado genérico.
- No habilitar logging HTTP debug de `httpx`/`requests`, headers/cookies ni payload completo. Mantener `raw_event` en ClickHouse sujeto a RBAC/retención; no registrar su contenido.
- Las excepciones de Wazuh son mensajes genéricos; sync conserva códigos de clase y no bodies remotos.
- El agente usa config JSON con token individual. En Ubuntu, propietario `sentinel-agent`, modo `0600`, directorio SQLite restringido y `UMask=0077`; no colocar token en systemd unit, args ni logs.

## Antes de abrir tráfico

Cumplir checklist completo: TLS válido, Tailnet ACL, usuarios de lectura Wazuh, paths de red confirmados, backups restaurados de prueba, admin bootstrap interactivamente, imágenes escaneadas/fijadas, proceso Next/API privado HTTPS, rotación de logs, monitoreo de espacio y procedimiento de respuesta a incidentes.
