# Arquitectura de despliegue propuesta

## Estado de validación

La topología local de Compose y los artefactos de build están preparados. No se construyeron imágenes ni se iniciaron contenedores porque Docker Engine no está disponible. Tailscale Serve, rutas del host, certificados, relay, ACL y conectividad con Wazuh siguen sin validación en Ubuntu. Los datos de direcciones que siguen son contexto declarado, no un descubrimiento actual.

## Flujo de servicios

```mermaid
flowchart LR
  Admin[Administrador en Tailnet] -->|HTTPS privado| Serve[Tailscale Serve en host<br/>pendiente]
  Agent[Agentes Sentinel] -->|HTTPS + token por agente| Serve
  Serve -->|127.0.0.1:3000| Web[Next.js standalone<br/>loopback host]
  Serve -->|127.0.0.1:8443 TLS validado| API[FastAPI HTTPS :8443]
  Web -->|HTTPS + CA + SAN| API
  API -->|api_postgres internal| PG[(PostgreSQL)]
  API -->|api_clickhouse internal| CH[(ClickHouse)]
  API -->|ruta Tailnet pendiente| WAPI[Wazuh Manager API nativa :55000]
  API -->|wazuh_relay :19200 TLS passthrough| Relay[Relay host pendiente]
  Relay -->|127.0.0.1:9200| Idx[Wazuh Indexer nativo]
  Prom[Prometheus independiente<br/>sin targets externos]
```

## Redes y puertos

## Identidades y privilegios (D6.5.2.1)

PostgreSQL usa bootstrap (`POSTGRES_USER`/`POSTGRES_PASSWORD`) sólo en el contenedor de la base/init; runtime (`SENTINEL_DB_USER`/`SENTINEL_DB_PASSWORD`) sólo en API; migrator (`SENTINEL_MIGRATOR_USER`/`SENTINEL_MIGRATOR_PASSWORD`) sólo en el servicio manual perfilado `migrations`. Runtime obtiene CONNECT/USAGE y, después del upgrade, SELECT/INSERT/UPDATE de tablas app más secuencias; `alembic_version` es SELECT-only. Migrator crea/modifica objetos en `public`, pero no usuarios/bases ni tiene SUPERUSER. Un paso como bootstrap actualiza grants tras cada migration.

ClickHouse separa bootstrap (`CLICKHOUSE_*`), runtime (`SENTINEL_CLICKHOUSE_*`, sólo SELECT/INSERT sobre `security_events`) y migrator (`SENTINEL_CLICKHOUSE_MIGRATOR_*`, CREATE/ALTER table en la base Sentinel). La API sólo recibe runtime. El healthcheck Compose ClickHouse usa `/ping` como liveness de proceso; API readiness es la verificación autenticada de tabla.

Los scripts automáticos sólo corren con volúmenes nuevos. Para datos existentes hace falta backup validado, inspección y reconciliación manual aprobada; actualizar `.env` no actualiza usuarios/grants.

- `api_postgres` y `api_clickhouse` son redes distintas `internal: true`, cada una compartida sólo por API y su propia base. PostgreSQL y ClickHouse no comparten segmento de red.
- `web_api` es `internal: true` y conecta Next.js con FastAPI por `https://api.sentinel.internal:8443`. La CA se monta como sólo lectura en Next.js y API; el nombre DNS debe estar en el SAN. No se usa HTTP entre aplicaciones.
- `monitoring` es una bridge independiente para Prometheus, fuera de las redes de datos y web. No tiene scrape targets configurados y no debe generar tráfico de salida ahora. Cuando se añadan exporters remotos, probablemente necesitará ruta privada y egress restringido; esa política requiere revisión de host.
- `wazuh_relay` se mantiene como bridge separado, sólo con API, IP fija de ejemplo y resolución del nombre Indexer al gateway. No se declara `internal: true` porque el API debe alcanzar el relay del host y puede necesitar ruta privada Tailnet al Manager. Esa ruta de host/Docker no está verificada; esta red puede conservar egress NAT genérico hasta que se revise una política de salida en Ubuntu.
- Compose publica únicamente en loopback del host: web `127.0.0.1:3000`, API HTTPS `127.0.0.1:8443`, PostgreSQL `127.0.0.1:5433`, ClickHouse `127.0.0.1:8124` y Prometheus `127.0.0.1:9090`. No publica 55000, 9200 ni 19200.
- Los volúmenes con nombre persisten PostgreSQL, ClickHouse y Prometheus. El backup local ClickHouse reside inicialmente en el volumen de datos y debe exportarse fuera del host.
- No se definieron límites CPU/RAM: faltan mediciones de carga y capacidad del host. Todos los servicios usan política de reinicio y rotación JSON de 10 MiB × 5 archivos; las imágenes mantienen tags versionados, pero se requiere aprobar digests en el release.

## HTTPS y Tailscale

1. **Administrador → Next.js:** Tailscale Serve debe atender el HTTPS de la identidad Tailnet del servidor y enviar el tráfico de dashboard al listener local `127.0.0.1:3000`. El hostname y ACL no se configuran desde Compose.
2. **Agentes → FastAPI:** usar el endpoint HTTPS privado de Tailscale Serve y las rutas `/api/v1/agents/*`. Serve debe reenviar al upstream `https://127.0.0.1:8443` verificando el certificado; no usar opciones de upstream inseguro. La identidad del agente continúa autenticándose con su token individual.
3. **Next.js → FastAPI:** Next.js conecta a `https://api.sentinel.internal:8443` dentro de `web_api`; Node valida la cadena mediante `NODE_EXTRA_CA_CERTS`, y el certificado valida DNS SAN. FastAPI sólo tiene listener TLS. El healthcheck también verifica CA y HTTPS.
4. **Certificado API:** CA, certificado y clave se aprovisionan por separado en el host. SAN requeridos: DNS `api.sentinel.internal` para Docker y dirección IP `127.0.0.1` para el upstream local de Serve. El API corre como UID/GID `10001`; la clave montada de sólo lectura debe ser legible por ese UID (por ejemplo, grupo dedicado y modo restringido). Instalar la CA en el trust store del host para el upstream de Serve será una operación futura autorizada. No se generó ni instaló certificado en esta etapa.
5. **ACL:** permitir sólo identidades administrativas al dashboard y dispositivos/agentes autorizados a la API. Revisar si las reglas actuales de Tailscale permiten separar audiencia por hostname/servicio; no asumir que `Serve` ya está activo.

Las rutas y servicios Tailscale deben probarse con el comando `tailscale serve status` y validaciones TLS en el host durante una etapa autorizada. Ningún contenedor ejecuta Tailscale.

## Wazuh

- Wazuh Manager e Indexer continúan nativos en Ubuntu; no se instala Wazuh en Docker.
- D1 consulta `https://sentry.tail5cb3d8.ts.net:55000` con usuario API de lectura, CA configurable y timeout. La IP Tailnet reportada es `100.71.19.71`. No se validó DNS, ACL, routing ni handshake desde Docker. Si el host no tiene ruta de retorno desde el bridge, primero se debe diseñar una solución; no publicar 55000 ni cambiar el listener Wazuh.
- D2 usa `https://wazuh-indexer.sentinel.internal:19200`. El servicio relay previsto escucha sólo en gateway:19200, permite la IP API `/32` y reenvía TCP a Indexer `127.0.0.1:9200`; TLS no termina en el relay. No se publicó 9200 ni se instaló el relay.
- El certificado Indexer documentado no tiene el SAN DNS requerido. Un operador autorizado deberá emitir/provisionar un certificado de servicio con SAN y CA correctos, validarlo y luego probar el passthrough. No alterar certificado/listener de Wazuh en D6.5.2.

## Prometheus

`infra/prometheus/prometheus.yml` (local), `prometheus.test.yml` y `prometheus.production.example.yml` no incluyen targets externos. Compose usa el archivo local por omisión; un operador puede apuntar `PROMETHEUS_CONFIG_HOST_FILE` a una configuración de producción revisada. Añadir sólo exporters existentes y comprobados. No se inventan IPs ni se considera que los servidores estén siendo scrapeados.
