# Arquitectura de despliegue propuesta

## Estado

El checkout está adaptado localmente a Wazuh por sockets Unix y a TLS por identidades IP/localhost. No se inició Compose ni se instaló/arrancó el relay. El certificado API de Sentinel y la red/subred reales de Ubuntu aún deben inspeccionarse; no se afirma que web→API esté listo. No se cambiaron Wazuh, firewall, certificados, Tailscale, bases de datos ni volúmenes.

## Flujo

```mermaid
flowchart LR
  Admin[Administrador en Tailnet] -->|HTTPS privado| Serve[Tailscale Serve en host]
  Agent[Agentes Sentinel remotos] -->|HTTPS + token individual| Serve
  Serve -->|127.0.0.1:3000| Web[Next.js standalone]
  Serve -->|127.0.0.1:8443 TLS validado| API[FastAPI HTTPS]
  Web -->|HTTPS + CA + SAN IP| API
  API -->|API PostgreSQL interna| PG[(PostgreSQL)]
  API -->|API ClickHouse interna| CH[(ClickHouse)]
  API -->|AF_UNIX → TLS https://localhost:55000| Relay[Relay host sin listener TCP]
  API -->|AF_UNIX → TLS https://127.0.0.1:9200| Relay
  Relay -->|TCP loopback:55000| WAPI[Wazuh Manager API nativa]
  Relay -->|TCP loopback:9200| Idx[Wazuh Indexer nativo]
  Prom[Prometheus independiente]
```

## Redes, sockets y puertos

- `api_postgres` y `api_clickhouse` son `internal: true` y separan API de cada base. `web_api` también es interna, con IPAM estática auditada para que el certificado Sentinel use SAN IP y Next.js valide TLS sin un nombre DNS. Ninguna IP/subred de ejemplo es configuración aprobada.
- El API es el único servicio Compose que monta el directorio de sockets Wazuh (`/run/wazuh-relay`), en modo sólo lectura y con el GID host del grupo dedicado. El directorio host será `0750`; sockets `0660`. El relay reenvía sólo a `127.0.0.1:55000` y `127.0.0.1:9200`, no termina TLS ni registra datos.
- Tailscale sigue siendo la vía de entrada remota para administradores/agentes: Compose conserva bindings host `127.0.0.1:3000` y `127.0.0.1:8443`. Las conexiones Wazuh salientes no pasan por Tailscale. La configuración Serve/ACL real no se modificó.
- PostgreSQL `127.0.0.1:5433`, ClickHouse `127.0.0.1:8124` y Prometheus `127.0.0.1:9090` siguen en loopback. No se publican 55000, 9200 ni puertos relay.
- El operador informó Indexer en `127.0.0.1:9200`, certificado IP SAN `127.0.0.1` y CA válida. Informó Manager API en `0.0.0.0:55000` y `[::]:55000`, certificado SAN DNS `localhost` y verificación local correcta. El relay no agrega exposición; el listener wildcard existente hace necesario verificar la política firewall/rutas efectiva antes de declarar cerrado el acceso no autorizado.
- Volúmenes de datos PostgreSQL, ClickHouse y Prometheus se mantienen sin cambios. No se ejecutó Compose ni se tocaron volúmenes.

## TLS interno de Sentinel y acceso remoto

Next.js conecta a la IP estática de API en `web_api` mediante HTTPS. La CA se monta RO y Node verifica el IP SAN configurado. API healthcheck verifica HTTPS contra `127.0.0.1`. El certificado Sentinel necesita SAN IP `127.0.0.1` y el IP interno API elegido; su estado actual no fue inspeccionado. Tailscale Serve conserva el upstream `127.0.0.1:3000` para web y `https://127.0.0.1:8443` para agentes, que verifica SAN IP `127.0.0.1`. No se requiere `api.sentinel.internal` para tráfico web→API.

Antes de iniciar, auditar `SENTINEL_WEB_API_SUBNET`, gateway/IP, conflicto de redes, SAN/cadena API Sentinel y Tailscale Serve/ACL. Ningún contenedor ejecuta Tailscale. Los agentes remotos conservan su URL Tailscale y autenticación por token individual.

## Identidades y privilegios (D6.5.2.1)

PostgreSQL mantiene bootstrap sólo en servicio de base, runtime sólo en API y migrator sólo en el servicio manual. ClickHouse separa bootstrap/runtime/migrator; API sólo recibe runtime con SELECT/INSERT sobre `security_events`. Scripts automáticos de init sólo corren con volúmenes nuevos. Para datos existentes se requiere backup validado, inspección y reconciliación manual aprobada; cambiar `.env` no cambia los roles/grants.

## Wazuh

- Manager e Indexer permanecen nativos; no se instala Wazuh en Docker.
- D1 conserva JWT de lectura y URL de identidad `https://localhost:55000`; el socket UDS transporta TLS al listener local. CA corresponde al `server.crt` público autofirmado informado por el operador.
- D2 conserva Basic Auth de lectura y URL de identidad `https://127.0.0.1:9200`; UDS termina en TCP loopback del Indexer, con TLS validado por `/etc/wazuh-indexer/certs/root-ca.pem` (montaje público copiado/provisionado según procedimiento local).
- Ningún certificado Wazuh se modifica. No se cambian listener, firewall o servicios Wazuh. La API Manager wildcard reportada es un riesgo preexistente que requiere verificación de política host.

## Prometheus

Las configuraciones local/test/producción de ejemplo no incluyen targets externos. Añade sólo exporters existentes y comprobados, con revisión de egress separada.
