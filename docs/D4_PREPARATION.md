# D4.2 — Enlace local con Wazuh mediante sockets Unix

**Estado del checkout:** cliente, configuración y Compose adaptados localmente; no se instaló ni inició el relay en Ubuntu. No se cambiaron listeners, certificados, firewall, Wazuh, Tailscale, bases de datos ni volúmenes.

## Evidencia de los certificados Wazuh

Los resultados que el operador proporcionó para el host indican:

| Servicio | Listener existente | Identidad TLS | CA/validación reportada |
|---|---|---|---|
| Wazuh Manager API | `0.0.0.0:55000` y `[::]:55000` | SAN DNS `localhost` | Certificado autofirmado presentado igual al `server.crt`; verificación con ese certificado y `-verify_hostname localhost`: `Verify return code: 0 (ok)` |
| Wazuh Indexer | `127.0.0.1:9200` | SAN IP `127.0.0.1` | `/etc/wazuh-indexer/certs/root-ca.pem`; `-verify_ip 127.0.0.1`: `Verify return code: 0 (ok)` |

Estos resultados fueron compartidos por el operador; Sentinel no repitió la conexión desde Ubuntu. No se regenerará ni modificará ninguno de esos certificados.

## Flujo

```mermaid
flowchart LR
  API[FastAPI en Docker] -->|AF_UNIX, montaje RO y grupo dedicado| Relay[Relay local en Ubuntu]
  Relay -->|TCP sólo a 127.0.0.1:55000| Manager[Wazuh Manager API nativo]
  Relay -->|TCP sólo a 127.0.0.1:9200| Indexer[Wazuh Indexer nativo]
  Web[Next.js] -->|HTTPS con SAN IP del API| API
  TS[Tailscale Serve existente] -->|loopback host:3000/8443| Web
```

El relay abre dos sockets Unix bajo `/run/sentinel-wazuh-relay/` y reenvía bytes sin interpretar ni terminar TLS. No crea listeners TCP para Sentinel, no publica `55000`, `9200` ni puertos relay, y no requiere `network_mode: host`. API recibe el directorio como bind mount de sólo lectura y el GID suplementario del grupo relay; el directorio host es `0750` y cada socket `0660`. API puede conectarse, pero no crear ni borrar los sockets. El relay no recibe ni registra credenciales.

El destino TCP está fijado en el código a loopback y puertos Wazuh; no se toma de una URL proporcionada externamente:

- Manager API: URL HTTPS `https://localhost:55000`, socket `/run/wazuh-relay/wazuh-api.sock`. HTTPX usa `localhost` como identidad/SNI y comprueba el SAN DNS `localhost` y la CA configurada.
- Indexer: URL HTTPS `https://127.0.0.1:9200`, socket `/run/wazuh-relay/wazuh-indexer.sock`. HTTPX comprueba la IP contra el SAN IP `127.0.0.1` y la cadena con la CA configurada. No se cambia el Indexer a un SAN DNS.

`verify=False`, `CERT_NONE` y contextos con `check_hostname=False` se rechazan. La ruta Unix cambia el transporte de red, no la identidad TLS derivada de la URL. La prueba con sockets Unix requiere un sistema que soporte AF_UNIX; el entorno Windows actual carece de AF_UNIX en su runtime Python, así que esa prueba quedó omitida aquí y debe ejecutarse en Linux aislado antes de instalar el relay.

## Comunicación interna de Sentinel

Se quitó la dependencia de `api.sentinel.internal` para Next.js→FastAPI. `web_api` ahora asigna a la API una IP estática configurable dentro de una red interna y la URL HTTPS usa esa IP. El certificado TLS de Sentinel debe incluir SAN IP `127.0.0.1` (healthcheck y upstream local de Tailscale Serve) y el valor efectivo de `SENTINEL_API_CONTAINER_IP` (Next.js). **El SAN del certificado actual de Sentinel no se inspeccionó**, por lo que no se puede afirmar que web→API ya valide en Ubuntu. Antes de arrancar contenedores hay que inspeccionarlo y validar CA + ambos SAN. Esto no afecta los certificados Wazuh ni el endpoint Tailscale de usuarios/agentes.

Las variables de subnet/IP de `web_api` son ejemplos en `.env.example`; audítalas para evitar solapamientos con Docker, LAN, Tailscale y Azure. Este cambio reemplaza la IPAM de la antigua red relay TCP con una IPAM interna requerida para validar TLS web→API por IP.

## Exposición de Manager API existente

La salida del operador muestra que Manager API está enlazada a `0.0.0.0:55000` y `[::]:55000`. El nuevo relay se conecta a loopback y no añade exposición; sin embargo, tampoco elimina ese listener existente. La exposición efectiva depende de interfaces, rutas y firewall, que no se inspeccionaron en este checkout. No se tocó firewall ni configuración de Wazuh. Antes de declarar seguro el host, un administrador debe verificar desde el servidor que la política existente evita acceso no autorizado a 55000; cambiar bind/firewall queda fuera de esta etapa.

## Configuración Compose y variables

El Compose local quita `wazuh_relay`, `extra_hosts` y el montaje de IPAM relay. El único servicio que monta `/run/wazuh-relay` es `api`; el montaje es sólo lectura. Los puertos host de Sentinel permanecen enlazados a loopback, para que el Tailscale Serve existente pueda seguir reenviando dashboard y agentes según la configuración del host.

Al preparar manualmente `.env` en una ventana futura:

- Eliminar las variables antiguas `WAZUH_INDEXER_TLS_NAME`, `WAZUH_RELAY_SUBNET`, `WAZUH_RELAY_GATEWAY` y `WAZUH_RELAY_API_IP`.
- Definir `WAZUH_API_URL=https://localhost:55000`, `WAZUH_API_SOCKET_PATH=/run/wazuh-relay/wazuh-api.sock`, `WAZUH_INDEXER_URL=https://127.0.0.1:9200` y `WAZUH_INDEXER_SOCKET_PATH=/run/wazuh-relay/wazuh-indexer.sock`.
- Definir `WAZUH_SOCKET_HOST_DIR` como el directorio real de runtime del relay y `WAZUH_SOCKET_GID` como el GID verificado del grupo socket en Ubuntu; no copiar el GID ilustrativo sin comprobarlo.
- Mantener usuarios/contraseñas Wazuh y `WAZUH_API_CA_BUNDLE`/`WAZUH_INDEXER_CA_BUNDLE`. Mantener `WAZUH_CA_HOST_DIR` para montar sólo certificados públicos de confianza. Nunca montar una clave privada de Wazuh o CA.
- Definir `SENTINEL_WEB_API_SUBNET`, `SENTINEL_WEB_API_GATEWAY` y `SENTINEL_API_CONTAINER_IP` tras auditar el host. El certificado Sentinel debe incluir SAN IP para `127.0.0.1` y la IP API elegida.

El `.env` real no fue leído ni modificado. Sólo cambió la plantilla `.env.example`.

## Pasos pendientes en Ubuntu (no ejecutados)

1. Verificar que el certificado Sentinel vigente presenta ambos SAN IP y que la CA configurada lo valida tanto desde el contenedor API como desde web. Si no coincide, detener el arranque y presentar la renovación del certificado **Sentinel** como cambio separado; no tocar certificados Wazuh.
2. Auditar subnet/IPAM interna y escoger el GID del grupo dedicado. Crear usuario/grupo del relay con ese GID y copiar únicamente el certificado público de Manager API (`server.crt`) y la CA pública Indexer a un directorio de confianza sólo lectura. No leer ni copiar la clave privada de Wazuh.
3. Revisar `systemd-analyze verify` para `sentinel-wazuh-local-relay.service.example`, instalar el script en `/usr/local/libexec/` y el unit en `/etc/systemd/system/`; comprobar dueños/modos: runtime dir `0750`, sockets `0660`, grupo dedicado.
4. Instalar/arrancar el unit sólo en ventana expresamente autorizada. Confirmar con `ss -xl` que aparecen sólo los dos sockets Unix y que no se abrió un listener TCP del relay. Confirmar que cada destino sigue siendo loopback y validar los dos TLS handshakes desde la API con sus URLs de identidad originales.
5. Validar Tailscale Serve existente sin cambiar su configuración: dashboard a `127.0.0.1:3000`, ingestión remota a `127.0.0.1:8443`, y CA/SAN Sentinel verificados. La integración Wazuh interna usa sockets Unix y no depende de Tailscale.

## Pruebas locales

- Pruebas de configuración rechazan HTTP, destinos remotos, hostname/IP incorrectos, puertos incorrectos, credenciales embebidas y sockets faltantes.
- Pruebas del cliente mantienen `CERT_REQUIRED` y validación de identidad; se agregaron casos de CA no confiable e IP SAN incorrecto sobre el relay local cuando AF_UNIX está disponible.
- No se inició Compose, no se conectó a Wazuh real desde el código, no se ejecutaron migraciones y no se modificaron datos ni servicios.
