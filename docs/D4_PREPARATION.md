# ETAPA D4 — Preparación del relay Wazuh Indexer

**Estado: preparado en repositorio; no desplegado.** No se conectó Sentinel a producción. No se modificó Ubuntu, Wazuh, certificados, UFW/nftables, Tailscale, puertos ni bases de datos.

## Flujo y piezas locales

```mermaid
flowchart LR
  API[FastAPI\nDocker: API_IP] -->|HTTPS/SNI SAN_DNS:19200| Relay[Relay socat\nUbuntu: GATEWAY:19200\nACL API_IP/32]
  Relay -->|TCP passthrough| Indexer[Wazuh Indexer\n127.0.0.1:9200]
```

- `docker-compose.yml`: red bridge `wazuh_relay` con IPAM configurable; sólo `api` es miembro, con IP fija. `extra_hosts` resuelve `WAZUH_INDEXER_TLS_NAME` al gateway. No hay puertos Docker nuevos ni `network_mode: host`.
- `.env.example`: documenta las variables relay y CA. Las IP/CIDR son ejemplos y deben reemplazarse tras auditar rutas Docker, host, LAN y Tailscale.
- `infra/systemd/sentinel-wazuh-indexer-relay.service.example`: plantilla `socat`, ejecuta como `nobody`, escucha en gateway/19200, filtra API `/32`, reenvía a loopback/9200, limita procesos y aplica sandbox systemd. No activa logging de tráfico ni contiene credenciales.
- `infra/wazuh-ca/README.md`: admite sólo certificados CA públicos. Los archivos de certificados quedan ignorados por Git y se montan RO en `/run/sentinel-ca`.
- Compose pasa variables explícitas por servicio: DB no recibe variables/credenciales Wazuh. API recibe las configuraciones de integración. Los secretos siguen en `.env` y no se incorporan a la imagen.

## TLS: requisito bloqueante conocido

El certificado actual del Indexer se reportó con SAN únicamente `IP Address:127.0.0.1`; no valida `wazuh-indexer.sentinel.internal`. El nombre que usa la URL debe aparecer literalmente en el SAN DNS del certificado que presenta Indexer. Mantener `WAZUH_INDEXER_CA_BUNDLE` apuntando al bundle de CA confiable montado dentro del contenedor. TLS verifica cadena y hostname de extremo a extremo; el relay no termina TLS. No usar `verify=False`, certificados autofirmados no confiables ni URL HTTP.

En una etapa operativa futura y autorizada, el administrador Wazuh debe generar/emitir un certificado de servicio con el SAN requerido usando la CA existente autorizada, preservar SANs aún necesarios, validar cadena y hostname en staging, respaldar certificado/clave activos y aplicar el cambio sólo en ventana controlada según procedimiento oficial Wazuh. No copiar la clave privada CA a Sentinel. D4 no genera ni instala certificados.

En D4.1 se añadió una prueba TLS loopback con CA y certificado efímeros. El SAN del certificado contiene `wazuh-indexer.sentinel.internal`; con esa CA y hostname la petición pasa, la CA confiable con otro hostname falla y una CA no confiable falla. En los tres casos la validación permanece habilitada (`CERT_REQUIRED` y `check_hostname=True`). `Settings` y `WazuhIndexerClient.from_settings` rechazan URL no HTTPS, hostname distinto al TLS name, puerto diferente de 19200 o credenciales embebidas antes de abrir conexión.

## Auditoría requerida antes de asignar valores

En Ubuntu, recolectar sólo datos no secretos: `ip -brief -4 address`, `ip -4 route`, `docker network ls`, `docker compose ps`, redes del contenedor API, `ss -lntp`, `ufw status verbose`, estado de nftables y SAN del certificado Indexer. No imprimir `.env`, contraseñas, tokens, claves privadas ni respuestas con credenciales. Confirmar que el CIDR de `WAZUH_RELAY_SUBNET` no se solapa con rutas existentes; documentar gateway, IP estática API, bridge/interfaz y el nombre SAN. El Indexer debe continuar escuchando sólo en 127.0.0.1:9200.

Verificar roles por separado, sin exponer secretos: cuenta Wazuh API con lectura de estado/agentes/inventario; cuenta Indexer con permisos de búsqueda/lectura restringidos a `wazuh-alerts-*`. Nada de Sentinel necesita permisos de escritura o administración.

## Instalación futura (no ejecutar como parte de D4)

Sólo tras revisión y aprobación de valores finales, de certificado y firewall:

1. Instalar `socat` desde el repositorio Ubuntu aprobado. Completar los marcadores de la plantilla; no cambiar `bind`, `range` ni el destino loopback por valores amplios.
2. Revisar el unit resultante y su sandbox; instalarlo como `/etc/systemd/system/sentinel-wazuh-indexer-relay.service`, luego `systemctl daemon-reload` y habilitar/iniciar en una ventana aprobada.
3. Si la política firewall existente requiere regla explícita, añadir una regla de entrada limitada a interfaz bridge, IP API `/32`, gateway y TCP/19200. No activar UFW si está inactivo y no permitir rangos amplios.
4. Comprobar `ss -lntp` (únicamente gateway:19200 y el Indexer loopback:9200), estado systemd y health de API. Desde API, probar validación TLS con CA y SAN correctos; verificar que un cliente no autorizado no pueda conectar.
5. Operar D3 sólo en una ejecución manual autorizada, con cuenta Indexer de sólo lectura y ventana/rango revisados.

### Reversión futura

Detener y deshabilitar únicamente el relay (`systemctl disable --now sentinel-wazuh-indexer-relay.service`), borrar la regla exacta de firewall si se creó, retirar el unit instalado y ejecutar `systemctl daemon-reload`. Retirar del Compose de API sólo la red relay, `extra_hosts` y volumen CA si se revierte esa preparación; recrear únicamente API. Confirmar ausencia de listener 19200. No usar `docker compose down -v`; no borrar backups, datos ni certificados Wazuh, y no modificar el bind/servicio del Indexer.

## Riesgos y pendientes

1. **Bloqueante:** emitir/validar certificado Indexer con SAN DNS y CA confiable; actual cert no coincide.
2. **Bloqueante:** auditar en el Ubuntu real rutas, redes Docker, IPAM, firewall efectivo e interfaz; valores `.env.example` no están aprobados.
3. **Pendiente:** instalar/probar relay y filtro desde la IP API y negar desde otros orígenes; imposible validarlo desde este Windows sin Docker Engine/Ubuntu.
4. **Pendiente:** verificar identidades y permisos de mínimo privilegio en Wazuh API e Indexer.
5. **Pendiente:** aplicar la configuración Compose en entorno aislado y ejecutar pruebas de red/TLS; Docker Desktop no estaba disponible durante esta preparación.

## Rollback de cambios locales

Este checkout no tiene metadatos `.git`, por lo que no hay `git diff`/revert disponibles. Los archivos locales son editables y no han tocado servicios ni datos. Revisar manualmente los archivos enumerados en el informe de entrega antes de incorporarlos a un checkout versionado.

## Recuperar control de versiones

No ejecutar `git init` en esta carpeta ni sobrescribirla con un `clone`. Primero localizar el repositorio remoto o el checkout original con su `.git` y comprobarlo con `git rev-parse --show-toplevel`, `git status --short` y `git log -1 --oneline`. Si este directorio provino de un ZIP/copia sin metadatos, clonar el remoto verificado a una carpeta hermana nueva, revisar su rama/commit y comparar cada archivo cambiado antes de trasladar los cambios locales. Mantener una copia de seguridad de esta carpeta hasta comprobar que el diff esperado y el historial están presentes. Si no existe un remoto/historial verificable, pedir al responsable del repositorio su URL y rama antes de restablecer el vínculo; no inventar origen ni historial.
