# Ataques sobre TCP (capturables en Wireshark)

Scripts de *red team* que ejercen el modelo de amenazas (sección 6 del diseño)
**sobre el transporte TCP real** en `127.0.0.1`. A diferencia de
`ataque_01..03` (que usan el canal en memoria y no generan tráfico de red),
estos cinco montan su propio servidor —o un proxy malicioso— en el puerto
**8765**, de modo que todo el intercambio cliente↔servidor se pueda capturar
en Wireshark con el filtro:

```
tcp.port == 8765
```

## Los cinco ataques

| Script | Ataque | Mecanismo que lo detiene |
|---|---|---|
| `ataque_04_mitm_identidad.py` | MITM: el proxy sustituye la **clave de identidad** de Bob | Alerta de cambio de clave + safety number distinto |
| `ataque_05_modificacion_ciphertext.py` | El proxy **altera un byte** del `ct` en tránsito | Falla la etiqueta ChaCha20-Poly1305 (AEAD) |
| `ataque_06_replay.py` | El atacante **reinyecta** un `enviar` capturado | Contador en el AD + registro de mensajes recibidos |
| `ataque_07_escucha_pasiva.py` | Espía pasivo / **vuelco de la BD** | Solo ve ciphertext, claves públicas y hashes |
| `ataque_08_suplantacion_remitente.py` | **Suplantar** al remitente / usar token ajeno o ausente | El servidor liga el envío a la sesión; cada buzón es privado |

`ataque_04` y `ataque_05` levantan un **proxy** en 8765 que reenvía a un
servidor honesto interno en 8766. Los otros tres levantan el servidor
directamente en 8765. Los cinco crean cuentas nuevas en una BD en memoria, así
que no tocan `servidor.db`.

## Cómo ejecutar

Desde la raíz del proyecto, con la dependencia instalada (`pip install -r requirements.txt`):

```powershell
python ataque_04_mitm_identidad.py
python ataque_05_modificacion_ciphertext.py
python ataque_06_replay.py
python ataque_07_escucha_pasiva.py
python ataque_08_suplantacion_remitente.py
```

> **Importante:** cada script monta su propio servidor/proxy en el puerto 8765.
> Si ya tiene un `servidor_tcp.py` en marcha, **ciérrelo antes** (si no, el
> script aborta con un mensaje indicándolo). Para usar otro puerto sin tocar el
> servidor existente:
>
> ```powershell
> $env:ATAQUE_PUERTO='18765'; $env:ATAQUE_PUERTO_REAL='18766'; python ataque_06_replay.py
> ```
>
> (en ese caso el filtro de Wireshark sería `tcp.port == 18765`).

## Capturar en Wireshark

1. **Instalar Npcap con soporte de loopback.** El tráfico es a `127.0.0.1`.
   En Windows hace falta Npcap instalado marcando *«Support loopback traffic»*;
   aparecerá un adaptador **«Npcap Loopback Adapter» / «Adapter for loopback traffic capture»**.
2. En Wireshark, seleccionar ese adaptador de loopback y empezar la captura.
3. Poner en la barra de filtro: `tcp.port == 8765` y pulsar Enter.
4. Ejecutar uno de los scripts. En la captura verá las líneas JSON
   (`registrar`, `login`, `obtener_bundle`, `enviar`, `recibir`). Para leer el
   contenido completo de un paquete: clic derecho sobre uno → *Follow → TCP Stream*.

Qué observar en cada caso:

* **04/05:** el sobre modificado por el proxy viaja por la red, pero el cliente
  destino lo rechaza (no hay texto en claro en ningún paquete).
* **06:** el mismo sobre (idéntico `sid`/`ctr`/`ct`) aparece **dos veces**; la
  segunda es la reinyección del atacante.
* **07:** el campo `ct` es siempre base64 de bytes aleatorios; el texto en claro
  no aparece en ningún paquete. *(Nota de laboratorio: el token y la contraseña
  sí son visibles porque este transporte no usa TLS — limitación ya documentada
  en el README principal; el contenido E2EE seguiría cifrado también bajo TLS.)*
* **08:** las peticiones de Mallory viajan, pero el servidor responde
  `{"ok": false, ...}`.
