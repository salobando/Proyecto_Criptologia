"""
ATAQUE 07: Escucha pasiva — vuelco del tráfico / de la base de datos.

(Fila 5 de la tabla del modelo de amenazas:
 «Se vuelca la base de datos del servidor»
  -> defensa: solo se obtienen textos cifrados y claves públicas.)

Un espía pasivo observa todo lo que cruza el puerto 8765 (lo mismo que capturaría
Wireshark). Este script imprime cada línea JSON que viaja por el socket y, al
final, vuelca lo que el servidor guarda en su base de datos. Se comprueba que el
atacante NO obtiene el texto en claro: solo claves públicas, hashes y ciphertext.

Observación de seguridad: en este transporte de laboratorio el token de sesión y
la contraseña viajan visibles. Por eso una red real exige TLS/WSS (limitación ya
documentada en el README). El contenido E2EE, en cambio, sigue cifrado con o sin
TLS.

Ejecutar desde la raíz del proyecto:
    python ataque_07_escucha_pasiva.py

Captura en Wireshark:  tcp.port == 8765   (verá exactamente estas mismas líneas)
"""
from __future__ import annotations

import base64
import json
import time

from e2ee.cliente import Cliente
from e2ee.red_tcp import CanalTCP

from ataque_util import PUERTO, arrancar_servidor, banner

SECRETO = "El PIN de la caja fuerte es 4719"


def _sniff(sentido: str):
    def hook(metodo: str, datos) -> None:
        txt = json.dumps(datos, ensure_ascii=False)
        print(f"    [sniffer {sentido}] {metodo}: {txt[:160]}")
    return hook


def ejecutar() -> None:
    banner("ATAQUE 07: ESCUCHA PASIVA (SNIFFER / VUELCO DE BD)")

    servidor, srv = arrancar_servidor()
    time.sleep(0.2)
    try:
        canal_a = CanalTCP(puerto=PUERTO, al_enviar=_sniff("->"), al_recibir=_sniff("<-"))
        alice = Cliente("alice", canal_a)
        bob = Cliente("bob", CanalTCP(puerto=PUERTO))
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")

        print("\n[*] Tráfico observado por el espía mientras Alice envía el secreto:")
        print(f'    (texto real = "{SECRETO}")\n')
        alice.enviar("bob", SECRETO)

        print("\n[*] El espía intenta leer el ciphertext capturado...")
        volcado = servidor.volcado_bd()
        ct_b64 = volcado["buzon"][0]["ct"]
        crudo = base64.b64decode(ct_b64)
        print(f"    ct (base64) = {ct_b64[:60]}...")
        print(f"    bytes       = {crudo[:24].hex()}...  (ruido indistinguible, NO es texto)")
        if SECRETO.encode() not in crudo:
            print("    -> El texto en claro NO aparece en el ciphertext.")

        print("\n[*] Vuelco de la base de datos del servidor (lo que robaría el atacante):")
        u = volcado["usuarios"][0]
        print(f"    usuarios: solo sal + hash Argon2id + bundle PÚBLICO")
        print(f"      hash_argon2id = {u['hash_argon2id'][:48]}...  (no es la contraseña)")
        print(f"      bundle.ik_dh  = {u['bundle']['ik_dh'][:48]}...  (clave PÚBLICA)")
        print(f"    buzon: {len(volcado['buzon'])} sobre(s), SIN clave privada ni texto plano.")

        # Verificación objetiva: el secreto no está en NINGUNA parte del vuelco.
        if SECRETO not in json.dumps(volcado):
            print("\n[OK] CONFIDENCIALIDAD PRESERVADA.")
            print("    Con el tráfico y la BD completos, el atacante no recupera el mensaje.")
        else:
            print("\n[ERROR] El texto en claro apareció en el vuelco.")
    finally:
        srv.shutdown()
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar()
