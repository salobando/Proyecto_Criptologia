"""
ATAQUE 05: Modificación del texto cifrado en tránsito (sobre TCP real).

(Fila 3 de la tabla del modelo de amenazas:
 «Un atacante modifica un byte del texto cifrado en tránsito»
  -> lo detiene: falla la verificación de la etiqueta ChaCha20-Poly1305.)

Un proxy malicioso intercepta el `enviar` de Alice y voltea un bit del campo
`sobre.ct`. Cuando Bob descarga el mensaje, el descifrado AEAD falla y el sobre
se rechaza (queda en `bob.rechazados`): el contenido alterado nunca se muestra.

Nota: corrige el error de `ataque_02`, que buscaba `args["ct"]` cuando el
ciphertext viaja en `args["sobre"]["ct"]`.

Ejecutar desde la raíz del proyecto:
    python ataque_05_modificacion_ciphertext.py

Captura en Wireshark:  tcp.port == 8765
"""
from __future__ import annotations

import base64
import time

from e2ee.cliente import Cliente
from e2ee.red_tcp import CanalTCP

from ataque_util import PUERTO, arrancar_proxy, banner


def ejecutar() -> None:
    banner("ATAQUE 05: MODIFICACIÓN DEL TEXTO CIFRADO EN TRÁNSITO")

    estado = {"alterado": False}

    def tamper(metodo: str, args: dict) -> dict:
        if (not estado["alterado"] and metodo == "enviar"
                and isinstance(args.get("sobre"), dict)
                and isinstance(args["sobre"].get("ct"), str)):
            raw = bytearray(base64.b64decode(args["sobre"]["ct"]))
            if raw:
                raw[len(raw) // 2] ^= 0x01  # voltea un bit a mitad del ciphertext
                args["sobre"]["ct"] = base64.b64encode(bytes(raw)).decode("ascii")
                estado["alterado"] = True
                print("[!] Proxy: un byte del ciphertext fue alterado en tránsito.")
        return args

    servidor, srv_real, srv_proxy = arrancar_proxy(tamper_peticion=tamper)
    time.sleep(0.2)
    try:
        alice = Cliente("alice", CanalTCP(puerto=PUERTO))
        bob = Cliente("bob", CanalTCP(puerto=PUERTO))
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")
        print(f"\n[+] Alice y Bob registrados y autenticados (TCP {PUERTO}).")

        print("\n[*] Alice envía: «Transferencia de 10 pesos»")
        alice.enviar("bob", "Transferencia de 10 pesos")

        print("\n[*] Bob descarga su buzón e intenta descifrar...")
        antes = len(bob.rechazados)
        mensajes = bob.recibir()
        rechazados = bob.rechazados[antes:]

        if estado["alterado"] and not mensajes and rechazados:
            print("\n[OK] ATAQUE DETECTADO.")
            print(f"    Motivo del rechazo: {rechazados[-1]['motivo']}")
            print("    ChaCha20-Poly1305 detectó la alteración; Bob no vio el contenido.")
        else:
            print("\n[ERROR] Comportamiento inesperado; revise el proxy.")
            print(f"    mensajes={mensajes}  rechazados={rechazados}")
    finally:
        srv_proxy.shutdown()
        srv_real.shutdown()
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar()
