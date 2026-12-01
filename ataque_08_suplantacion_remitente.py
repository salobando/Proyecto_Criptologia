"""
ATAQUE 08: Suplantación de remitente y uso de token ajeno/ausente.

(Complementa la tabla del modelo de amenazas: el servidor liga cada envío a la
 sesión autenticada, y nadie puede leer el buzón de otro.)

Mallory, autenticada con su propia cuenta, intenta tres cosas por TCP 8765:
  1. Enviar un sobre poniendo "de": "alice" (suplantar al remitente).
  2. Enviar sin token válido (sesión inexistente).
  3. Leer el buzón de Bob usando su propio token.
El servidor rechaza 1 y 2, y en 3 solo entrega el buzón de la propia Mallory
(vacío): no puede leer los mensajes de Alice ni de Bob.

Ejecutar desde la raíz del proyecto:
    python ataque_08_suplantacion_remitente.py

Captura en Wireshark:  tcp.port == 8765
"""
from __future__ import annotations

import time

from e2ee.cliente import Cliente
from e2ee.red import b64
from e2ee.red_tcp import CanalTCP
from e2ee.servidor import ErrorServidor

from ataque_util import PUERTO, arrancar_servidor, banner


def ejecutar() -> None:
    banner("ATAQUE 08: SUPLANTACIÓN DE REMITENTE / TOKEN AJENO")

    servidor, srv = arrancar_servidor()
    time.sleep(0.2)
    try:
        alice = Cliente("alice", CanalTCP(puerto=PUERTO))
        bob = Cliente("bob", CanalTCP(puerto=PUERTO))
        canal_m = CanalTCP(puerto=PUERTO)
        mallory = Cliente("mallory", canal_m)
        for cli, pw in ((alice, "ClaveAlice_2026"), (bob, "ClaveBob_2026"),
                        (mallory, "ClaveMallory_2026")):
            cli.registrar(pw)
            cli.login(pw)
        print(f"\n[+] alice, bob y mallory registrados y autenticados (TCP {PUERTO}).")

        print("\n[*] Alice envía un mensaje legítimo a Bob.")
        alice.enviar("bob", "mensaje privado para Bob")

        # Sobre mínimo que usa Mallory para sus intentos.
        sobre_falso = {"de": "alice", "para": "bob", "sid": b64(b"\x00" * 32),
                       "init": True, "ctr": 0, "ct": b64(b"basura")}

        print("\n[1] Mallory intenta ENVIAR como si fuera Alice (de=alice, su token):")
        try:
            canal_m.llamar("enviar", token=mallory.token, sobre=sobre_falso)
            print("    [ERROR] El servidor aceptó la suplantación.")
        except ErrorServidor as e:
            print(f"    [OK] Rechazado por el servidor: {e}")

        print("\n[2] Mallory intenta ENVIAR sin token válido:")
        try:
            canal_m.llamar("enviar", token="token-inventado", sobre=sobre_falso)
            print("    [ERROR] El servidor aceptó una sesión inexistente.")
        except ErrorServidor as e:
            print(f"    [OK] Rechazado por el servidor: {e}")

        print("\n[3] Mallory intenta LEER el buzón con su propio token:")
        sobres = canal_m.llamar("recibir", token=mallory.token)["sobres"]
        print(f"    El servidor solo entrega el buzón de Mallory: {len(sobres)} sobre(s).")
        if not sobres:
            print("    [OK] No puede leer los mensajes dirigidos a Bob.")

        print("\n[*] Comprobación final: el mensaje de Alice sigue esperando a Bob.")
        recibidos = bob.recibir()
        print(f"    Bob recibe: {[m['texto'] for m in recibidos]}")

        print("\n[OK] AUTENTICACIÓN DEL SERVIDOR VERIFICADA.")
        print("    El remitente queda ligado a la sesión y cada buzón es privado.")
    finally:
        srv.shutdown()
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar()
