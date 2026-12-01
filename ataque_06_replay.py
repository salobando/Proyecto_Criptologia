"""
ATAQUE 06: Replay — reenvío de un mensaje antiguo (sobre TCP real).

(Fila 4 de la tabla del modelo de amenazas:
 «Un atacante reenvía un mensaje antiguo (replay)»
  -> lo detiene: contador en los datos asociados y registro de mensajes recibidos.)

El atacante captura la petición `enviar` legítima que Alice manda al servidor y,
más tarde, la reinyecta por su propio socket TCP al puerto 8765. El servidor,
que solo retransmite, vuelve a guardar el sobre en el buzón; pero el cliente de
Bob rechaza el duplicado porque su contador (`ctr`) ya fue consumido.

Ejecutar desde la raíz del proyecto:
    python ataque_06_replay.py

Captura en Wireshark:  tcp.port == 8765  (se ve el mismo sobre dos veces)
"""
from __future__ import annotations

import copy
import json
import socket
import time

from e2ee.cliente import Cliente
from e2ee.red_tcp import CanalTCP

from ataque_util import PUERTO, arrancar_servidor, banner


def _reinyectar(args: dict) -> str:
    """Abre un socket TCP propio al puerto 8765 y reenvía el `enviar` capturado."""
    s = socket.create_connection(("127.0.0.1", PUERTO), timeout=10)
    try:
        f = s.makefile("rw", encoding="utf-8", newline="\n")
        f.write(json.dumps({"metodo": "enviar", "args": args}) + "\n")
        f.flush()
        return f.readline().strip()
    finally:
        s.close()


def ejecutar() -> None:
    banner("ATAQUE 06: REPLAY (REENVÍO DE UN MENSAJE ANTIGUO)")

    captura: dict = {}

    def al_enviar(metodo: str, args: dict) -> None:
        if metodo == "enviar" and not captura:
            captura.update(copy.deepcopy(args))  # el atacante copia el sobre + token
            print("[!] Atacante: petición 'enviar' capturada del tráfico.")

    servidor, srv = arrancar_servidor()
    time.sleep(0.2)
    try:
        alice = Cliente("alice", CanalTCP(puerto=PUERTO, al_enviar=al_enviar))
        bob = Cliente("bob", CanalTCP(puerto=PUERTO))
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")
        print(f"\n[+] Alice y Bob registrados y autenticados (TCP {PUERTO}).")

        print("\n[*] Alice envía un mensaje legítimo a Bob.")
        alice.enviar("bob", "Transferencia de 10 pesos")

        print("\n[*] Bob recibe el mensaje original:")
        for m in bob.recibir():
            print(f"    <- {m['texto']}")

        if not captura:
            print("\n[ERROR] No se capturó ninguna petición 'enviar'.")
            return

        print(f"\n[!] El atacante REINYECTA la misma petición por TCP {PUERTO}...")
        print(f"    Respuesta del servidor (solo retransmite): {_reinyectar(captura)}")

        print("\n[*] Bob vuelve a consultar su buzón:")
        antes = len(bob.rechazados)
        repetidos = bob.recibir()
        rechazados = bob.rechazados[antes:]
        if not repetidos and rechazados:
            print("\n[OK] ATAQUE REPLAY DETECTADO.")
            print(f"    Motivo del rechazo: {rechazados[-1]['motivo']}")
            print("    El contador ya consumido impide procesar el duplicado.")
        else:
            print("\n[ERROR] Se procesó un mensaje repetido; revise el anti-replay.")
            print(f"    repetidos={repetidos}  rechazados={rechazados}")
    finally:
        srv.shutdown()
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar()
