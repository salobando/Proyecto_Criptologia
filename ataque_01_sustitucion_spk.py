"""
ATAQUE 01: Sustitución de Signed Prekey (SPK).

Ejecutar desde la raíz del proyecto:
    py -m ataques.ataque_01_sustitucion_spk

Requiere los módulos del proyecto dentro de la carpeta e2ee/.
La prueba sustituye la SPK pública de Bob por una clave falsa y comprueba
que Alice rechace el bundle porque la firma Ed25519 deja de ser válida.
"""
from __future__ import annotations

import base64
import secrets

from e2ee.cliente import Cliente
from e2ee.red import CanalSimulado
from e2ee.servidor import Servidor
from e2ee import primitivas as P


def b64(datos: bytes) -> str:
    return base64.b64encode(datos).decode("ascii")


def ejecutar_ataque() -> None:
    print("=" * 62)
    print("ATAQUE 01: SUSTITUCIÓN DE SIGNED PREKEY")
    print("=" * 62)

    servidor = Servidor()
    canal = CanalSimulado(servidor)
    alice = Cliente("alice", canal)
    bob = Cliente("bob", canal)

    try:
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        print("\n[+] Alice y Bob registrados correctamente.")

        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")

        # Guardar el método original y sustituir únicamente la SPK entregada.
        obtener_bundle_original = servidor.obtener_bundle
        clave_falsa = secrets.token_bytes(32)

        def bundle_manipulado(token, usuario):
            bundle = obtener_bundle_original(token, usuario)
            if usuario == "bob":
                print("[!] Atacante interceptando el bundle de Bob...")
                bundle["spk"] = b64(clave_falsa)
                print("[!] Signed Prekey reemplazada.")
            return bundle

        servidor.obtener_bundle = bundle_manipulado

        print("\n[*] Alice intenta establecer una sesión con Bob...")
        try:
            alice.enviar("bob", "Mensaje de prueba")
            print("[ERROR] El ataque no fue detectado.")
            print("La sesión no debería haberse establecido.")
        except P.AutenticacionFallida:
            print("\n[OK] ATAQUE DETECTADO.")
            print("La firma de la SPK no es válida.")
            print("Alice rechazó el establecimiento de la sesión.")
        finally:
            servidor.obtener_bundle = obtener_bundle_original

    finally:
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar_ataque()
