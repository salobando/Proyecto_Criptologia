"""
ATAQUE 02: Modificación del texto cifrado.

Ejecutar desde la raíz del proyecto:
    py -m ataques.ataque_02_modificacion_ciphertext

La prueba intercepta el envío, modifica un byte del ciphertext y verifica
que ChaCha20-Poly1305 detecte la alteración al intentar descifrarlo.
"""
from __future__ import annotations

import base64

from e2ee.cliente import Cliente
from e2ee.red import CanalSimulado
from e2ee.servidor import Servidor


def modificar_ciphertext(valor):
    """Modifica un byte de un ciphertext representado como Base64."""
    try:
        original = base64.b64decode(valor.encode("ascii"), validate=True)
        if not original:
            return valor
        alterado = bytearray(original)
        alterado[len(alterado) // 2] ^= 0x01
        return base64.b64encode(bytes(alterado)).decode("ascii")
    except (ValueError, UnicodeEncodeError, AttributeError):
        # Si el campo no está en Base64, no se modifica.
        return valor


def ejecutar_ataque() -> None:
    print("=" * 62)
    print("ATAQUE 02: MODIFICACIÓN DEL TEXTO CIFRADO")
    print("=" * 62)

    servidor = Servidor()
    estado = {"modificado": False}

    def interceptor(metodo, argumentos):
        # Los mensajes cifrados del proyecto viajan como el campo "ct".
        if not estado["modificado"] and isinstance(argumentos.get("ct"), str):
            print("[!] Atacante interceptando el mensaje...")
            argumentos["ct"] = modificar_ciphertext(argumentos["ct"])
            estado["modificado"] = True
            print("[!] Se modificó un byte del texto cifrado.")
            print("[!] El mensaje alterado continúa hacia el servidor.")
        return argumentos

    canal = CanalSimulado(servidor, interceptor=interceptor)
    alice = Cliente("alice", canal)
    bob = Cliente("bob", canal)

    try:
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        print("\n[+] Alice y Bob registrados correctamente.")

        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")

        print("\n[*] Alice intenta enviar un mensaje a Bob...")
        alice.enviar("bob", "Transferencia de prueba de 10 pesos")

        print("\n[*] Bob intenta recibir y descifrar el mensaje...")
        rechazados_antes = len(bob.rechazados)
        mensajes = bob.recibir()
        rechazados_despues = len(bob.rechazados)

        if estado["modificado"] and not mensajes and rechazados_despues > rechazados_antes:
            print("\n[OK] ATAQUE DETECTADO CORRECTAMENTE.")
            print("La autenticación del mensaje falló.")
            print("ChaCha20-Poly1305 detectó la modificación.")
            print("Bob rechazó el mensaje y no mostró su contenido.")
        elif not estado["modificado"]:
            print("\n[ERROR] No se encontró el campo 'ct' para modificar.")
            print("Revisa el nombre del campo usado por e2ee/cliente.py.")
        else:
            print("\n[AVISO] La prueba terminó, pero revisa la bandeja y los")
            print("mensajes rechazados para confirmar el comportamiento.")

    finally:
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar_ataque()
