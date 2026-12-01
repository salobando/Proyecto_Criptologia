"""
ATAQUE 03: Replay (reenvío de mensajes).

Ejecutar desde la raíz del proyecto:
    py -m ataques.ataque_03_replay

La prueba captura la petición cifrada que Alice envía al servidor y la
reenvía una segunda vez. Bob debe recibir el mensaje una sola vez y el
servidor/cliente debe rechazar el duplicado.
"""
from __future__ import annotations

from e2ee.cliente import Cliente
from e2ee.red import CanalSimulado
from e2ee.servidor import Servidor


def ejecutar_ataque() -> None:
    print("=" * 62)
    print("ATAQUE 03: REPLAY (REENVÍO DE MENSAJES)")
    print("=" * 62)

    servidor = Servidor()
    captura = {"metodo": None, "argumentos": None, "guardado": False}

    def interceptor(metodo, argumentos):
        # Capturar la primera petición que transporte un ciphertext.
        if not captura["guardado"] and isinstance(argumentos.get("ct"), str):
            captura["metodo"] = metodo
            captura["argumentos"] = argumentos.copy()
            captura["guardado"] = True
            print("[!] Atacante interceptando el mensaje...")
            print("[!] Mensaje legítimo capturado.")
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

        print("\n[*] Alice envía un mensaje legítimo a Bob...")
        alice.enviar("bob", "Transferencia de prueba de 10 pesos")

        print("\n[*] Bob recibe el mensaje original...")
        recibidos = bob.recibir()
        if recibidos:
            print("[+] Mensaje recibido correctamente.")
            for mensaje in recibidos:
                print(f"    {mensaje['texto']}")
        else:
            print("[AVISO] Bob no recibió el mensaje original.")

        if not captura["guardado"]:
            print("\n[ERROR] No se pudo capturar la petición con el campo 'ct'.")
            print("Revisa el nombre del campo cifrado usado por el proyecto.")
            return

        print("\n[!] El atacante intenta reenviar el mensaje capturado...")
        try:
            # Se repite exactamente la misma petición interceptada.
            getattr(servidor, captura["metodo"])(**captura["argumentos"])
            print("[AVISO] El servidor aceptó la petición repetida.")
        except Exception as error:
            print("[OK] El servidor rechazó el reenvío:")
            print(f"    {type(error).__name__}: {error}")

        print("\n[*] Bob comprueba si hay mensajes duplicados...")
        repetidos = bob.recibir()

        if not repetidos:
            print("\n[OK] ATAQUE REPLAY DETECTADO.")
            print("El mensaje repetido no volvió a mostrarse.")
            print("No se procesó dos veces la misma información.")
        else:
            print("\n[ERROR] Se recibieron mensajes después del reenvío.")
            print("Revisa el control anti-replay y el identificador del mensaje.")

    finally:
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar_ataque()
