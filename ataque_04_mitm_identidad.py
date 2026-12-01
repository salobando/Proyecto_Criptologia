"""
ATAQUE 04: MITM — sustitución de la clave de IDENTIDAD de Bob.

(Fila 2 de la tabla del modelo de amenazas:
 «El servidor sustituye también la clave de identidad de B»
  -> lo detiene: cambio del safety number y alerta al usuario.)

Un servidor/proxy malicioso se coloca entre los clientes y el servidor honesto.
Cuando Alice vuelve a pedir el bundle de Bob, el proxy le entrega una identidad
FALSA (con una firma Ed25519 válida, pero fabricada con las claves del atacante).
El cliente de Alice ya tenía fijada (TOFU) la identidad real de Bob, así que
detecta el cambio y lanza `AlertaCambioDeClave` sin establecer la sesión.

Ejecutar desde la raíz del proyecto:
    python ataque_04_mitm_identidad.py

Captura en Wireshark:  tcp.port == 8765   (pata cliente <-> proxy malicioso)
"""
from __future__ import annotations

import time

from e2ee import primitivas as P
from e2ee.cliente import AlertaCambioDeClave, Cliente
from e2ee.red import b64
from e2ee.red_tcp import CanalTCP

from ataque_util import PUERTO, arrancar_proxy, banner


def _bundle_falso_de_bob() -> dict:
    """Identidad maliciosa de «bob»: claves del atacante, firma coherente."""
    ik_f_priv, ik_f_pub = P.ed25519_generar()
    _ik_dh_priv, ik_dh_pub = P.x25519_generar()
    _spk_priv, spk_pub = P.x25519_generar()
    firma = P.firmar(ik_f_priv, P.datos_firmados_bundle("bob", ik_dh_pub, spk_pub))
    return {
        "usuario": "bob",
        "ik_firma": b64(ik_f_pub),
        "ik_dh": b64(ik_dh_pub),
        "spk": b64(spk_pub),
        "spk_firma": b64(firma),
    }


def ejecutar() -> None:
    banner("ATAQUE 04: MITM — SUSTITUCIÓN DE LA IDENTIDAD DE BOB")

    bundle_falso = _bundle_falso_de_bob()
    activo = {"on": False}

    def intervenir(metodo: str, args: dict, resp: dict) -> dict:
        if (activo["on"] and metodo == "obtener_bundle"
                and args.get("usuario") == "bob" and resp.get("ok")):
            resp["resultado"] = bundle_falso
            print("[!] Proxy MITM: entrega una IDENTIDAD FALSA de Bob a Alice.")
        return resp

    servidor, srv_real, srv_proxy = arrancar_proxy(intervenir_respuesta=intervenir)
    time.sleep(0.2)
    try:
        alice = Cliente("alice", CanalTCP(puerto=PUERTO))
        bob = Cliente("bob", CanalTCP(puerto=PUERTO))
        alice.registrar("ClaveAlice_2026")
        bob.registrar("ClaveBob_2026")
        alice.login("ClaveAlice_2026")
        bob.login("ClaveBob_2026")
        print(f"\n[+] Alice y Bob registrados y autenticados (TCP {PUERTO}).")

        print("\n[*] Primer mensaje legítimo: Alice fija (TOFU) la identidad REAL de Bob.")
        alice.enviar("bob", "Hola Bob, soy Alice")
        sn_real = alice.safety_number("bob")
        print(f"    Safety number con el Bob real: {sn_real}")

        print("\n[*] El atacante activa la sustitución de identidad...")
        activo["on"] = True
        try:
            alice.enviar("bob", "¿Nos vemos a las 5?")
            print("[ERROR] El ataque NO fue detectado (no debería pasar).")
        except AlertaCambioDeClave as e:
            print("\n[OK] ATAQUE DETECTADO.")
            print(f"    {e}")
            print("    La identidad fijada no coincide con la entregada por el servidor.")
            print("    Al comparar el safety number por un canal externo, Alice y Bob")
            print("    verían números distintos: el MITM queda al descubierto.")
    finally:
        srv_proxy.shutdown()
        srv_real.shutdown()
        servidor.bd.close()

    print("\n" + "=" * 62)
    print("FIN DE LA PRUEBA")
    print("=" * 62)


if __name__ == "__main__":
    ejecutar()
