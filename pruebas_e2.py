"""
Pruebas de humo de la entrega E2 (flujo básico + propiedades criptográficas
mínimas). Los scripts de ataque completos pertenecen a la entrega E5.

Ejecutar:  python pruebas_e2.py
"""
import os
import secrets
import sys
import tempfile
import time
import unittest

from e2ee import primitivas as P
from e2ee.almacen import ContrasenaIncorrecta
from e2ee.cliente import AlertaCambioDeClave, Cliente, ErrorProtocolo
from e2ee.red import CanalSimulado, b64, unb64
from e2ee.servidor import ErrorServidor, Servidor

# Contraseñas aleatorias por ejecución: nunca se escriben secretos en el repo
PW = {u: secrets.token_urlsafe(12) for u in ("alice", "bob", "carol")}


def montar(*usuarios):
    srv = Servidor()
    canal = CanalSimulado(srv)
    cs = {}
    for u in usuarios:
        c = Cliente(u, canal)
        c.registrar(PW[u])
        c.login(PW[u])
        cs[u] = c
    return srv, canal, cs


class _BasePrueba(unittest.TestCase):
    def setUp(self):
        super().setUp()
        self._notas: list[str] = []

    def _nota(self, texto: str) -> None:
        self._notas.append(texto)


class PruebasPrimitivas(_BasePrueba):
    def test_aead_rechaza_alteracion_y_ad_distinto(self):
        """ChaCha20-Poly1305 cifra/descifra y rechaza alteración de bits o datos asociados (AD) distintos."""
        k, n = secrets.token_bytes(32), secrets.token_bytes(12)
        ct = P.aead_cifrar(k, n, b"hola", b"ad")
        self.assertEqual(P.aead_descifrar(k, n, ct, b"ad"), b"hola")
        self._nota(f"Cifrado de b'hola' (4 B) -> {len(ct)} B (incluye tag Poly1305 de 16 B); descifrado exacto con AD=b'ad'.")

        malo = bytearray(ct); malo[0] ^= 1
        with self.assertRaises(P.AutenticacionFallida):
            P.aead_descifrar(k, n, bytes(malo), b"ad")
        self._nota("Bit alterado en byte 0 del ciphertext -> rechazado con AutenticacionFallida.")

        with self.assertRaises(P.AutenticacionFallida):
            P.aead_descifrar(k, n, ct, b"otro")
        self._nota("AD distinto (b'otro' en lugar de b'ad') -> rechazado con AutenticacionFallida.")

    def test_firma_invalida_se_rechaza(self):
        """Ed25519 valida firmas legítimas y rechaza cualquier alteración de los datos firmados."""
        priv, pub = P.ed25519_generar()
        f = P.firmar(priv, b"datos")
        P.verificar_firma(pub, f, b"datos")
        self._nota(f"Firma Ed25519 generada ({len(f)} B) y verificada sobre b'datos'.")

        with self.assertRaises(P.AutenticacionFallida):
            P.verificar_firma(pub, f, b"datos2")
        self._nota("Verificación sobre b'datos2' -> rechazada con AutenticacionFallida.")

    def test_argon2id(self):
        """Argon2id (64 MiB, t=3, p=4) acepta la contraseña correcta y rechaza otra distinta."""
        sal, h = P.argon2_hash("contraseña-de-prueba")
        self.assertTrue(P.argon2_verificar("contraseña-de-prueba", sal, h))
        self.assertFalse(P.argon2_verificar("otra", sal, h))
        self._nota(f"Sal de {len(sal)} B ({len(sal) * 8} bits) y hash de {len(h)} B ({b64(h)[:20]}…).")
        self._nota("Verificación correcta=True; contraseña distinta=False.")

    def test_safety_number_simetrico_60_digitos(self):
        """El safety number tiene 60 dígitos y es idéntico visto desde Alice o desde Bob."""
        a = (P.ed25519_generar()[1], P.x25519_generar()[1])
        b = (P.ed25519_generar()[1], P.x25519_generar()[1])
        s1 = P.safety_number("alice", *a, "bob", *b)
        s2 = P.safety_number("bob", *b, "alice", *a)
        self.assertEqual(s1, s2)
        self.assertEqual(len(s1.replace(" ", "")), 60)
        self._nota(f"Safety number Alice->Bob == Bob->Alice ({len(s1.replace(' ', ''))} dígitos).")
        self._nota(f"Valor generado: {s1}")


class PruebasFlujo(_BasePrueba):
    def setUp(self):
        super().setUp()
        self._servidores = []
        self.addCleanup(lambda: [s.bd.close() for s in self._servidores])

    def _montar(self, *usuarios):
        srv, canal, cs = montar(*usuarios)
        self._servidores.append(srv)
        return srv, canal, cs

    def test_ida_y_vuelta_y_orden(self):
        """Mensajería bidireccional tras X3DH conservando el orden y contadores de cadena."""
        _, _, c = self._montar("alice", "bob")
        c["alice"].enviar("bob", "uno"); c["alice"].enviar("bob", "dos")
        rec_bob = c["bob"].recibir()
        self.assertEqual([m["texto"] for m in rec_bob], ["uno", "dos"])
        self._nota(f"Alice -> Bob: recibidos en orden {[ (m['ctr'], m['texto']) for m in rec_bob ]}.")

        c["bob"].enviar("alice", "respuesta")
        rec_alice = c["alice"].recibir()
        self.assertEqual([m["texto"] for m in rec_alice], ["respuesta"])
        c["alice"].enviar("bob", "tres")
        rec_bob2 = c["bob"].recibir()
        self.assertEqual([m["texto"] for m in rec_bob2], ["tres"])
        self._nota(f"Bob -> Alice: {[(m['ctr'], m['texto']) for m in rec_alice]}; Alice -> Bob: {[(m['ctr'], m['texto']) for m in rec_bob2]}.")

    def test_entrega_a_usuario_desconectado(self):
        """El servidor retiene sobres cifrados para usuarios offline y los entrega al reconectarse."""
        srv, _, c = self._montar("alice", "bob")
        c["bob"].logout()
        c["alice"].enviar("bob", "mensaje offline")
        en_buzon = len(srv.volcado_bd()["buzon"])
        self._nota(f"Bob cerró sesión; Alice envió mensaje y quedaron {en_buzon} sobre(s) en buzón.")

        c["bob"].login(PW["bob"])
        rec = c["bob"].recibir()
        self.assertEqual(rec[0]["texto"], "mensaje offline")
        self._nota(f"Bob reconectó, descifró {rec[0]['texto']!r} y el buzón quedó con {len(srv.volcado_bd()['buzon'])} pendientes.")

    def test_servidor_solo_ve_texto_cifrado(self):
        """La base de datos del servidor no contiene el texto plano del mensaje."""
        srv, _, c = self._montar("alice", "bob")
        c["alice"].enviar("bob", "SECRETO-123")
        volcado = srv.volcado_bd()
        self.assertNotIn(b"SECRETO-123", repr(volcado).encode())
        sobre = volcado["buzon"][0]
        self._nota(f"Mensaje enviado: 'SECRETO-123'. En buzón del servidor: ctr={sobre['ctr']}, ct={sobre['ct'][:32]}…")
        self._nota("Confirmado: 'SECRETO-123' no aparece en el volcado completo de SQLite.")

    def test_clave_de_mensaje_distinta_cada_vez(self):
        """El ratchet simétrico deriva una clave y nonce nuevos por mensaje incluso para textos iguales."""
        _, canal, c = self._montar("alice", "bob")
        c["alice"].enviar("bob", "igual"); c["alice"].enviar("bob", "igual")
        cts = [m for m in canal.trafico if m[0] == "enviar"]
        ct1 = cts[0][1].split('"ct"')[1]
        ct2 = cts[1][1].split('"ct"')[1]
        self.assertNotEqual(ct1, ct2)
        self._nota("Dos envíos consecutivos del mismo texto 'igual' produjeron ciphertexts distintos:")
        self._nota(f"  envío 0: {ct1[:42]}…  |  envío 1: {ct2[:42]}…")

    def test_texto_cifrado_alterado_se_rechaza(self):
        """Un atacante de red que altera 1 bit del texto cifrado es rechazado por Poly1305."""
        srv, canal, c = self._montar("alice", "bob")
        def alterar(metodo, args):
            if metodo == "enviar":
                ct = bytearray(unb64(args["sobre"]["ct"])); ct[0] ^= 1
                args["sobre"]["ct"] = b64(bytes(ct))
            return args
        canal.interceptor = alterar
        c["alice"].enviar("bob", "hola")
        canal.interceptor = None
        self.assertEqual(c["bob"].recibir(), [])
        motivo = c["bob"].rechazados[0]["motivo"]
        self.assertIn("AutenticacionFallida", motivo)
        self._nota(f"Interceptor alteró 1 bit del campo 'ct'; Bob recibió 0 mensajes y registró rechazo: {motivo}")

    def test_replay_rechazado(self):
        """Reenviar un sobre ya procesado (ataque replay) es detectado y rechazado por contador."""
        srv, canal, c = self._montar("alice", "bob")
        copias = []
        def copiar(metodo, args):
            if metodo == "enviar": copias.append(args["sobre"])
            return args
        canal.interceptor = copiar
        c["alice"].enviar("bob", "pago de 10")
        canal.interceptor = None
        self.assertEqual(len(c["bob"].recibir()), 1)
        srv.enviar(c["alice"].token, copias[0])  # el atacante reenvía el sobre
        self.assertEqual(c["bob"].recibir(), [])
        motivo = c["bob"].rechazados[-1]["motivo"]
        self.assertIn("Replay", motivo)
        self._nota("Primer envío 'pago de 10' procesado correctamente; copia interceptada reinyectada al servidor.")
        self._nota(f"Segundo intento rechazado: {motivo}")

    def test_mitm_signed_prekey_sustituida(self):
        """Si un servidor malicioso cambia la SPK de Bob, Alice falla al verificar la firma Ed25519."""
        srv, canal, c = self._montar("alice", "bob")
        atacante_priv, atacante_pub = P.x25519_generar()
        orig = srv.obtener_bundle
        def malicioso(token, usuario):
            b = orig(token, usuario)
            if usuario == "bob": b["spk"] = b64(atacante_pub)
            return b
        srv.obtener_bundle = malicioso
        from e2ee.primitivas import AutenticacionFallida
        with self.assertRaises(AutenticacionFallida) as cm:
            c["alice"].enviar("bob", "hola")
        self._nota(f"Servidor sustituyó SPK de Bob por clave de atacante -> Alice abortó antes del DH ({cm.exception}).")

    def test_cambio_de_identidad_genera_alerta(self):
        """Si un contacto rota claves, se lanza AlertaCambioDeClave hasta aceptarlo explícitamente."""
        _, _, c = self._montar("alice", "bob")
        c["alice"].enviar("bob", "hola")
        c["bob"].rotar_claves()
        with self.assertRaises(AlertaCambioDeClave):
            c["alice"].enviar("bob", "otra vez")
        estado_alerta = c["alice"].directorio()[0]["estado"]
        self.assertIn("ALERTA", estado_alerta)
        self._nota(f"Tras bob.rotar_claves(), envío bloqueado y directorio muestra: {estado_alerta!r}.")

        c["alice"].aceptar_cambio_de_clave("bob")
        c["alice"].enviar("bob", "con nueva identidad")
        rec = c["bob"].recibir()[-1]["texto"]
        self.assertEqual(rec, "con nueva identidad")
        self._nota(f"Tras aceptar cambio, estado={c['alice'].directorio()[0]['estado']!r} y Bob descifró {rec!r}.")

    def test_verificacion_safety_number(self):
        """Comparar el safety number permite pasar un contacto de NO verificado a verificado."""
        _, _, c = self._montar("alice", "bob")
        c["alice"].enviar("bob", "hola"); c["bob"].recibir()
        self.assertFalse(c["alice"].contactos["bob"].verificado)
        sn_a = c["alice"].safety_number("bob")
        sn_b = c["bob"].safety_number("alice")
        self.assertEqual(sn_a, sn_b)
        self.assertFalse(c["alice"].marcar_verificado("bob", "0" * 60))
        self.assertTrue(c["alice"].marcar_verificado("bob", sn_b))
        self._nota(f"Número inválido ('0'*60) -> False; número coincidente ({sn_a[:23]}…) -> verificado=True.")

    def test_login_incorrecto_y_usuario_duplicado(self):
        """El servidor rechaza contraseñas incorrectas, usuarios inexistentes y registros duplicados."""
        srv, canal, c = self._montar("alice")
        with self.assertRaises(ErrorServidor) as cm1:
            srv.login("alice", "contraseña-mala-1")
        with self.assertRaises(ErrorServidor) as cm2:
            srv.login("noexiste", "contraseña-mala-1")
        with self.assertRaises(ErrorServidor) as cm3:
            Cliente("alice", canal).registrar(PW["alice"])
        self._nota(f"Login erróneo -> {cm1.exception}; inexistente -> {cm2.exception}; duplicado -> {cm3.exception}.")

    def test_token_invalido(self):
        """Las operaciones autenticadas rechazan tokens falsos o inexistentes."""
        srv, _, _ = self._montar("alice")
        with self.assertRaises(ErrorServidor) as cm:
            srv.recibir("token-falso")
        self._nota(f"srv.recibir('token-falso') -> rechazado con: {cm.exception}.")


class PruebasCuentaPersistente(_BasePrueba):
    """Registro, almacenamiento de la cuenta y reinicio de sesión (autenticación)."""

    def setUp(self):
        super().setUp()
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.bd = os.path.join(self.dir.name, "servidor.db")
        self.srv = Servidor(self.bd)
        self.addCleanup(self.srv.bd.close)
        self.canal = CanalSimulado(self.srv)

    def ruta(self, u):
        return os.path.join(self.dir.name, f"{u}.vault")

    def nuevo(self, u, pw=None):
        pw = pw or PW[u]
        c = Cliente(u, self.canal, ruta_boveda=self.ruta(u))
        c.registrar(pw)
        c.login(pw)
        return c

    def test_reinicio_conserva_identidad_contactos_e_historial(self):
        """Al reabrir la bóveda tras cerrar el cliente, conserva claves, contactos, historial y puede seguir chateando."""
        alice = self.nuevo("alice")
        bob = Cliente("bob", self.canal); bob.registrar(PW["bob"]); bob.login(PW["bob"])
        alice.enviar("bob", "antes del reinicio"); bob.recibir()
        pub = alice.ik_firma_pub
        alice.cerrar()

        alice2 = Cliente("alice", self.canal, ruta_boveda=self.ruta("alice"))
        alice2.login(PW["alice"])
        self.assertEqual(alice2.ik_firma_pub, pub)
        self.assertIn("bob", alice2.contactos)
        self.assertEqual(alice2.ver_historial("bob")[0]["texto"], "antes del reinicio")
        self._nota("Tras reinicio: ik_firma_pub idéntica, 'bob' en contactos e historial previo recuperado.")

        alice2.enviar("bob", "después del reinicio")
        self.assertEqual(bob.recibir()[0]["texto"], "después del reinicio")
        bob.enviar("alice", "te leo")
        self.assertEqual(alice2.recibir()[0]["texto"], "te leo")
        self._nota("Nueva sesión X3DH negociada automáticamente tras reiniciar: conversación bidireccional OK.")

    def test_reinicio_del_receptor_y_replay_del_mensaje_inicial(self):
        """Los sid vistos se guardan en la bóveda para impedir replay del mensaje inicial tras reiniciar."""
        copias = []
        def copiar(metodo, args):
            if metodo == "enviar": copias.append(args["sobre"])
            return args
        alice = Cliente("alice", self.canal); alice.registrar(PW["alice"]); alice.login(PW["alice"])
        bob = self.nuevo("bob")
        self.canal.interceptor = copiar
        alice.enviar("bob", "pago de 10")
        self.canal.interceptor = None
        self.assertEqual(len(bob.recibir()), 1)
        bob.cerrar()

        bob2 = Cliente("bob", self.canal, ruta_boveda=self.ruta("bob"))
        bob2.login(PW["bob"])
        self.srv.enviar(alice.token, copias[0])
        self.assertEqual(bob2.recibir(), [])
        motivo = bob2.rechazados[-1]["motivo"]
        self.assertIn("Replay", motivo)
        self._nota(f"Sobre inicial reenviado tras reiniciar Bob -> rechazado con: {motivo}")

    def test_contrasena_incorrecta_no_abre_la_boveda(self):
        """Una contraseña incorrecta falla localmente al descifrar la bóveda sin emitir token."""
        self.nuevo("alice").cerrar()
        c = Cliente("alice", self.canal, ruta_boveda=self.ruta("alice"))
        with self.assertRaises(ContrasenaIncorrecta) as cm:
            c.login("contraseña-equivocada")
        self.assertIsNone(c.token)
        self._nota(f"Intento con contraseña errónea -> {cm.exception}; token={c.token}.")

    def test_boveda_alterada_se_detecta(self):
        """Modificar 1 bit del archivo .vault invalida la etiqueta Poly1305 al abrirlo."""
        self.nuevo("alice").cerrar()
        with open(self.ruta("alice"), "r+b") as f:
            f.seek(-5, os.SEEK_END); b = f.read(1); f.seek(-5, os.SEEK_END); f.write(bytes([b[0] ^ 1]))
        with self.assertRaises(ContrasenaIncorrecta) as cm:
            Cliente("alice", self.canal, ruta_boveda=self.ruta("alice")).login(PW["alice"])
        self._nota(f"Bit volteado en archivo .vault -> rechazado al abrir ({cm.exception}).")

    def test_boveda_en_disco_no_contiene_secretos(self):
        """El archivo .vault cifrado en disco no expone mensajes ni claves privadas en claro."""
        alice = self.nuevo("alice")
        bob = Cliente("bob", self.canal); bob.registrar(PW["bob"]); bob.login(PW["bob"])
        alice.enviar("bob", "TEXTO-SECRETO-XYZ")
        alice.cerrar()
        with open(self.ruta("alice"), "rb") as f:
            crudo = f.read()
        self.assertNotIn(b"TEXTO-SECRETO-XYZ", crudo)
        self.assertNotIn(P.ed25519_priv_bytes(alice.ik_firma_priv), crudo)
        self.assertNotIn(P.x25519_priv_bytes(alice.ik_dh_priv), crudo)
        self.assertNotIn(b64(P.x25519_priv_bytes(alice.ik_dh_priv)).encode(), crudo)
        self._nota(f"Bóveda en disco ({len(crudo)} B, cabecera {crudo[:8]!r}): sin texto plano ni claves privadas.")

    def test_registro_no_sobrescribe_bóveda_existente(self):
        """Registrar sobre un usuario que ya tiene bóveda local se rechaza para no perder sus claves."""
        self.nuevo("alice").cerrar()
        with self.assertRaises(ErrorProtocolo) as cm:
            Cliente("alice", self.canal, ruta_boveda=self.ruta("alice")).registrar(PW["alice"])
        self._nota(f"Segundo registro bloqueado localmente: {cm.exception}")

    def test_registro_rechazado_no_deja_boveda_huerfana(self):
        """Si el servidor rechaza un registro (usuario duplicado), se elimina la bóveda recién creada."""
        self.nuevo("alice").cerrar()
        otra = os.path.join(self.dir.name, "otra.vault")
        c = Cliente("alice", self.canal, ruta_boveda=otra)
        with self.assertRaises(ErrorServidor) as cm:
            c.registrar(PW["alice"])
        self.assertFalse(os.path.exists(otra))
        self._nota(f"Servidor rechazó ({cm.exception}); bóveda temporal 'otra.vault' eliminada={not os.path.exists(otra)}.")

    def test_servidor_persiste_usuarios_en_disco(self):
        """Al abrir una nueva instancia de Servidor sobre el mismo archivo SQLite, conserva usuarios y hashes."""
        self.nuevo("alice").cerrar()
        srv2 = Servidor(self.bd)
        self.addCleanup(srv2.bd.close)
        resp = srv2.login("alice", PW["alice"])
        self.assertIn("token", resp)
        with self.assertRaises(ErrorServidor):
            srv2.login("alice", "contraseña-mala-1")
        self._nota(f"Nueva instancia Servidor(bd) autenticó a 'alice' (token={resp['token'][:10]}…) y rechazó clave mala.")

    def test_bloqueo_tras_intentos_fallidos(self):
        """Tras 5 fallos consecutivos se bloquea temporalmente tanto a cuentas reales como inexistentes."""
        self.nuevo("alice").cerrar()
        for _ in range(5):
            with self.assertRaises(ErrorServidor):
                self.srv.login("alice", "contraseña-mala-1")
        with self.assertRaises(ErrorServidor) as cm:
            self.srv.login("alice", PW["alice"])
        self.assertIn("Demasiados intentos", str(cm.exception))
        self._nota(f"Cuenta real 'alice' bloqueada tras 5 fallos (incluso con clave correcta): {cm.exception}")

        for _ in range(5):
            with self.assertRaises(ErrorServidor):
                self.srv.login("fantasma", "contraseña-mala-1")
        with self.assertRaises(ErrorServidor) as cm2:
            self.srv.login("fantasma", "contraseña-mala-1")
        self.assertIn("Demasiados intentos", str(cm2.exception))
        self._nota(f"Cuenta inexistente 'fantasma' bloqueada igual (anti-enumeración): {cm2.exception}")

    def test_nombres_de_usuario_estrictos(self):
        """Solo se aceptan nombres ASCII válidos (3–32 caracteres) para evitar homógrafos Unicode e inyecciones."""
        bundle = Cliente("zzz", self.canal)._generar_claves()
        malos = ("аlice", "ab", "a" * 33, "1alice", "al ice", "../x")  # 1.º: 'а' cirílica
        for malo in malos:
            with self.assertRaises(ErrorServidor, msg=malo):
                self.srv.registrar(malo, "contraseña-larga-1", bundle)
        self._nota(f"Rechazados los {len(malos)} usuarios inválidos (incl. 'аlice' cirílica, longitud y caracteres).")

    def test_nuevo_dispositivo_genera_alerta_en_contactos(self):
        """Entrar desde un equipo nuevo con login_nuevo_dispositivo publica claves nuevas y alerta a contactos."""
        self.nuevo("alice").cerrar()
        bob = Cliente("bob", self.canal); bob.registrar(PW["bob"]); bob.login(PW["bob"])
        bob.enviar("alice", "hola")
        pc2 = os.path.join(self.dir.name, "pc2.vault")
        otro_pc = Cliente("alice", self.canal, ruta_boveda=pc2)
        otro_pc.login_nuevo_dispositivo(PW["alice"])
        with self.assertRaises(AlertaCambioDeClave):
            bob.enviar("alice", "¿eres tú?")
        otro_pc.cerrar()
        Cliente("alice", self.canal, ruta_boveda=pc2).login(PW["alice"])
        self._nota("PC2 publicó identidad nueva; Bob recibió AlertaCambioDeClave y PC2 volvió a iniciar sesión desde pc2.vault.")

    def test_bovedas_obsoleta_frente_al_servidor_se_detecta(self):
        """Una bóveda antigua cuyas claves ya fueron rotadas desde otro equipo falla al hacer login."""
        a = self.nuevo("alice"); a.cerrar()
        otro_pc = Cliente("alice", self.canal, ruta_boveda=os.path.join(self.dir.name, "pc2.vault"))
        otro_pc.login_nuevo_dispositivo(PW["alice"])
        vieja = Cliente("alice", self.canal, ruta_boveda=self.ruta("alice"))
        with self.assertRaises(ErrorProtocolo) as cm:
            vieja.login(PW["alice"])
        self._nota(f"Bóveda antigua rechazada al comparar con el bundle del servidor: {cm.exception}")


class _ResultadoDetallado(unittest.TestResult):
    def __init__(self, total: int):
        super().__init__()
        self.total = total
        self.n = 0
        self._t0 = 0.0
        self._t_suite = time.perf_counter()

    def startTest(self, test: unittest.TestCase) -> None:
        super().startTest(test)
        self.n += 1
        self._t0 = time.perf_counter()
        clase = type(test).__name__
        metodo = test._testMethodName
        desc = test.shortDescription() or ""
        print(f"\n[{self.n}/{self.total}] {clase} :: {metodo}")
        if desc:
            print(f"  Qué prueba : {desc}")

    def _imprimir_notas(self, test: unittest.TestCase) -> None:
        notas = getattr(test, "_notas", ())
        if notas:
            print("  Detalles   :")
            for linea in notas:
                print(f"    • {linea}")

    def addSuccess(self, test: unittest.TestCase) -> None:
        super().addSuccess(test)
        dt = time.perf_counter() - self._t0
        self._imprimir_notas(test)
        print(f"  Resultado  : ✔ OK ({dt:.3f} s)")

    def addFailure(self, test: unittest.TestCase, err) -> None:
        super().addFailure(test, err)
        dt = time.perf_counter() - self._t0
        self._imprimir_notas(test)
        print(f"  Resultado  : ✘ FALLÓ ({dt:.3f} s)")
        print(self._exc_info_to_string(err, test))

    def addError(self, test: unittest.TestCase, err) -> None:
        super().addError(test, err)
        dt = time.perf_counter() - self._t0
        self._imprimir_notas(test)
        print(f"  Resultado  : ✘ ERROR ({dt:.3f} s)")
        print(self._exc_info_to_string(err, test))

    def resumen(self) -> None:
        dt = time.perf_counter() - self._t_suite
        pasaron = self.testsRun - len(self.failures) - len(self.errors)
        print("\n" + "=" * 72)
        print(
            f"RESUMEN: {pasaron}/{self.testsRun} pruebas pasaron | "
            f"fallos={len(self.failures)} | errores={len(self.errors)} | tiempo={dt:.2f} s"
        )
        print("=" * 72)


def main() -> int:
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    total = suite.countTestCases()
    print("=" * 72)
    print(f"EJECUCIÓN DETALLADA DE PRUEBAS E2EE ({total} pruebas)")
    print("=" * 72)
    res = _ResultadoDetallado(total)
    suite.run(res)
    res.resumen()
    return 0 if res.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
