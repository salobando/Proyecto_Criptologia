"""
Interfaz gráfica (Tkinter) para el cliente de mensajería segura extremo a extremo.

Funciona como complemento independiente sin modificar el código principal (`e2ee/`,
`servidor_tcp.py`, `cliente_cli.py`, `main.py`). Se conecta al mismo servidor TCP
(`python servidor_tcp.py`) usando `CanalTCP` y `Cliente`.

Uso:
    python cliente_gui.py
    python cliente_gui.py alice --host 127.0.0.1 --puerto 8765
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import re
import threading
import time
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
from typing import Any

from e2ee.almacen import ContrasenaIncorrecta, ErrorBoveda
from e2ee.cliente import AlertaCambioDeClave, Cliente, ErrorProtocolo
from e2ee.red_tcp import PUERTO_POR_DEFECTO, CanalTCP
from e2ee.servidor import ErrorServidor

RE_USUARIO = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{2,31}$")

# Paleta de colores (tema oscuro limpio)
BG_APP = "#0f172a"
BG_PANEL = "#1e293b"
BG_CARD = "#162032"
BG_INPUT = "#0b1220"
BG_HOVER = "#334155"
FG_TEXT = "#f1f5f9"
FG_MUTED = "#94a3b8"
ACCENT = "#38bdf8"
ACCENT_BTN = "#0284c7"
GREEN = "#22c55e"
AMBER = "#f59e0b"
RED = "#ef4444"
BORDER = "#334155"


def _recortar(v: Any, n: int = 64) -> Any:
    """Acorta cadenas largas (claves y textos cifrados) para el inspector de red."""
    if isinstance(v, dict):
        return {k: _recortar(x, n) for k, x in v.items()}
    if isinstance(v, list):
        return [_recortar(x, n) for x in v]
    if isinstance(v, str) and len(v) > n:
        return v[:n] + f"…(+{len(v) - n})"
    return v


class DialogoSafetyNumber(tk.Toplevel):
    """Ventana modal para comparar y verificar el safety number de 60 dígitos."""

    def __init__(
        self,
        parent: tk.Widget,
        par: str,
        numero: str,
        verificado: bool,
        alerta_cambio: bool,
        al_verificar,
        al_aceptar_cambio,
    ):
        super().__init__(parent)
        self.title(f"Verificación de identidad — {par}")
        self.configure(bg=BG_PANEL)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self._numero = numero
        self._al_verificar = al_verificar
        self._al_aceptar_cambio = al_aceptar_cambio

        cont = tk.Frame(self, bg=BG_PANEL, padx=20, pady=18)
        cont.pack(fill="both", expand=True)

        tk.Label(
            cont,
            text=f"Safety Number con «{par}»",
            font=("Segoe UI", 13, "bold"),
            bg=BG_PANEL,
            fg=FG_TEXT,
        ).pack(anchor="w")

        estado_txt = (
            "⚠ ALERTA: La clave de identidad cambió"
            if alerta_cambio
            else ("✔ Identidad verificada" if verificado else "● Identidad NO verificada")
        )
        estado_color = RED if alerta_cambio else (GREEN if verificado else AMBER)
        tk.Label(
            cont,
            text=estado_txt,
            font=("Segoe UI", 10, "bold"),
            bg=BG_PANEL,
            fg=estado_color,
        ).pack(anchor="w", pady=(4, 12))

        tk.Label(
            cont,
            text="Compare estos 60 dígitos con su contacto por un canal externo.\n"
            "Ambos deben ver exactamente el mismo número:",
            font=("Segoe UI", 9),
            bg=BG_PANEL,
            fg=FG_MUTED,
            justify="left",
        ).pack(anchor="w", pady=(0, 8))

        grupos = numero.split()
        fila1 = "  ".join(grupos[:6])
        fila2 = "  ".join(grupos[6:])
        caja_num = tk.Frame(cont, bg=BG_INPUT, highlightbackground=BORDER, highlightthickness=1, padx=14, pady=10)
        caja_num.pack(fill="x", pady=(0, 10))
        tk.Label(
            caja_num,
            text=f"{fila1}\n{fila2}",
            font=("Consolas", 12, "bold"),
            bg=BG_INPUT,
            fg=ACCENT,
            justify="center",
        ).pack()

        tk.Button(
            cont,
            text="Copiar mi safety number",
            command=self._copiar,
            bg=BG_HOVER,
            fg=FG_TEXT,
            activebackground=BORDER,
            activeforeground=FG_TEXT,
            relief="flat",
            padx=10,
            pady=4,
            cursor="hand2",
        ).pack(anchor="e", pady=(0, 12))

        if alerta_cambio:
            tk.Button(
                cont,
                text="Aceptar nueva clave de identidad (pasa a NO verificado)",
                command=self._aceptar,
                bg=AMBER,
                fg="#111827",
                font=("Segoe UI", 9, "bold"),
                relief="flat",
                padx=10,
                pady=6,
                cursor="hand2",
            ).pack(fill="x", pady=(0, 12))

        tk.Label(
            cont,
            text="Pegue o escriba aquí el safety number que reporta su contacto:",
            font=("Segoe UI", 9),
            bg=BG_PANEL,
            fg=FG_TEXT,
        ).pack(anchor="w")

        self._entry = tk.Entry(
            cont,
            font=("Consolas", 10),
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            width=48,
        )
        self._entry.pack(fill="x", pady=(4, 12), ipady=5)

        botones = tk.Frame(cont, bg=BG_PANEL)
        botones.pack(fill="x")
        tk.Button(
            botones,
            text="Verificar y marcar",
            command=self._verificar,
            bg=ACCENT_BTN,
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=6,
            cursor="hand2",
        ).pack(side="right")
        tk.Button(
            botones,
            text="Cerrar",
            command=self.destroy,
            bg=BG_HOVER,
            fg=FG_TEXT,
            relief="flat",
            padx=12,
            pady=6,
            cursor="hand2",
        ).pack(side="right", padx=(0, 8))

    def _copiar(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self._numero)
        messagebox.showinfo("Copiado", "Safety number copiado al portapapeles.", parent=self)

    def _verificar(self) -> None:
        val = self._entry.get().strip()
        if not val:
            messagebox.showwarning("Campo vacío", "Ingrese los 60 dígitos a comparar.", parent=self)
            return
        self._al_verificar(val, self)

    def _aceptar(self) -> None:
        self._al_aceptar_cambio(self)


class ChatE2EEApp(tk.Tk):
    def __init__(self, args: argparse.Namespace):
        super().__init__()
        self.title("Chat E2EE — Mensajería Segura Extremo a Extremo")
        self.geometry("1040x680")
        self.minsize(820, 540)
        self.configure(bg=BG_APP)

        self._configurar_estilos()

        self._args = args
        self._canal: CanalTCP | None = None
        self._cli: Cliente | None = None
        self._cli_lock = threading.Lock()
        self._ui_queue: queue.Queue[tuple[str, Any]] = queue.Queue()

        self._activo = False
        self._contacto_actual: str | None = None
        self._usuarios_servidor: list[str] = []
        self._no_leidos: dict[str, int] = {}
        self._rechazados_vistos = 0
        self._inspector_visible = True
        self._inspector_buffer: list[tuple[str, str]] = []

        self._login_frame: tk.Frame | None = None
        self._chat_frame: tk.Frame | None = None

        self._construir_login()
        self.protocol("WM_DELETE_WINDOW", self._al_cerrar)
        self.after(80, self._procesar_ui_queue)

    def _configurar_estilos(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TFrame", background=BG_APP)
        style.configure("Panel.TFrame", background=BG_PANEL)
        style.configure("TLabel", background=BG_APP, foreground=FG_TEXT, font=("Segoe UI", 10))
        style.configure("TRadiobutton", background=BG_CARD, foreground=FG_TEXT, font=("Segoe UI", 9))
        style.map("TRadiobutton", background=[("active", BG_CARD)], foreground=[("active", ACCENT)])

    # ------------------------------------------------------------------ #
    # Pantalla de autenticación
    # ------------------------------------------------------------------ #
    def _construir_login(self) -> None:
        if self._chat_frame:
            self._chat_frame.destroy()
            self._chat_frame = None

        self._login_frame = tk.Frame(self, bg=BG_APP)
        self._login_frame.pack(fill="both", expand=True)

        card = tk.Frame(
            self._login_frame,
            bg=BG_CARD,
            highlightbackground=BORDER,
            highlightthickness=1,
            padx=28,
            pady=24,
        )
        card.place(relx=0.5, rely=0.5, anchor="center")

        tk.Label(
            card,
            text="Mensajería Segura E2EE",
            font=("Segoe UI", 16, "bold"),
            bg=BG_CARD,
            fg=FG_TEXT,
        ).pack(anchor="w")
        tk.Label(
            card,
            text="X3DH + ChaCha20-Poly1305 + Ratchet simétrico + Bóveda Argon2id",
            font=("Segoe UI", 9),
            bg=BG_CARD,
            fg=ACCENT,
        ).pack(anchor="w", pady=(2, 16))

        self._var_usuario = tk.StringVar(value=self._args.usuario or "")
        self._var_pw = tk.StringVar()
        self._var_pw2 = tk.StringVar()
        self._var_host = tk.StringVar(value=self._args.host)
        self._var_puerto = tk.StringVar(value=str(self._args.puerto))
        self._var_datos = tk.StringVar(value=self._args.datos)
        self._var_modo = tk.StringVar(value="login")
        self._modo_manual = False

        self._campo(card, "Usuario (3–32 caracteres ASCII: letras, dígitos, «_»)", self._var_usuario)
        self._entry_pw = self._campo(card, "Contraseña (mín. 8 caracteres)", self._var_pw, show="•")

        self._frame_pw2 = tk.Frame(card, bg=BG_CARD)
        self._campo(self._frame_pw2, "Repita la contraseña", self._var_pw2, show="•")

        modo_box = tk.Frame(card, bg=BG_CARD)
        modo_box.pack(fill="x", pady=(6, 10))
        tk.Label(modo_box, text="Modo de acceso", font=("Segoe UI", 9, "bold"), bg=BG_CARD, fg=FG_MUTED).pack(
            anchor="w", pady=(0, 4)
        )
        for val, txt in (
            ("login", "Iniciar sesión (usar bóveda local existente)"),
            ("registro", "Crear cuenta nueva (genera claves y bóveda)"),
            ("nuevo_disp", "Nuevo dispositivo (cuenta ya existe en servidor)"),
        ):
            ttk.Radiobutton(
                modo_box,
                text=txt,
                variable=self._var_modo,
                value=val,
                command=self._al_cambiar_modo_manual,
            ).pack(anchor="w", pady=1)

        red_row = tk.Frame(card, bg=BG_CARD)
        red_row.pack(fill="x", pady=(4, 12))
        self._campo_compacto(red_row, "Servidor", self._var_host, width=16).pack(side="left", padx=(0, 8))
        self._campo_compacto(red_row, "Puerto", self._var_puerto, width=7).pack(side="left", padx=(0, 8))
        self._campo_compacto(red_row, "Carpeta bóvedas", self._var_datos, width=16).pack(side="left")

        self._lbl_boveda = tk.Label(card, text="", font=("Segoe UI", 8), bg=BG_CARD, fg=FG_MUTED)
        self._lbl_boveda.pack(anchor="w", pady=(0, 8))

        self._btn_entrar = tk.Button(
            card,
            text="Conectar y entrar",
            command=self._enviar_login,
            bg=ACCENT_BTN,
            fg="white",
            activebackground=ACCENT,
            activeforeground="white",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            pady=8,
            cursor="hand2",
        )
        self._btn_entrar.pack(fill="x")

        self._lbl_login_estado = tk.Label(
            card,
            text="Asegúrese de tener corriendo: python servidor_tcp.py",
            font=("Segoe UI", 8),
            bg=BG_CARD,
            fg=FG_MUTED,
            wraplength=390,
            justify="left",
        )
        self._lbl_login_estado.pack(anchor="w", pady=(10, 0))

        self._var_usuario.trace_add("write", lambda *_: self._detectar_boveda())
        self._var_datos.trace_add("write", lambda *_: self._detectar_boveda())
        self._detectar_boveda()
        self.bind("<Return>", lambda _: self._enviar_login() if self._login_frame else None)

    def _campo(self, parent: tk.Widget, etiqueta: str, var: tk.StringVar, show: str = "") -> tk.Entry:
        tk.Label(parent, text=etiqueta, font=("Segoe UI", 9), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
        e = tk.Entry(
            parent,
            textvariable=var,
            show=show,
            font=("Segoe UI", 10),
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            width=44,
        )
        e.pack(fill="x", pady=(2, 8), ipady=5)
        return e

    def _campo_compacto(self, parent: tk.Widget, etiqueta: str, var: tk.StringVar, width: int) -> tk.Frame:
        f = tk.Frame(parent, bg=BG_CARD)
        tk.Label(f, text=etiqueta, font=("Segoe UI", 8), bg=BG_CARD, fg=FG_MUTED).pack(anchor="w")
        tk.Entry(
            f,
            textvariable=var,
            font=("Segoe UI", 9),
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            width=width,
        ).pack(ipady=4)
        return f

    def _al_cambiar_modo_manual(self) -> None:
        self._modo_manual = True
        self._actualizar_visibilidad_pw2()

    def _actualizar_visibilidad_pw2(self) -> None:
        if self._var_modo.get() == "registro":
            self._frame_pw2.pack(fill="x", after=self._entry_pw)
        else:
            self._frame_pw2.pack_forget()

    def _detectar_boveda(self) -> None:
        u = self._var_usuario.get().strip()
        datos = self._var_datos.get().strip() or "datos_clientes"
        ruta = os.path.join(datos, f"{u}.vault") if u else ""
        existe = bool(u) and os.path.isfile(ruta)
        if not self._modo_manual and u:
            self._var_modo.set("login" if existe else "registro")
        self._actualizar_visibilidad_pw2()
        if not u:
            self._lbl_boveda.config(text="", fg=FG_MUTED)
        elif existe:
            self._lbl_boveda.config(text=f"✔ Bóveda local detectada: {ruta}", fg=GREEN)
        else:
            self._lbl_boveda.config(text=f"ℹ No existe bóveda local en {ruta}", fg=AMBER)

    def _enviar_login(self) -> None:
        u = self._var_usuario.get().strip()
        pw = self._var_pw.get()
        pw2 = self._var_pw2.get()
        host = self._var_host.get().strip() or "127.0.0.1"
        datos = self._var_datos.get().strip() or "datos_clientes"
        modo = self._var_modo.get()

        if not RE_USUARIO.match(u):
            self._lbl_login_estado.config(
                text="Usuario inválido: 3-32 caracteres ASCII (letras, dígitos y «_», sin empezar por dígito).",
                fg=RED,
            )
            return
        if len(pw) < 8:
            self._lbl_login_estado.config(text="La contraseña debe tener al menos 8 caracteres.", fg=RED)
            return
        if modo == "registro" and pw != pw2:
            self._lbl_login_estado.config(text="Las contraseñas no coinciden.", fg=RED)
            return
        try:
            puerto = int(self._var_puerto.get().strip())
        except ValueError:
            self._lbl_login_estado.config(text="El puerto debe ser un número entero.", fg=RED)
            return

        self._btn_entrar.config(state="disabled", text="Conectando y derivando clave (Argon2id)…")
        self._lbl_login_estado.config(text="Conectando con el servidor…", fg=ACCENT)

        def worker() -> None:
            canal = None
            try:
                canal = CanalTCP(host, puerto, self._hook_enviar, self._hook_recibir)
                ruta = os.path.join(datos, f"{u}.vault")
                cli = Cliente(u, canal, ruta_boveda=ruta)
                if modo == "registro":
                    cli.registrar(pw)
                    cli.login(pw)
                elif modo == "nuevo_disp":
                    cli.login_nuevo_dispositivo(pw)
                else:
                    cli.login(pw)
                usuarios = cli.listar_usuarios()
                self._ui_queue.put(("login_ok", (canal, cli, host, puerto, usuarios)))
            except OSError:
                if canal:
                    canal.cerrar()
                self._ui_queue.put(("login_error", "No se pudo conectar. ¿Está corriendo 'python servidor_tcp.py'?"))
            except (ContrasenaIncorrecta, ErrorServidor, ErrorProtocolo, ErrorBoveda) as e:
                if canal:
                    canal.cerrar()
                self._ui_queue.put(("login_error", str(e)))
            except Exception as e:
                if canal:
                    canal.cerrar()
                self._ui_queue.put(("login_error", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Pantalla principal de chat
    # ------------------------------------------------------------------ #
    def _construir_chat(self, host: str, puerto: int) -> None:
        if self._login_frame:
            self._login_frame.destroy()
            self._login_frame = None

        self._chat_frame = tk.Frame(self, bg=BG_APP)
        self._chat_frame.pack(fill="both", expand=True)

        # Barra superior
        header = tk.Frame(self._chat_frame, bg=BG_PANEL, height=52, padx=14, pady=8)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text=f"👤 {self._cli.usuario}",
            font=("Segoe UI", 12, "bold"),
            bg=BG_PANEL,
            fg=FG_TEXT,
        ).pack(side="left")

        self._lbl_sesion = tk.Label(
            header,
            text=f"  •  Conectado a {host}:{puerto}",
            font=("Segoe UI", 9),
            bg=BG_PANEL,
            fg=GREEN,
        )
        self._lbl_sesion.pack(side="left", padx=(4, 12))

        for txt, cmd, bg in (
            ("Salir", self._al_cerrar, BG_HOVER),
            ("Inspector", self._alternar_inspector, BG_HOVER),
            ("Re-login", self._relogin, BG_HOVER),
            ("Rotar claves", self._rotar_claves, BG_HOVER),
            ("↻ Usuarios", self._refrescar_usuarios, ACCENT_BTN),
        ):
            tk.Button(
                header,
                text=txt,
                command=cmd,
                bg=bg,
                fg=FG_TEXT if bg != ACCENT_BTN else "white",
                relief="flat",
                font=("Segoe UI", 9, "bold" if bg == ACCENT_BTN else "normal"),
                padx=10,
                pady=4,
                cursor="hand2",
            ).pack(side="right", padx=(6, 0))

        # Divisor principal vertical (arriba: chat, abajo: inspector de red)
        self._vpaned = tk.PanedWindow(self._chat_frame, orient="vertical", bg=BORDER, sashwidth=4, bd=0)
        self._vpaned.pack(fill="both", expand=True)

        # Panel superior: Sidebar + Chat
        hpaned = tk.PanedWindow(self._vpaned, orient="horizontal", bg=BORDER, sashwidth=4, bd=0)
        self._vpaned.add(hpaned, stretch="always", minsize=320)

        # Sidebar izquierda
        sidebar = tk.Frame(hpaned, bg=BG_PANEL, width=250)
        hpaned.add(sidebar, minsize=210)

        tk.Label(
            sidebar,
            text="CONTACTOS Y DIRECTORIO",
            font=("Segoe UI", 9, "bold"),
            bg=BG_PANEL,
            fg=FG_MUTED,
            padx=12,
            pady=10,
        ).pack(anchor="w")

        leyenda = tk.Label(
            sidebar,
            text="[✓] Verificado   [?] Sin verificar\n[!] Clave cambiada   [+] Nuevo",
            font=("Segoe UI", 8),
            bg=BG_PANEL,
            fg=FG_MUTED,
            justify="left",
            padx=10,
            pady=8,
        )
        leyenda.pack(side="bottom", anchor="w")

        lista_frame = tk.Frame(sidebar, bg=BG_PANEL, padx=8)
        lista_frame.pack(fill="both", expand=True)

        self._listbox = tk.Listbox(
            lista_frame,
            bg=BG_INPUT,
            fg=FG_TEXT,
            selectbackground=ACCENT_BTN,
            selectforeground="white",
            font=("Segoe UI", 10),
            relief="flat",
            highlightthickness=0,
            activestyle="none",
        )
        sb_lista = tk.Scrollbar(lista_frame, command=self._listbox.yview)
        self._listbox.config(yscrollcommand=sb_lista.set)
        self._listbox.pack(side="left", fill="both", expand=True)
        sb_lista.pack(side="right", fill="y")
        self._listbox.bind("<<ListboxSelect>>", self._al_seleccionar_contacto)

        # Área derecha: conversación
        area_chat = tk.Frame(hpaned, bg=BG_APP)
        hpaned.add(area_chat, stretch="always", minsize=450)

        # Banner de contacto seleccionado
        banner = tk.Frame(area_chat, bg=BG_CARD, height=50, padx=14, pady=8)
        banner.pack(fill="x")
        banner.pack_propagate(False)

        self._lbl_contacto = tk.Label(
            banner,
            text="Seleccione un usuario para conversar",
            font=("Segoe UI", 11, "bold"),
            bg=BG_CARD,
            fg=FG_TEXT,
        )
        self._lbl_contacto.pack(side="left")

        self._lbl_estado_contacto = tk.Label(
            banner,
            text="",
            font=("Segoe UI", 9, "bold"),
            bg=BG_CARD,
            fg=FG_MUTED,
        )
        self._lbl_estado_contacto.pack(side="left", padx=(10, 0))

        self._btn_safety = tk.Button(
            banner,
            text="🛡 Safety Number",
            command=self._abrir_safety_number,
            bg=BG_HOVER,
            fg=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 9),
            padx=10,
            pady=4,
            state="disabled",
            cursor="hand2",
        )
        self._btn_safety.pack(side="right")

        self._btn_aceptar_clave = tk.Button(
            banner,
            text="⚠ Aceptar nueva clave",
            command=self._aceptar_cambio_directo,
            bg=AMBER,
            fg="#111827",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            padx=10,
            pady=4,
            cursor="hand2",
        )

        # Compositor (se empaqueta antes que hist_frame para que nunca quede oculto)
        comp = tk.Frame(area_chat, bg=BG_PANEL, padx=12, pady=10)
        comp.pack(side="bottom", fill="x")

        self._var_msg = tk.StringVar()
        self._entry_msg = tk.Entry(
            comp,
            textvariable=self._var_msg,
            font=("Segoe UI", 10),
            bg=BG_INPUT,
            fg=FG_TEXT,
            insertbackground=FG_TEXT,
            relief="flat",
            highlightbackground=BORDER,
            highlightthickness=1,
            state="disabled",
        )
        self._entry_msg.pack(side="left", fill="x", expand=True, ipady=6, padx=(0, 8))
        self._entry_msg.bind("<Return>", lambda _: self._enviar_mensaje())

        self._btn_enviar = tk.Button(
            comp,
            text="Enviar cifrado 🔒",
            command=self._enviar_mensaje,
            bg=ACCENT_BTN,
            fg="white",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=6,
            state="disabled",
            cursor="hand2",
        )
        self._btn_enviar.pack(side="right")

        # Historial de chat
        hist_frame = tk.Frame(area_chat, bg=BG_APP, padx=12, pady=10)
        hist_frame.pack(fill="both", expand=True)

        self._txt_chat = tk.Text(
            hist_frame,
            bg=BG_INPUT,
            fg=FG_TEXT,
            font=("Segoe UI", 10),
            relief="flat",
            wrap="word",
            height=10,
            state="disabled",
            padx=12,
            pady=10,
        )
        sb_chat = tk.Scrollbar(hist_frame, command=self._txt_chat.yview)
        self._txt_chat.config(yscrollcommand=sb_chat.set)
        self._txt_chat.pack(side="left", fill="both", expand=True)
        sb_chat.pack(side="right", fill="y")

        self._txt_chat.tag_configure("meta_env", foreground=ACCENT, font=("Segoe UI", 8, "bold"))
        self._txt_chat.tag_configure("meta_rec", foreground=GREEN, font=("Segoe UI", 8, "bold"))
        self._txt_chat.tag_configure("msg_env", foreground=FG_TEXT, font=("Segoe UI", 10))
        self._txt_chat.tag_configure("msg_rec", foreground="#dcfce7", font=("Segoe UI", 10))
        self._txt_chat.tag_configure("aviso", foreground=AMBER, font=("Segoe UI", 9, "italic"))
        self._txt_chat.tag_configure("error", foreground=RED, font=("Segoe UI", 9, "bold"))

        # Panel inferior: Inspector de Red y Seguridad
        self._panel_inspector = tk.Frame(self._vpaned, bg=BG_PANEL)
        self._vpaned.add(self._panel_inspector, minsize=120)

        insp_head = tk.Frame(self._panel_inspector, bg=BG_PANEL, padx=10, pady=4)
        insp_head.pack(fill="x")
        tk.Label(
            insp_head,
            text="Inspector de Red y Seguridad (lo que ve el servidor vs. descifrado local)",
            font=("Segoe UI", 8, "bold"),
            bg=BG_PANEL,
            fg=FG_MUTED,
        ).pack(side="left")
        tk.Button(
            insp_head,
            text="Limpiar",
            command=self._limpiar_inspector,
            bg=BG_HOVER,
            fg=FG_TEXT,
            relief="flat",
            font=("Segoe UI", 8),
            padx=8,
            pady=1,
            cursor="hand2",
        ).pack(side="right")

        insp_body = tk.Frame(self._panel_inspector, bg=BG_PANEL)
        insp_body.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        self._txt_insp = tk.Text(
            insp_body,
            bg="#090d16",
            fg=FG_MUTED,
            font=("Consolas", 8),
            relief="flat",
            height=7,
            state="disabled",
            wrap="word",
        )
        sb_insp = tk.Scrollbar(insp_body, command=self._txt_insp.yview)
        self._txt_insp.config(yscrollcommand=sb_insp.set)
        self._txt_insp.pack(side="left", fill="both", expand=True)
        sb_insp.pack(side="right", fill="y")

        self._txt_insp.tag_configure("red", foreground="#94a3b8")
        self._txt_insp.tag_configure("ok", foreground=GREEN)
        self._txt_insp.tag_configure("alerta", foreground=RED)

        for tag, texto in self._inspector_buffer:
            self._agregar_linea_inspector(tag, texto)
        self._inspector_buffer.clear()

        self._actualizar_lista_contactos()

    # ------------------------------------------------------------------ #
    # Hooks de red (llamados desde hilos de fondo; solo encolan eventos)
    # ------------------------------------------------------------------ #
    def _hook_enviar(self, metodo: str, args: dict) -> None:
        if metodo == "recibir":
            return
        a = json.loads(json.dumps(args))
        if "contrasena" in a:
            a["contrasena"] = "<oculta>"
        if "token" in a:
            a["token"] = a["token"][:8] + "…"
        self._ui_queue.put(("log", ("red", f"→ ENVIADO AL SERVIDOR [{metodo}]: {json.dumps(_recortar(a), ensure_ascii=False)}")))

    def _hook_recibir(self, metodo: str, resultado: Any) -> None:
        if metodo == "recibir" and isinstance(resultado, dict) and not resultado.get("sobres"):
            return
        r = _recortar(resultado)
        if metodo == "login" and isinstance(resultado, dict) and "token" in resultado:
            r = {"token": resultado["token"][:8] + "…"}
        self._ui_queue.put(("log", ("red", f"← RECIBIDO DEL SERVIDOR [{metodo}]: {json.dumps(r, ensure_ascii=False)}")))

    # ------------------------------------------------------------------ #
    # Hilo de sondeo periódico del buzón
    # ------------------------------------------------------------------ #
    def _iniciar_sondeo(self) -> None:
        self._activo = True

        def loop() -> None:
            while self._activo:
                time.sleep(1.0)
                if not self._activo or self._cli is None:
                    continue
                try:
                    with self._cli_lock:
                        if self._cli is None or self._cli.token is None:
                            continue
                        msgs = self._cli.recibir()
                        rech = self._cli.rechazados[self._rechazados_vistos:]
                        self._rechazados_vistos = len(self._cli.rechazados)
                    if msgs or rech:
                        self._ui_queue.put(("entrantes", (msgs, rech)))
                except ErrorServidor as e:
                    if "Sesión" in str(e):
                        with self._cli_lock:
                            if self._cli:
                                self._cli.token = None
                        self._ui_queue.put(("sesion_expirada", None))
                except Exception:
                    pass

        threading.Thread(target=loop, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Cola de eventos hacia el hilo principal de Tkinter
    # ------------------------------------------------------------------ #
    def _procesar_ui_queue(self) -> None:
        while True:
            try:
                tipo, payload = self._ui_queue.get_nowait()
            except queue.Empty:
                break

            if tipo == "log":
                tag, linea = payload
                self._agregar_linea_inspector(tag, linea)
            elif tipo == "login_ok":
                canal, cli, host, puerto, usuarios = payload
                self._canal = canal
                self._cli = cli
                self._usuarios_servidor = usuarios
                self._rechazados_vistos = len(cli.rechazados)
                self._construir_chat(host, puerto)
                self._iniciar_sondeo()
            elif tipo == "login_error":
                if self._login_frame:
                    self._btn_entrar.config(state="normal", text="Conectar y entrar")
                    self._lbl_login_estado.config(text=f"Error: {payload}", fg=RED)
            elif tipo == "usuarios":
                self._usuarios_servidor = payload
                self._actualizar_lista_contactos()
            elif tipo == "enviado":
                par, texto, ctr = payload
                self._agregar_linea_inspector("ok", f"✔ Cifrado localmente con ChaCha20-Poly1305 para {par} [ctr={ctr}]")
                self._actualizar_lista_contactos()
                if self._contacto_actual == par:
                    self._recargar_historial()
                    self._actualizar_banner_contacto()
            elif tipo == "entrantes":
                msgs, rech = payload
                for m in msgs:
                    de = m["de"]
                    self._agregar_linea_inspector("ok", f"📩 DESCIFRADO LOCALMENTE de {de} [ctr={m['ctr']}]: {m['texto']}")
                    if de != self._contacto_actual:
                        self._no_leidos[de] = self._no_leidos.get(de, 0) + 1
                for r in rech:
                    self._agregar_linea_inspector("alerta", f"⛔ SOBRE RECHAZADO de {r['de']}: {r['motivo']}")
                self._actualizar_lista_contactos()
                if self._contacto_actual:
                    self._recargar_historial()
                    self._actualizar_banner_contacto()
            elif tipo == "alerta_clave":
                par, msg = payload
                self._actualizar_lista_contactos()
                self._actualizar_banner_contacto()
                messagebox.showwarning(
                    "Cambio de clave de identidad",
                    f"{msg}\n\nRevise el Safety Number de «{par}» y acepte el cambio solo si es legítimo.",
                    parent=self,
                )
            elif tipo == "error_op":
                messagebox.showerror("Error", str(payload), parent=self)
            elif tipo == "safety_listo":
                par, numero, verificado, alerta = payload
                DialogoSafetyNumber(
                    self,
                    par,
                    numero,
                    verificado,
                    alerta,
                    lambda val, dlg: self._verificar_safety(par, val, dlg),
                    lambda dlg: self._aceptar_cambio_clave(par, dlg),
                )
            elif tipo == "clave_aceptada":
                par = payload
                self._actualizar_lista_contactos()
                self._actualizar_banner_contacto()
                messagebox.showinfo(
                    "Identidad actualizada",
                    f"Se aceptó la nueva identidad de «{par}» (estado: NO verificado).",
                    parent=self,
                )
            elif tipo == "rotado":
                self._agregar_linea_inspector("alerta", "🔑 Identidad rotada. Los contactos verán alerta de cambio de clave.")
                messagebox.showinfo("Claves rotadas", "Se generó una nueva identidad y se publicó en el servidor.", parent=self)
            elif tipo == "sesion_expirada":
                if self._chat_frame:
                    self._lbl_sesion.config(text="  •  ⚠ Sesión expirada (use Re-login)", fg=AMBER)
                    self._agregar_linea_inspector("alerta", "⚠ Token expirado (TTL 15 min). Use 'Re-login' para continuar.")
            elif tipo == "relogin_ok":
                self._lbl_sesion.config(text="  •  Sesión activa", fg=GREEN)
                messagebox.showinfo("Sesión iniciada", "Sesión renovada correctamente.", parent=self)

        self.after(80, self._procesar_ui_queue)

    # ------------------------------------------------------------------ #
    # Acciones de la UI
    # ------------------------------------------------------------------ #
    def _copia_contactos(self) -> dict[str, Any]:
        if not self._cli:
            return {}
        with self._cli_lock:
            return dict(self._cli.contactos)

    def _nombres_en_lista(self) -> list[str]:
        contactos = set(self._copia_contactos().keys())
        todos = (contactos | set(self._usuarios_servidor)) - ({self._cli.usuario} if self._cli else set())
        return sorted(todos)

    def _actualizar_lista_contactos(self) -> None:
        if not self._chat_frame or self._cli is None:
            return
        seleccion = self._contacto_actual
        contactos = self._copia_contactos()
        todos = (set(contactos.keys()) | set(self._usuarios_servidor)) - {self._cli.usuario}
        nombres = sorted(todos)
        self._listbox.delete(0, tk.END)
        idx_sel = None
        for i, nombre in enumerate(nombres):
            c = contactos.get(nombre)
            if c is None:
                pref = "[+]"
            elif c.alerta_cambio:
                pref = "[!]"
            elif c.verificado:
                pref = "[✓]"
            else:
                pref = "[?]"
            n_unread = self._no_leidos.get(nombre, 0)
            suf = f"  ({n_unread})" if n_unread else ""
            self._listbox.insert(tk.END, f"{pref} {nombre}{suf}")
            if c and c.alerta_cambio:
                self._listbox.itemconfig(i, fg=RED)
            elif c and c.verificado:
                self._listbox.itemconfig(i, fg=GREEN)
            elif n_unread:
                self._listbox.itemconfig(i, fg=ACCENT)
            if nombre == seleccion:
                idx_sel = i
        if idx_sel is not None:
            self._listbox.selection_set(idx_sel)

    def _al_seleccionar_contacto(self, _event=None) -> None:
        sel = self._listbox.curselection()
        if not sel:
            return
        nombres = self._nombres_en_lista()
        if sel[0] >= len(nombres):
            return
        self._contacto_actual = nombres[sel[0]]
        self._no_leidos.pop(self._contacto_actual, None)
        self._actualizar_lista_contactos()
        self._actualizar_banner_contacto()
        self._recargar_historial()
        self._entry_msg.config(state="normal")
        self._btn_enviar.config(state="normal")
        self._btn_safety.config(state="normal")
        self._entry_msg.focus_set()

    def _actualizar_banner_contacto(self) -> None:
        par = self._contacto_actual
        if not par or not self._cli:
            return
        self._lbl_contacto.config(text=f"Chat con {par}")
        c = self._copia_contactos().get(par)
        self._btn_aceptar_clave.pack_forget()
        if c is None:
            self._lbl_estado_contacto.config(text="Primer contacto pendiente", fg=FG_MUTED)
        elif c.alerta_cambio:
            self._lbl_estado_contacto.config(text="⚠ ALERTA: clave cambiada", fg=RED)
            self._btn_aceptar_clave.pack(side="right", padx=(0, 8))
        elif c.verificado:
            self._lbl_estado_contacto.config(text="✔ Verificado", fg=GREEN)
        else:
            self._lbl_estado_contacto.config(text="● No verificado", fg=AMBER)

    def _recargar_historial(self) -> None:
        par = self._contacto_actual
        if not par or not self._cli:
            return
        with self._cli_lock:
            hist = self._cli.ver_historial(par)
        self._txt_chat.config(state="normal")
        self._txt_chat.delete("1.0", tk.END)
        if not hist:
            self._txt_chat.insert(
                tk.END,
                f"Aún no hay mensajes con «{par}». El primer envío negociará la sesión X3DH.\n",
                "aviso",
            )
        for h in hist:
            ts = h["ts"]
            ctr = h["ctr"]
            if h["sentido"] == "enviado":
                self._txt_chat.insert(tk.END, f"[{ts}] Tú (ctr={ctr}):\n", "meta_env")
                self._txt_chat.insert(tk.END, f"  {h['texto']}\n\n", "msg_env")
            else:
                self._txt_chat.insert(tk.END, f"[{ts}] {par} (ctr={ctr}):\n", "meta_rec")
                self._txt_chat.insert(tk.END, f"  {h['texto']}\n\n", "msg_rec")
        self._txt_chat.see(tk.END)
        self._txt_chat.config(state="disabled")

    def _enviar_mensaje(self) -> None:
        par = self._contacto_actual
        texto = self._var_msg.get().strip()
        if not par or not texto or not self._cli:
            return
        self._var_msg.set("")

        def worker() -> None:
            try:
                with self._cli_lock:
                    ctr = self._cli.enviar(par, texto)
                self._ui_queue.put(("enviado", (par, texto, ctr)))
            except AlertaCambioDeClave as e:
                self._ui_queue.put(("alerta_clave", (par, str(e))))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _refrescar_usuarios(self) -> None:
        if not self._cli:
            return

        def worker() -> None:
            try:
                with self._cli_lock:
                    usuarios = self._cli.listar_usuarios()
                self._ui_queue.put(("usuarios", usuarios))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _abrir_safety_number(self) -> None:
        par = self._contacto_actual
        if not par or not self._cli:
            return

        def worker() -> None:
            try:
                with self._cli_lock:
                    try:
                        self._cli._consultar_directorio(par)
                    except AlertaCambioDeClave:
                        pass
                    c = self._cli.contactos[par]
                    numero = self._cli.safety_number(par)
                    verificado = c.verificado
                    alerta = c.alerta_cambio
                self._ui_queue.put(("safety_listo", (par, numero, verificado, alerta)))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _verificar_safety(self, par: str, numero: str, dlg: tk.Toplevel) -> None:
        with self._cli_lock:
            ok = self._cli.marcar_verificado(par, numero) if self._cli else False
        self._actualizar_lista_contactos()
        self._actualizar_banner_contacto()
        if ok:
            messagebox.showinfo("Identidad verificada", f"«{par}» quedó marcado como verificado.", parent=dlg)
            dlg.destroy()
        else:
            messagebox.showerror("No coincide", "El safety number NO coincide. No confíe en esta identidad.", parent=dlg)

    def _aceptar_cambio_clave(self, par: str, dlg: tk.Toplevel | None = None) -> None:
        def worker() -> None:
            try:
                with self._cli_lock:
                    self._cli.aceptar_cambio_de_clave(par)
                self._ui_queue.put(("clave_aceptada", par))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        if dlg:
            dlg.destroy()
        threading.Thread(target=worker, daemon=True).start()

    def _aceptar_cambio_directo(self) -> None:
        par = self._contacto_actual
        if not par:
            return
        if messagebox.askyesno(
            "Confirmar cambio de clave",
            f"¿Confirma que «{par}» cambió legítimamente de dispositivo o claves?\n"
            "El contacto volverá al estado NO verificado.",
            parent=self,
        ):
            self._aceptar_cambio_clave(par)

    def _rotar_claves(self) -> None:
        if not self._cli:
            return
        if not messagebox.askyesno(
            "Rotar claves",
            "Se generará una nueva identidad Ed25519/X25519 y sus contactos recibirán una alerta de cambio de clave.\n¿Continuar?",
            parent=self,
        ):
            return

        def worker() -> None:
            try:
                with self._cli_lock:
                    self._cli.rotar_claves()
                self._ui_queue.put(("rotado", None))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    def _relogin(self) -> None:
        if not self._cli:
            return
        pw = simpledialog.askstring("Iniciar sesión", f"Contraseña para «{self._cli.usuario}»:", show="•", parent=self)
        if not pw:
            return

        def worker() -> None:
            try:
                with self._cli_lock:
                    self._cli.login(pw)
                self._ui_queue.put(("relogin_ok", None))
            except Exception as e:
                self._ui_queue.put(("error_op", f"{type(e).__name__}: {e}"))

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------------ #
    # Inspector de red
    # ------------------------------------------------------------------ #
    def _alternar_inspector(self) -> None:
        if not self._chat_frame:
            return
        if self._inspector_visible:
            self._vpaned.forget(self._panel_inspector)
            self._inspector_visible = False
        else:
            self._vpaned.add(self._panel_inspector, minsize=120)
            self._inspector_visible = True

    def _limpiar_inspector(self) -> None:
        self._txt_insp.config(state="normal")
        self._txt_insp.delete("1.0", tk.END)
        self._txt_insp.config(state="disabled")

    def _agregar_linea_inspector(self, tag: str, texto: str) -> None:
        if not self._chat_frame:
            self._inspector_buffer.append((tag, texto))
            return
        self._txt_insp.config(state="normal")
        self._txt_insp.insert(tk.END, f"[{time.strftime('%H:%M:%S')}] {texto}\n", tag)
        self._txt_insp.see(tk.END)
        self._txt_insp.config(state="disabled")

    def _al_cerrar(self) -> None:
        self._activo = False
        if self._cli is not None:
            with self._cli_lock:
                try:
                    self._cli.cerrar()
                except Exception:
                    pass
                self._cli = None
        if self._canal is not None:
            try:
                self._canal.cerrar()
            except Exception:
                pass
            self._canal = None
        self.destroy()


def main() -> None:
    ap = argparse.ArgumentParser(description="Cliente gráfico E2EE (Tkinter)")
    ap.add_argument("usuario", nargs="?", default="", help="nombre de usuario opcional")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--puerto", type=int, default=PUERTO_POR_DEFECTO)
    ap.add_argument("--datos", default="datos_clientes", help="carpeta de las bóvedas locales cifradas")
    args = ap.parse_args()
    app = ChatE2EEApp(args)
    app.mainloop()


if __name__ == "__main__":
    main()
