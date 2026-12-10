# -*- coding: utf-8 -*-
"""
USblock - versao endurecida (hardened) de controle de dispositivos USB.

Bloqueia a leitura/escrita de pen drives e HDDs/SSDs externos, mantendo
teclado, mouse, fones e demais dispositivos USB funcionando normalmente.

ARQUITETURA (por que e "a prova" de usuario comum):

  +---------------------------+        +----------------------------+
  |  ENFORCER (roda como       |        |  BANDEJA (roda como voce)  |
  |  SYSTEM, via tarefa no boot)|  IPC  |  - Icone, menu, senha      |
  |  - Aplica e vigia o bloqueio|<----->|  - So manda pedidos        |
  |  - Usuario comum NAO mata   | arquivo|  - Se fechar, protecao segue|
  +---------------------------+        +----------------------------+

  * O ENFORCER roda como SYSTEM: um usuario comum nao consegue encerra-lo
    (Acesso Negado), e ele inicia ANTES do login.
  * A BANDEJA roda como usuario normal. Para ligar/desligar, ela deposita um
    "pedido" numa pasta onde o usuario so pode ESCREVER (nao ler). O ENFORCER
    valida a SENHA e executa. O hash da senha fica em config.json, legivel
    apenas por SYSTEM/Administradores.

MODOS (um unico executavel):
  USblock.exe                -> bandeja (ou instalacao, se ainda nao instalado)
  USblock.exe --enforcer     -> servico SYSTEM (chamado pela tarefa do boot)
  USblock.exe --install      -> instalador (eleva, cria senha, registra tudo)
  USblock.exe --uninstall    -> desinstalador (eleva, pede senha, remove tudo)

Bloqueio real (igual a versao simples, documentado pela Microsoft):
  HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR  Start=4 (desativado)
  HKLM\\SYSTEM\\CurrentControlSet\\Services\\UASPStor Start=4
  HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices
      {53f5630d-...}\\Deny_Read=1, Deny_Write=1  (classe Discos Removiveis)
"""

import ctypes
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time

# ---------------------------------------------------------------------------
# Constantes / caminhos
# ---------------------------------------------------------------------------
APP_NAME = "USblock"
_NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW (evita janelas piscando)

PROGRAMDATA = os.environ.get("ProgramData", r"C:\ProgramData")
DATA_DIR = os.path.join(PROGRAMDATA, APP_NAME)
CONFIG_PATH = os.path.join(DATA_DIR, "config.json")    # SYSTEM/Admin somente
STATUS_PATH = os.path.join(DATA_DIR, "status.json")    # Usuarios podem LER
REQ_DIR = os.path.join(DATA_DIR, "requests")           # Usuarios so ESCREVEM

PROGRAMFILES = os.environ.get("ProgramFiles", r"C:\Program Files")
INSTALL_DIR = os.path.join(PROGRAMFILES, APP_NAME)
INSTALL_EXE = os.path.join(INSTALL_DIR, "USblock.exe")

TASK_ENFORCER = "USblock-Enforcer"
TASK_TRAY = "USblock-Tray"

INTERVALO_ENFORCER = 3  # segundos entre ciclos de vigia

import winreg  # noqa: E402


# ---------------------------------------------------------------------------
# Utilitarios de recurso (icone embutido no .exe)
# ---------------------------------------------------------------------------
def resource_path(nome):
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, nome)


def exe_atual():
    """Caminho do executavel atual (so faz sentido quando empacotado)."""
    return sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__)


def esta_empacotado():
    return getattr(sys, "frozen", False)


# ---------------------------------------------------------------------------
# Admin / elevacao
# ---------------------------------------------------------------------------
def esta_como_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def reexecutar_elevado(args):
    """Reinicia o proprio exe, elevado, com os argumentos dados."""
    try:
        params = " ".join('"%s"' % a for a in args)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", exe_atual(), params, None, 1)
        return rc > 32
    except Exception:
        return False


def msgbox(texto, titulo=APP_NAME, estilo=0x40):
    ctypes.windll.user32.MessageBoxW(0, texto, titulo, estilo)


# ---------------------------------------------------------------------------
# Senha (PBKDF2-SHA256)
# ---------------------------------------------------------------------------
def hash_senha(senha, salt):
    return hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, 200_000).hex()


def senha_confere(cfg, senha):
    try:
        salt = bytes.fromhex(cfg["salt"])
        return hash_senha(senha, salt) == cfg["hash"]
    except Exception:
        return False


def montar_credencial(senha):
    salt = os.urandom(16)
    return {"salt": salt.hex(), "hash": hash_senha(senha, salt)}


# ---------------------------------------------------------------------------
# Config / status
# ---------------------------------------------------------------------------
def carregar_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def salvar_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


def ler_status():
    try:
        with open(STATUS_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def escrever_status(cfg, last_id=None, last_ok=None):
    st = {
        "state": cfg.get("state", "off"),
        "ts": int(time.time()),
    }
    if last_id is not None:
        st["last_id"] = last_id
        st["last_ok"] = bool(last_ok)
    else:
        ant = ler_status()
        if "last_id" in ant:
            st["last_id"] = ant["last_id"]
            st["last_ok"] = ant.get("last_ok")
    tmp = STATUS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f)
    os.replace(tmp, STATUS_PATH)


# ---------------------------------------------------------------------------
# Registro (o bloqueio em si)
# ---------------------------------------------------------------------------
SERVICOS_USB = ["USBSTOR", "UASPStor"]
GUID_DISCOS_REMOVIVEIS = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"


def _ler_start(nome):
    caminho = r"SYSTEM\CurrentControlSet\Services\%s" % nome
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, caminho, 0,
                            winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, "Start")
            return int(v)
    except Exception:
        return None


def _escrever_start(nome, valor):
    caminho = r"SYSTEM\CurrentControlSet\Services\%s" % nome
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, caminho, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "Start", 0, winreg.REG_DWORD, valor)
        return True
    except Exception:
        return False


def _politica_removivel(negar):
    base = r"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices"
    sub = base + "\\" + GUID_DISCOS_REMOVIVEIS
    try:
        if negar:
            with winreg.CreateKey(winreg.HKEY_LOCAL_MACHINE, sub) as k:
                winreg.SetValueEx(k, "Deny_Read", 0, winreg.REG_DWORD, 1)
                winreg.SetValueEx(k, "Deny_Write", 0, winreg.REG_DWORD, 1)
        else:
            for chave in (sub, base):
                try:
                    winreg.DeleteKey(winreg.HKEY_LOCAL_MACHINE, chave)
                except Exception:
                    pass
        return True
    except Exception:
        return False


def aplicar_bloqueio(cfg):
    if "start_original" not in cfg:
        originais = {}
        for s in SERVICOS_USB:
            v = _ler_start(s)
            if v is not None:
                originais[s] = v
        cfg["start_original"] = originais
    for s in SERVICOS_USB:
        if _ler_start(s) is not None:
            _escrever_start(s, 4)
    _politica_removivel(True)


def remover_bloqueio(cfg):
    originais = cfg.get("start_original", {})
    for s in SERVICOS_USB:
        if _ler_start(s) is not None:
            _escrever_start(s, int(originais.get(s, 3)))
    _politica_removivel(False)


def bloqueio_ativo_no_registro():
    for s in SERVICOS_USB:
        if _ler_start(s) == 4:
            return True
    return False


# ---------------------------------------------------------------------------
# IPC - a bandeja deposita pedidos; o enforcer processa
# ---------------------------------------------------------------------------
def enviar_pedido(acao, senha=None, extra=None):
    """Grava um pedido em REQ_DIR e retorna o id (para conferir o ack)."""
    pid = secrets.token_hex(8)
    pedido = {"id": pid, "acao": acao}
    if senha is not None:
        pedido["senha"] = senha
    if extra:
        pedido.update(extra)
    caminho = os.path.join(REQ_DIR, pid + ".json")
    try:
        with open(caminho, "w", encoding="utf-8") as f:
            json.dump(pedido, f)
        return pid
    except Exception:
        return None


def esperar_ack(pid, timeout=8):
    """Espera o enforcer marcar last_id==pid no status. Retorna last_ok ou None."""
    fim = time.time() + timeout
    while time.time() < fim:
        st = ler_status()
        if st.get("last_id") == pid:
            return bool(st.get("last_ok"))
        time.sleep(0.3)
    return None


def processar_pedidos(cfg):
    """(Enforcer) Le, valida e executa os pedidos pendentes."""
    try:
        arquivos = os.listdir(REQ_DIR)
    except Exception:
        return
    for nome in arquivos:
        if not nome.endswith(".json"):
            continue
        caminho = os.path.join(REQ_DIR, nome)
        try:
            with open(caminho, "r", encoding="utf-8") as f:
                ped = json.load(f)
        except Exception:
            continue  # pode estar sendo escrito; tenta no proximo ciclo
        acao = ped.get("acao")
        pid = ped.get("id")
        ok = False
        if acao == "enable":
            cfg["state"] = "on"
            aplicar_bloqueio(cfg)
            salvar_config(cfg)
            ok = True
        elif acao == "disable":
            if senha_confere(cfg, ped.get("senha", "")):
                cfg["state"] = "off"
                remover_bloqueio(cfg)
                salvar_config(cfg)
                ok = True
        elif acao == "changepw":
            if senha_confere(cfg, ped.get("senha", "")):
                cfg.update(montar_credencial(ped.get("nova", "")))
                salvar_config(cfg)
                ok = True
        escrever_status(cfg, last_id=pid, last_ok=ok)
        try:
            os.remove(caminho)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# MODO ENFORCER (SYSTEM)
# ---------------------------------------------------------------------------
def modo_enforcer():
    cfg = carregar_config()
    if not cfg:
        return  # sem config = nao instalado
    # aplica estado salvo imediatamente
    if cfg.get("state") == "on":
        aplicar_bloqueio(cfg)
        salvar_config(cfg)
    escrever_status(cfg)
    while True:
        cfg = carregar_config()
        if cfg.get("state") == "on" and not bloqueio_ativo_no_registro():
            aplicar_bloqueio(cfg)
            salvar_config(cfg)
        processar_pedidos(cfg)
        escrever_status(cfg)
        time.sleep(INTERVALO_ENFORCER)


# ---------------------------------------------------------------------------
# Dialogos (tkinter) - usados no instalador e na bandeja
# ---------------------------------------------------------------------------
def _dialogo_senha(root, titulo, mensagem, confirmar=False):
    import tkinter as tk
    win = tk.Toplevel(root)
    win.title(titulo)
    win.attributes("-topmost", True)
    win.resizable(False, False)
    win.configure(padx=16, pady=14)
    tk.Label(win, text=mensagem, justify="left").pack(anchor="w")
    tk.Label(win, text="Senha:").pack(anchor="w", pady=(8, 0))
    v1 = tk.StringVar()
    e1 = tk.Entry(win, show="*", textvariable=v1, width=30)
    e1.pack()
    e1.focus_set()
    v2 = tk.StringVar()
    if confirmar:
        tk.Label(win, text="Confirmar senha:").pack(anchor="w", pady=(8, 0))
        tk.Entry(win, show="*", textvariable=v2, width=30).pack()
    res = {"ok": False}

    def ok():
        res["ok"] = True
        win.destroy()

    def cancel():
        res["ok"] = False
        win.destroy()

    linha = tk.Frame(win)
    linha.pack(pady=(12, 0))
    tk.Button(linha, text="OK", width=10, command=ok).pack(side="left", padx=4)
    tk.Button(linha, text="Cancelar", width=10, command=cancel).pack(side="left", padx=4)
    win.bind("<Return>", lambda e: ok())
    win.bind("<Escape>", lambda e: cancel())
    win.update_idletasks()
    x = (win.winfo_screenwidth() - win.winfo_width()) // 2
    y = (win.winfo_screenheight() - win.winfo_height()) // 2
    win.geometry("+%d+%d" % (x, y))
    win.grab_set()
    win.wait_window()
    if not res["ok"]:
        return None
    if confirmar and v1.get() != v2.get():
        return False  # senhas diferentes
    return v1.get()


# ---------------------------------------------------------------------------
# ACLs - permissoes das pastas/arquivos
# ---------------------------------------------------------------------------
def _icacls(args):
    subprocess.run(["icacls"] + args, capture_output=True, creationflags=_NO_WINDOW)


def aplicar_permissoes():
    # Pasta base: SYSTEM/Admin total; Usuarios apenas leem (p/ status.json)
    _icacls([DATA_DIR, "/inheritance:r",
             "/grant:r", "*S-1-5-18:(OI)(CI)F",   # SYSTEM
             "/grant:r", "*S-1-5-32-544:(OI)(CI)F",  # Administradores
             "/grant:r", "*S-1-5-32-545:(OI)(CI)RX"])  # Usuarios: ler/executar
    # config.json: remove Usuarios (hash da senha nao pode ser lido)
    _icacls([CONFIG_PATH, "/inheritance:r",
             "/grant:r", "*S-1-5-18:F",
             "/grant:r", "*S-1-5-32-544:F"])
    # requests: Usuarios SO ESCREVEM (W), nao leem nem listam
    _icacls([REQ_DIR, "/inheritance:r",
             "/grant:r", "*S-1-5-18:(OI)(CI)F",
             "/grant:r", "*S-1-5-32-544:(OI)(CI)F",
             "/grant:r", "*S-1-5-32-545:(OI)(CI)(W)"])


# ---------------------------------------------------------------------------
# Tarefas agendadas
# ---------------------------------------------------------------------------
def _schtasks(args):
    return subprocess.run(["schtasks"] + args, capture_output=True,
                          creationflags=_NO_WINDOW)


def tarefa_existe(nome):
    return _schtasks(["/Query", "/TN", nome]).returncode == 0


def criar_tarefas():
    # Enforcer: SYSTEM, inicia no boot, privilegio maximo
    _schtasks(["/Create", "/TN", TASK_ENFORCER, "/RU", "SYSTEM",
               "/SC", "ONSTART", "/RL", "HIGHEST",
               "/TR", '"%s" --enforcer' % INSTALL_EXE, "/F"])
    # Bandeja: no logon, como o usuario (privilegio limitado)
    _schtasks(["/Create", "/TN", TASK_TRAY, "/SC", "ONLOGON", "/RL", "LIMITED",
               "/TR", '"%s"' % INSTALL_EXE, "/F"])


def remover_tarefas():
    _schtasks(["/End", "/TN", TASK_ENFORCER])
    _schtasks(["/Delete", "/TN", TASK_ENFORCER, "/F"])
    _schtasks(["/Delete", "/TN", TASK_TRAY, "/F"])


# ---------------------------------------------------------------------------
# MODO INSTALAR
# ---------------------------------------------------------------------------
def modo_instalar():
    if not esta_como_admin():
        reexecutar_elevado(["--install"])
        return
    if not esta_empacotado():
        msgbox("A instalacao so funciona com o USblock.exe compilado.", APP_NAME, 0x10)
        return

    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    senha = _dialogo_senha(
        root, "USblock - criar senha",
        "Instalacao do USblock.\nCrie uma senha para controlar a protecao:",
        confirmar=True)
    root.destroy()
    if senha is None:
        return
    if senha is False or senha == "":
        msgbox("As senhas nao conferem (ou vazia). Instalacao cancelada.", APP_NAME, 0x10)
        return

    # cria pastas
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(REQ_DIR, exist_ok=True)
    os.makedirs(INSTALL_DIR, exist_ok=True)

    # copia o executavel para Program Files (usuario comum nao substitui)
    try:
        if os.path.abspath(exe_atual()).lower() != INSTALL_EXE.lower():
            shutil.copy2(exe_atual(), INSTALL_EXE)
    except Exception as e:
        msgbox("Falha ao copiar o executavel:\n%s" % e, APP_NAME, 0x10)
        return

    # grava config inicial (protecao JA ligada)
    cfg = {"state": "on"}
    cfg.update(montar_credencial(senha))
    aplicar_bloqueio(cfg)       # salva start_original e aplica
    salvar_config(cfg)
    escrever_status(cfg)

    aplicar_permissoes()
    criar_tarefas()
    _schtasks(["/Run", "/TN", TASK_ENFORCER])  # inicia o enforcer agora

    # tenta abrir a bandeja ja como usuario normal (via explorer = sem elevacao)
    try:
        subprocess.Popen(["explorer.exe", INSTALL_EXE])
    except Exception:
        pass

    msgbox("USblock instalado e ATIVO.\n\n"
           "- Pen drives e discos externos estao bloqueados.\n"
           "- Teclado, mouse e fones USB continuam normais.\n"
           "- O icone aparece na bandeja (ou no proximo login).\n"
           "- A protecao roda como servico e inicia sozinha no boot.",
           APP_NAME, 0x40)


# ---------------------------------------------------------------------------
# MODO DESINSTALAR
# ---------------------------------------------------------------------------
def modo_desinstalar():
    if not esta_como_admin():
        reexecutar_elevado(["--uninstall"])
        return
    cfg = carregar_config()
    import tkinter as tk
    root = tk.Tk()
    root.withdraw()
    senha = _dialogo_senha(root, "USblock - desinstalar",
                           "Digite a senha para desinstalar o USblock:")
    root.destroy()
    if not senha:
        return
    if not senha_confere(cfg, senha):
        msgbox("Senha incorreta. Desinstalacao cancelada.", APP_NAME, 0x10)
        return

    remover_tarefas()
    time.sleep(1)                 # garante que o enforcer parou
    remover_bloqueio(cfg)         # restaura o Registro
    # remove dados
    try:
        shutil.rmtree(DATA_DIR, ignore_errors=True)
    except Exception:
        pass
    # agenda remocao da pasta de instalacao (nao da p/ apagar o exe em uso)
    try:
        bat = os.path.join(os.environ.get("TEMP", r"C:\Windows\Temp"),
                           "usblock_rm.bat")
        with open(bat, "w", encoding="ascii") as f:
            f.write("@echo off\r\nping 127.0.0.1 -n 3 >nul\r\n")
            f.write('rmdir /s /q "%s"\r\n' % INSTALL_DIR)
            f.write('del "%%~f0"\r\n')
        subprocess.Popen(["cmd", "/c", bat], creationflags=_NO_WINDOW)
    except Exception:
        pass
    msgbox("USblock desinstalado. O Registro foi restaurado.", APP_NAME, 0x40)


# ---------------------------------------------------------------------------
# MODO BANDEJA
# ---------------------------------------------------------------------------
class Bandeja:
    def __init__(self):
        import tkinter as tk
        import pystray
        from PIL import Image

        self._tk = tk
        self._pystray = pystray
        self.root = tk.Tk()
        self.root.withdraw()
        try:
            self.img = Image.open(resource_path("logo.png"))
        except Exception:
            self.img = Image.new("RGBA", (64, 64), (26, 54, 191, 255))
        self.icon = None

    # ---- ponte p/ dialogos no thread do tkinter --------------------------
    def _no_tk(self, func):
        resultado = {}
        ev = threading.Event()

        def wrap():
            try:
                resultado["v"] = func()
            except Exception as e:
                resultado["e"] = e
            finally:
                ev.set()
        self.root.after(0, wrap)
        ev.wait()
        if "e" in resultado:
            raise resultado["e"]
        return resultado.get("v")

    def pedir_senha(self, titulo, confirmar=False, mensagem="Autenticacao:"):
        return self._no_tk(lambda: _dialogo_senha(self.root, titulo, mensagem, confirmar))

    def aviso(self, texto):
        from tkinter import messagebox
        self._no_tk(lambda: messagebox.showinfo(APP_NAME, texto, parent=self.root))

    # ---- estado -----------------------------------------------------------
    def _estado_on(self):
        return ler_status().get("state") == "on"

    def _texto_status(self, item=None):
        return "Status: BLOQUEADO" if self._estado_on() else "Status: liberado"

    # ---- acoes ------------------------------------------------------------
    def acao_ativar(self, icon, item):
        if self._estado_on():
            return
        pid = enviar_pedido("enable")
        if pid and esperar_ack(pid):
            self.aviso("Protecao ATIVADA.")
        else:
            self.aviso("Nao foi possivel ativar (o servico respondeu?).")
        self._refrescar()

    def acao_desativar(self, icon, item):
        if not self._estado_on():
            return
        senha = self.pedir_senha("Desativar protecao")
        if not senha:
            return
        pid = enviar_pedido("disable", senha=senha)
        ok = esperar_ack(pid) if pid else None
        if ok:
            self.aviso("Protecao DESATIVADA.")
        elif ok is False:
            self.aviso("Senha incorreta.")
        else:
            self.aviso("O servico nao respondeu.")
        self._refrescar()

    def acao_trocar_senha(self, icon, item):
        atual = self.pedir_senha("Trocar senha", mensagem="Senha atual:")
        if not atual:
            return
        nova = self.pedir_senha("Nova senha", confirmar=True, mensagem="Defina a nova senha:")
        if nova is None:
            return
        if nova is False or nova == "":
            self.aviso("As senhas nao conferem (ou vazia).")
            return
        pid = enviar_pedido("changepw", senha=atual, extra={"nova": nova})
        ok = esperar_ack(pid) if pid else None
        if ok:
            self.aviso("Senha alterada com sucesso.")
        elif ok is False:
            self.aviso("Senha atual incorreta.")
        else:
            self.aviso("O servico nao respondeu.")

    def acao_desinstalar(self, icon, item):
        self.aviso("Sera aberta a desinstalacao (pedira Administrador e a senha).")
        reexecutar_elevado(["--uninstall"])

    def acao_sair(self, icon, item):
        self.aviso("Fechando apenas o icone.\n"
                   "A PROTECAO CONTINUA ativa em segundo plano (servico).")
        try:
            self.icon.stop()
        except Exception:
            pass
        self.root.after(0, self.root.quit)

    # ---- icone ------------------------------------------------------------
    def _refrescar(self):
        if self.icon:
            self.icon.title = "%s - %s" % (
                APP_NAME, "bloqueado" if self._estado_on() else "liberado")
            try:
                self.icon.update_menu()
            except Exception:
                pass

    def _loop_refresh(self):
        while True:
            self._refrescar()
            time.sleep(4)

    def construir_menu(self):
        P = self._pystray
        return P.Menu(
            P.MenuItem(self._texto_status, None, enabled=False),
            P.Menu.SEPARATOR,
            P.MenuItem("Ativar protecao", self.acao_ativar),
            P.MenuItem("Desativar protecao (senha)", self.acao_desativar),
            P.Menu.SEPARATOR,
            P.MenuItem("Trocar senha", self.acao_trocar_senha),
            P.MenuItem("Desinstalar (admin+senha)", self.acao_desinstalar),
            P.MenuItem("Fechar icone", self.acao_sair),
        )

    def run(self):
        P = self._pystray
        self.icon = P.Icon(APP_NAME, icon=self.img, title=APP_NAME,
                           menu=self.construir_menu())
        threading.Thread(target=self.icon.run, daemon=True).start()
        threading.Thread(target=self._loop_refresh, daemon=True).start()
        self.root.mainloop()


def modo_bandeja():
    Bandeja().run()


# ---------------------------------------------------------------------------
# Entrada
# ---------------------------------------------------------------------------
def main():
    if os.name != "nt":
        print("Somente Windows.")
        return
    args = [a.lower() for a in sys.argv[1:]]
    if "--enforcer" in args:
        modo_enforcer()
    elif "--install" in args:
        modo_instalar()
    elif "--uninstall" in args:
        modo_desinstalar()
    else:
        # sem argumentos: se ja instalado -> bandeja; senao -> instalar
        if os.path.exists(CONFIG_PATH) and tarefa_existe(TASK_ENFORCER):
            modo_bandeja()
        else:
            modo_instalar()


if __name__ == "__main__":
    main()
