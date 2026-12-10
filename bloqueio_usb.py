# -*- coding: utf-8 -*-
"""
BloqueioUSB - controle de dispositivos de armazenamento no Windows.

Impede a leitura/escrita de pen drives e HDDs/SSDs externos (USB, adaptadores
USB-SATA, leitores de cartao que aparecem como disco removivel).

Caracteristicas:
 - Roda apenas na bandeja do sistema (sem janela principal).
 - Exige senha para DESLIGAR a protecao e para SAIR.
 - "Vigia" (re-aplica) as chaves do Registro a cada poucos segundos, de modo
   que mexer nelas manualmente e revertido em segundos enquanto o app roda.
 - Precisa rodar como ADMINISTRADOR (o proprio programa se eleva).

O bloqueio real e feito em duas frentes, ambas documentadas pela Microsoft:

 1) Servicos de driver de armazenamento USB:
       HKLM\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR  -> Start = 4 (desativado)
       HKLM\\SYSTEM\\CurrentControlSet\\Services\\UASPStor -> Start = 4 (desativado)
    Com Start=4 o Windows nao carrega o driver, entao um pen drive novo
    sequer e montado.

 2) Politica "Acesso a Armazenamento Removivel" (Removable Storage Access):
       HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices
    Nega leitura/escrita para a classe "Discos Removiveis", valendo tambem
    para dispositivos ja conectados.

Desligar a protecao restaura os valores originais (Start=3) e remove a politica.
"""

import ctypes
import hashlib
import json
import os
import subprocess
import sys
import threading
import queue
import time

# Impede janelas de console piscando ao chamar schtasks
_NO_WINDOW = 0x08000000
TASK_NAME = "BloqueioUSB"

# ---------------------------------------------------------------------------
# Elevacao para Administrador
# ---------------------------------------------------------------------------
def esta_como_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def reexecutar_como_admin():
    """Reinicia o proprio programa pedindo elevacao (UAC)."""
    try:
        params = " ".join('"%s"' % a for a in sys.argv)
        # ShellExecuteW com verbo "runas" dispara o prompt do UAC.
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, None, 1
        )
        return rc > 32  # >32 = sucesso
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Caminho do arquivo de configuracao (fica ao lado do programa = portatil)
# ---------------------------------------------------------------------------
def pasta_base():
    if getattr(sys, "frozen", False):          # rodando como .exe (PyInstaller)
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


CONFIG_PATH = os.path.join(pasta_base(), "config.json")

# Intervalo (segundos) do "vigia" que re-aplica as chaves do Registro.
INTERVALO_VIGIA = 4

# ---------------------------------------------------------------------------
# Configuracao / senha
# ---------------------------------------------------------------------------
import winreg  # noqa: E402  (so existe no Windows; importado apos os utilitarios)


def _hash_senha(senha, salt):
    return hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, 200_000).hex()


def carregar_config():
    if os.path.exists(CONFIG_PATH):
        try:
            with open(CONFIG_PATH, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def salvar_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)
    os.replace(tmp, CONFIG_PATH)


def definir_senha(cfg, senha):
    salt = os.urandom(16)
    cfg["salt"] = salt.hex()
    cfg["hash"] = _hash_senha(senha, salt)
    salvar_config(cfg)


def senha_confere(cfg, senha):
    try:
        salt = bytes.fromhex(cfg["salt"])
        return _hash_senha(senha, salt) == cfg["hash"]
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Manipulacao do Registro (o bloqueio em si)
# ---------------------------------------------------------------------------
SERVICOS_USB = ["USBSTOR", "UASPStor"]  # drivers de armazenamento USB
GUID_DISCOS_REMOVIVEIS = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"


def _ler_start_servico(nome):
    caminho = r"SYSTEM\CurrentControlSet\Services\%s" % nome
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, caminho, 0,
                            winreg.KEY_READ) as k:
            valor, _ = winreg.QueryValueEx(k, "Start")
            return int(valor)
    except FileNotFoundError:
        return None   # servico nao existe nesta maquina
    except Exception:
        return None


def _escrever_start_servico(nome, valor):
    caminho = r"SYSTEM\CurrentControlSet\Services\%s" % nome
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, caminho, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "Start", 0, winreg.REG_DWORD, valor)
        return True
    except FileNotFoundError:
        return False
    except Exception:
        return False


def _aplicar_politica_removivel(negar):
    """Cria/remove a politica de negar leitura e escrita em discos removiveis."""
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
                except FileNotFoundError:
                    pass
                except OSError:
                    # chave base pode ter subchaves; ignora
                    pass
        return True
    except Exception:
        return False


def aplicar_bloqueio(cfg):
    """Ativa o bloqueio, salvando os valores originais na 1a vez."""
    if "start_original" not in cfg:
        originais = {}
        for s in SERVICOS_USB:
            v = _ler_start_servico(s)
            if v is not None:
                originais[s] = v
        cfg["start_original"] = originais
        salvar_config(cfg)

    for s in SERVICOS_USB:
        if _ler_start_servico(s) is not None:
            _escrever_start_servico(s, 4)        # 4 = desativado
    _aplicar_politica_removivel(True)


def remover_bloqueio(cfg):
    """Desativa o bloqueio, restaurando valores originais."""
    originais = cfg.get("start_original", {})
    for s in SERVICOS_USB:
        if _ler_start_servico(s) is not None:
            _escrever_start_servico(s, int(originais.get(s, 3)))  # 3 = manual
    _aplicar_politica_removivel(False)


def bloqueio_esta_ativo():
    for s in SERVICOS_USB:
        if _ler_start_servico(s) == 4:
            return True
    return False


# ---------------------------------------------------------------------------
# Iniciar com o Windows (via Agendador de Tarefas - sem terminal p/ o usuario)
# ---------------------------------------------------------------------------
def _comando_execucao():
    """Monta o comando que a tarefa agendada deve executar."""
    if getattr(sys, "frozen", False):            # .exe (PyInstaller)
        return '"%s"' % sys.executable
    pyw = sys.executable
    if pyw.lower().endswith("python.exe"):
        pyw = pyw[:-len("python.exe")] + "pythonw.exe"
    return '"%s" "%s"' % (pyw, os.path.abspath(__file__))


def inicio_automatico_ativo():
    try:
        r = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME],
                           capture_output=True, creationflags=_NO_WINDOW)
        return r.returncode == 0
    except Exception:
        return False


def definir_inicio_automatico(ativar):
    try:
        if ativar:
            cmd = ["schtasks", "/Create", "/TN", TASK_NAME, "/SC", "ONLOGON",
                   "/RL", "HIGHEST", "/TR", _comando_execucao(), "/F"]
        else:
            cmd = ["schtasks", "/Delete", "/TN", TASK_NAME, "/F"]
        r = subprocess.run(cmd, capture_output=True, creationflags=_NO_WINDOW)
        return r.returncode == 0
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Interface: bandeja (pystray) + dialogos (tkinter)
# ---------------------------------------------------------------------------
import tkinter as tk          # noqa: E402
from tkinter import messagebox  # noqa: E402

import pystray                # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402


def criar_icone(ativo):
    """Gera um icone simples: verde (protegido) ou vermelho (liberado)."""
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    cor = (34, 170, 85) if ativo else (200, 60, 60)
    d.ellipse((6, 6, 58, 58), fill=cor)
    # desenho de um "pen drive" branco
    d.rectangle((26, 18, 38, 40), fill="white")
    d.rectangle((29, 40, 35, 48), fill="white")
    if ativo:
        # tracinho de "proibido"
        d.line((14, 50, 50, 14), fill="white", width=5)
    return img


class App:
    def __init__(self):
        self.cfg = carregar_config()
        self.rodando = True
        self.icon = None
        # Fila para executar dialogos no thread do tkinter (thread principal).
        self._pedidos = queue.Queue()
        self.root = tk.Tk()
        self.root.withdraw()  # esconde a janela raiz: so bandeja

    # ---- ponte thread-safe para dialogos ---------------------------------
    def _no_thread_tk(self, func):
        """Executa func() no thread do tkinter e devolve o resultado."""
        resultado = {}
        evento = threading.Event()

        def wrapper():
            try:
                resultado["valor"] = func()
            except Exception as e:
                resultado["erro"] = e
            finally:
                evento.set()

        self.root.after(0, wrapper)
        evento.wait()
        if "erro" in resultado:
            raise resultado["erro"]
        return resultado.get("valor")

    def _dialogo_senha(self, titulo, mensagem):
        """Cria uma janelinha modal com campo de senha. Roda no thread tk."""
        win = tk.Toplevel(self.root)
        win.title(titulo)
        win.attributes("-topmost", True)
        win.resizable(False, False)
        win.configure(padx=16, pady=14)
        tk.Label(win, text=mensagem).pack(anchor="w")
        var = tk.StringVar()
        ent = tk.Entry(win, show="*", textvariable=var, width=28)
        ent.pack(pady=8)
        ent.focus_set()
        res = {"ok": False}

        def confirmar():
            res["ok"] = True
            win.destroy()

        def cancelar():
            res["ok"] = False
            win.destroy()

        linha = tk.Frame(win)
        linha.pack()
        tk.Button(linha, text="OK", width=10, command=confirmar).pack(side="left", padx=4)
        tk.Button(linha, text="Cancelar", width=10, command=cancelar).pack(side="left", padx=4)
        win.bind("<Return>", lambda e: confirmar())
        win.bind("<Escape>", lambda e: cancelar())

        # centraliza
        win.update_idletasks()
        x = (win.winfo_screenwidth() - win.winfo_width()) // 2
        y = (win.winfo_screenheight() - win.winfo_height()) // 2
        win.geometry("+%d+%d" % (x, y))
        win.grab_set()
        win.wait_window()
        return var.get() if res["ok"] else None

    def pedir_senha(self, titulo="Senha", mensagem="Digite a senha:"):
        return self._no_thread_tk(lambda: self._dialogo_senha(titulo, mensagem))

    def aviso(self, titulo, texto):
        self._no_thread_tk(lambda: messagebox.showinfo(titulo, texto, parent=self.root))

    # ---- primeira execucao: definir senha --------------------------------
    def garantir_senha(self):
        if "hash" in self.cfg:
            return True
        s1 = self.pedir_senha("Definir senha",
                              "Primeira execucao.\nCrie uma senha para proteger o programa:")
        if not s1:
            return False
        s2 = self.pedir_senha("Confirmar senha", "Digite a senha novamente:")
        if s1 != s2:
            self.aviso("BloqueioUSB", "As senhas nao conferem. Tente iniciar de novo.")
            return False
        definir_senha(self.cfg, s1)
        return True

    def validar_senha(self, titulo="Autenticacao"):
        s = self.pedir_senha(titulo, "Digite a senha:")
        if s is None:
            return False
        if senha_confere(self.cfg, s):
            return True
        self.aviso("BloqueioUSB", "Senha incorreta.")
        return False

    # ---- acoes do menu da bandeja ----------------------------------------
    def _texto_status(self, item=None):
        return "Status: BLOQUEADO" if self.cfg.get("ativo") else "Status: liberado"

    def acao_ligar(self, icon, item):
        if self.cfg.get("ativo"):
            return
        aplicar_bloqueio(self.cfg)
        self.cfg["ativo"] = True
        salvar_config(self.cfg)
        self._atualizar_icone()
        self.aviso("BloqueioUSB",
                   "Protecao ATIVADA.\nPen drives e discos externos estao bloqueados.")

    def acao_desligar(self, icon, item):
        if not self.cfg.get("ativo"):
            return
        if not self.validar_senha("Desligar protecao"):
            return
        remover_bloqueio(self.cfg)
        self.cfg["ativo"] = False
        salvar_config(self.cfg)
        self._atualizar_icone()
        self.aviso("BloqueioUSB", "Protecao DESATIVADA.")

    def acao_trocar_senha(self, icon, item):
        if not self.validar_senha("Trocar senha (atual)"):
            return
        n1 = self.pedir_senha("Nova senha", "Digite a nova senha:")
        if not n1:
            return
        n2 = self.pedir_senha("Confirmar", "Repita a nova senha:")
        if n1 != n2:
            self.aviso("BloqueioUSB", "As senhas nao conferem.")
            return
        definir_senha(self.cfg, n1)
        self.aviso("BloqueioUSB", "Senha alterada com sucesso.")

    def acao_toggle_inicio(self, icon, item):
        novo = not inicio_automatico_ativo()
        ok = definir_inicio_automatico(novo)
        if not ok:
            self.aviso("BloqueioUSB",
                       "Nao foi possivel alterar a inicializacao automatica.")
            return
        self.aviso("BloqueioUSB",
                   "Inicializacao com o Windows " +
                   ("ATIVADA." if novo else "desativada."))

    def acao_sair(self, icon, item):
        if not self.validar_senha("Sair do programa"):
            return
        self.rodando = False
        try:
            self.icon.stop()
        except Exception:
            pass
        self.root.after(0, self.root.quit)

    # ---- icone / menu -----------------------------------------------------
    def _atualizar_icone(self):
        if self.icon:
            self.icon.icon = criar_icone(self.cfg.get("ativo", False))
            self.icon.title = "BloqueioUSB - " + (
                "bloqueado" if self.cfg.get("ativo") else "liberado")

    def construir_menu(self):
        return pystray.Menu(
            pystray.MenuItem(self._texto_status, None, enabled=False),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Ativar protecao", self.acao_ligar),
            pystray.MenuItem("Desativar protecao (senha)", self.acao_desligar),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                "Iniciar com o Windows",
                self.acao_toggle_inicio,
                checked=lambda item: inicio_automatico_ativo()),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Trocar senha", self.acao_trocar_senha),
            pystray.MenuItem("Sair (senha)", self.acao_sair),
        )

    # ---- vigia: re-aplica as chaves periodicamente -----------------------
    def _loop_vigia(self):
        while self.rodando:
            if self.cfg.get("ativo") and not bloqueio_esta_ativo():
                aplicar_bloqueio(self.cfg)
                self._atualizar_icone()
            time.sleep(INTERVALO_VIGIA)

    # ---- inicio -----------------------------------------------------------
    def run(self):
        # define senha na 1a vez (dialogo precisa do loop tk; fazemos via after)
        self.icon = pystray.Icon(
            "BloqueioUSB",
            icon=criar_icone(self.cfg.get("ativo", False)),
            title="BloqueioUSB",
            menu=self.construir_menu(),
        )

        def pos_inicio():
            if not self.garantir_senha():
                self.aviso("BloqueioUSB", "Sem senha definida. O programa sera encerrado.")
                self.acao_sair_forcado()
                return
            # reaplica estado salvo (ex.: continuava bloqueado antes de reiniciar)
            if self.cfg.get("ativo"):
                aplicar_bloqueio(self.cfg)
                self._atualizar_icone()
            threading.Thread(target=self._loop_vigia, daemon=True).start()

        # roda o icone em thread separado; tkinter fica no thread principal
        threading.Thread(target=self.icon.run, daemon=True).start()
        self.root.after(300, pos_inicio)
        self.root.mainloop()

    def acao_sair_forcado(self):
        self.rodando = False
        try:
            self.icon.stop()
        except Exception:
            pass
        self.root.after(0, self.root.quit)


def main():
    if os.name != "nt":
        print("Este programa so funciona no Windows.")
        return
    if not esta_como_admin():
        # tenta reiniciar elevado; se o usuario recusar o UAC, encerra.
        if reexecutar_como_admin():
            return
        ctypes.windll.user32.MessageBoxW(
            0,
            "O BloqueioUSB precisa ser executado como Administrador.",
            "BloqueioUSB", 0x10)
        return
    App().run()


if __name__ == "__main__":
    main()
