# USblock — versão nativa (C# / .NET Framework 4.8)

Mesma função das versões anteriores — **bloquear pen drives e discos externos**,
mantendo teclado/mouse/fones USB — mas agora:

- **Leve de verdade:** `dist_cs\USblock.exe` tem **~250 KB** (contra ~31 MB da
  versão Python).
- **Sem instalar runtime:** usa o **.NET Framework 4.8**, que **já vem no Windows
  10/11**.
- **Serviço do Windows "de verdade":** aparece no **`services.msc`** como
  *"USblock - Controle de USB"*, inicia automático no boot e, se for morto, o
  Windows o reinicia (configuração de *recovery*).

> É a versão recomendada. As versões `BloqueioUSB` (simples) e `usblock.py`
> (Python) continuam no projeto como referência/alternativa.

---

## 1. Arquitetura (por que resiste ao usuário comum)

```
  +-------------------------------+        +-----------------------------+
  |  SERVICO USblock (LocalSystem) |        |  BANDEJA (roda como você)   |
  |  - Aplica e vigia o bloqueio   |  IPC   |  - Ícone, menu, senha       |
  |  - Inicia no BOOT (antes do    | <────> |  - Só manda "pedidos"       |
  |    login) via services.msc     | arquivo|  - Se fechar, proteção segue|
  |  - Usuário comum NÃO para/mata |        |                             |
  +-------------------------------+        +-----------------------------+
```

- **Serviço como `LocalSystem`**: um usuário comum **não consegue parar nem
  encerrar** (Acesso negado). Sobe no boot, antes do login.
- **Bandeja como usuário**: controle remoto. Fechou? A proteção (serviço) segue.
- **IPC por arquivo com validação no serviço**: a bandeja grava um "pedido" numa
  pasta onde o usuário **só escreve, não lê**; o serviço **valida a senha**
  (PBKDF2) e executa. O hash fica em `config.txt`, legível **só por
  SYSTEM/Administradores**.

### Bloqueio (mesma base técnica)
```
HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR   Start=4  (driver desativado)
HKLM\SYSTEM\CurrentControlSet\Services\UASPStor  Start=4
HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices
     \{53f5630d-...}  Deny_Read=1, Deny_Write=1
```
Só a **classe de armazenamento**. Teclado (`kbdhid`), mouse (`mouhid`) e áudio
(`usbaudio`) usam drivers diferentes — **intactos**.

---

## 2. Instalar (um clique, sem terminal)

1. Baixe o projeto e dê **duplo-clique em `build_csharp.bat`** para gerar o executável
   (o repositório traz só o código-fonte).
2. **Duplo-clique em `dist_cs\USblock.exe`.**
3. Pede **Administrador uma vez** (UAC → "Sim" / credenciais de admin).
4. **Crie a senha** (digite e confirme).
5. Instala, **registra o serviço**, **já ativa o bloqueio** e mostra o ícone.

Nos bastidores a instalação:
- Copia o exe para `C:\Program Files\USblock\`.
- Cria `C:\ProgramData\USblock\` (config/status/requests) com as permissões certas.
- Registra o serviço **USblock** (`sc create ... obj= LocalSystem start= auto`).
- Liga o tray automático no logon (`HKLM\...\Run`).

> **Não aparece em "Aplicativos Instalados"**: não há pacote MSI/Setup; são serviço
> + arquivos.

---

## 3. Uso (menu da bandeja)

- **Ativar proteção** — liga (sem senha; é o lado seguro).
- **Desativar proteção (senha)** — pede a senha; o serviço valida e libera.
- **Trocar senha** — pede atual + nova.
- **Desinstalar (admin+senha)** — abre a desinstalação.
- **Fechar ícone** — fecha **só o ícone**; ⚠️ a proteção (serviço) **continua**.

Você também pode conferir/parar o serviço em **`services.msc`** (precisa de admin).

---

## 4. Desinstalar

- Menu da bandeja → **"Desinstalar (admin+senha)"**, ou
- Rode `USblock.exe --uninstall` (pede admin + senha).

Restaura o Registro, remove o serviço, o autostart e as pastas.

---

## 5. Proteção máxima (o mesmo princípio)

Impede o **usuário comum**. Mas **outro administrador** sempre pode parar/remover o
serviço — não existe "imatável para admin". A blindagem real é:
**serviço USblock + conta de uso diário do tipo "Padrão" (sem admin).**

---

## 6. Esqueci a senha (admin)

1. `sc stop USblock` e `sc delete USblock` (num CMD de administrador).
2. Apague `C:\ProgramData\USblock`.
3. Reverta o Registro: `USBSTOR`/`UASPStor` `Start=3`; apague a chave
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`.
4. Apague o valor `USblock` em `HKLM\...\CurrentVersion\Run`.
5. Rode o `USblock.exe` de novo para reinstalar.

---

## 7. Recompilar (só se mexer no código)

**Duplo-clique em `build_csharp.bat`.** Ele usa o compilador C# que já existe no
Windows (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) — **não precisa
instalar nada**. Saída: `dist_cs\USblock.exe`.

---

## 8. Arquivos

| Arquivo | Função |
|---|---|
| `src\USblock.cs` | Código-fonte C# (serviço + bandeja + instalador + IPC) |
| `src\app.manifest` | Manifesto (asInvoker + visual styles) |
| `logo.ico` / `logo.png` | Ícone |
| `build_csharp.bat` | Recompila (duplo-clique) |
| `dist_cs\USblock.exe` | O aplicativo (~250 KB), gerado pelo `build_csharp.bat` |
| `usblock.py` | Versão alternativa em Python ([guia](docs/versao-python.md)) |
| `bloqueio_usb.py` | Primeira versão, simples ([guia](docs/versao-simples.md)) |

---

## 9. Limites honestos

1. Não é criptografia: não protege o dado se tirarem o disco e lerem noutra máquina.
2. Admin sempre pode desfazer; a força vem de usar **conta padrão** no dia a dia.
3. Precisa do **.NET Framework 4.8** (presente por padrão no Windows 10/11; em
   instalações muito enxutas pode ser necessário habilitá-lo em "Recursos do
   Windows").
