# USblock — versão endurecida

> O repositório traz só o código-fonte: o `dist\USblock.exe` citado abaixo precisa ser compilado antes.
> Os caminhos são relativos à raiz do projeto. Versão recomendada: [C#](../README.md).

Controle de dispositivos USB para Windows: **bloqueia pen drives e HDDs/SSDs
externos**, mantendo **teclado, mouse, fones e demais USB funcionando**. Roda só
na bandeja, exige senha e — o ponto desta versão — a proteção roda como **serviço
`SYSTEM`** que um usuário comum **não consegue encerrar**.

> Esta é a evolução do `BloqueioUSB` simples. O arquivo que você usa é
> **`dist\USblock.exe`**.

---

## 1. Por que é "endurecida" (a arquitetura)

```
  +-------------------------------+        +-----------------------------+
  |  ENFORCER  (roda como SYSTEM) |        |  BANDEJA (roda como você)   |
  |  - Aplica e vigia o bloqueio  |  IPC   |  - Ícone, menu, senha       |
  |  - Inicia no BOOT (antes do   | <────> |  - Só manda "pedidos"       |
  |    login)                     | arquivo|  - Se fechar, proteção segue|
  |  - Usuário comum NÃO mata     |        |                             |
  +-------------------------------+        +-----------------------------+
```

- **Enforcer como `SYSTEM`**: é a conta mais alta do Windows. No Gerenciador de
  Tarefas, "Finalizar" nele dá **Acesso negado** para usuário comum. E ele sobe
  **no boot**, antes de alguém logar — não há janela desprotegida.
- **Bandeja como usuário**: é só o controle remoto. Mataram a bandeja? O enforcer
  continua bloqueando.
- **Comunicação segura por arquivo (IPC):** a bandeja grava um "pedido" na pasta
  `requests`, onde o usuário **só pode escrever, não ler**. O enforcer (SYSTEM)
  **valida a senha** e executa. O hash da senha fica em `config.json`, legível
  **só por SYSTEM/Administradores**. Assim, nem lendo os arquivos o usuário comum
  descobre a senha ou burla o controle.

### O bloqueio em si (mesma base técnica da versão simples)
```
HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR   -> Start = 4  (driver desativado)
HKLM\SYSTEM\CurrentControlSet\Services\UASPStor  -> Start = 4
HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices
     \{53f5630d-...}  -> Deny_Read = 1, Deny_Write = 1
```
Só a **classe de armazenamento** é afetada. Teclado (`kbdhid`), mouse (`mouhid`)
e áudio (`usbaudio`) usam drivers diferentes — **ficam intactos**.

---

## 2. Instalar (um clique, sem terminal)

1. **Duplo-clique em `dist\USblock.exe`.**
2. Como ainda não está instalado, ele chama a **instalação** e pede **Administrador
   uma única vez** (UAC → "Sim", ou credenciais de admin se a conta for padrão).
3. **Crie a senha** (digite e confirme).
4. Pronto: instala tudo, **já ativa o bloqueio** e mostra o ícone na bandeja.

O que a instalação faz nos bastidores:
- Copia o exe para `C:\Program Files\USblock\` (usuário comum não troca o arquivo).
- Cria `C:\ProgramData\USblock\` com as permissões descritas acima.
- Registra 2 tarefas: **`USblock-Enforcer`** (SYSTEM, no boot) e **`USblock-Tray`**
  (sua bandeja, no logon).
- Inicia o enforcer na hora.

> **Não aparece em "Aplicativos Instalados"**: não há instalador MSI/Setup; são só
> tarefas agendadas e arquivos. Logo, nada na lista de Apps & Recursos.

---

## 3. Uso diário (menu da bandeja)

- **Ativar proteção** — liga (não pede senha; é o lado seguro).
- **Desativar proteção (senha)** — pede a senha; o enforcer valida e libera.
- **Trocar senha** — pede a atual e a nova.
- **Desinstalar (admin+senha)** — abre a desinstalação (pede admin e senha).
- **Fechar ícone** — fecha **só o ícone**. ⚠️ **A proteção CONTINUA** (é o serviço).

---

## 4. Proteção máxima (importante)

Esta versão impede o **usuário comum**. Mas seja realista sobre o teto:

- **Outro administrador** que saiba o que faz ainda pode parar/remover o serviço.
  Não existe "imatável para admin" — isso seria comportamento de malware.
- A blindagem **de verdade** é a combinação:
  **USblock (serviço SYSTEM) + a conta de quem usa o PC ser "Padrão" (sem admin).**
  Aí o usuário não tem poder para desfazer nada. É assim que empresas fazem.

Em uma frase: instale como admin, **deixe o dia a dia numa conta padrão**, e o
controle fica efetivo.

---

## 5. Desinstalar

- Pelo menu da bandeja: **"Desinstalar (admin+senha)"**, ou
- Rode `USblock.exe --uninstall` (pede admin e a senha).

A desinstalação **restaura o Registro** (`USBSTOR`/`UASPStor` de volta e remove a
política), apaga as tarefas e as pastas de dados.

---

## 6. Esqueci a senha (recuperação por admin)

Como **Administrador**:
1. Apague a pasta `C:\ProgramData\USblock` (contém o hash).
2. Reverta o Registro: em `USBSTOR` e `UASPStor`, `Start = 3`; apague a chave
   `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`.
3. Remova as tarefas `USblock-Enforcer` e `USblock-Tray` (Agendador de Tarefas).
4. Rode o `USblock.exe` de novo para reinstalar com uma senha nova.

---

## 7. Recompilar (só se mexer no código)

Precisa de Python instalado. Num prompt:
```
python -m pip install pystray Pillow pyinstaller
python -m PyInstaller --noconfirm --onefile --windowed --name USblock ^
  --icon logo.ico --add-data "logo.png;." usblock.py
```
Resultado: `dist\USblock.exe`.

---

## 8. Arquivos do projeto

| Arquivo | Função |
|---|---|
| `usblock.py` | Programa completo (enforcer + bandeja + instalador + IPC) |
| `logo.png` / `logo.ico` | Ícone (bandeja e executável) |
| `dist\USblock.exe` | **O aplicativo pronto** (é só este que você distribui) |
| `README_USblock.md` | Este guia |

Instalado, os dados ficam em:
- `C:\Program Files\USblock\USblock.exe` — cópia protegida do app.
- `C:\ProgramData\USblock\` — `config.json` (senha/estado), `status.json`, `requests\`.

---

## 9. Limites honestos (resumo)

1. Não é criptografia: não protege o dado se tirarem o HD e lerem em outra máquina.
2. Admin sempre pode desfazer; a força vem de usar **conta padrão** no dia a dia.
3. O `.exe` tem ~31 MB (embute o Python), mas o **uso de memória é baixo**. Se o
   tamanho incomodar, dá para reescrever o enforcer em C#/serviço nativo e sair
   bem menor — é um próximo passo possível.
