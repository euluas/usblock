# USblock

Bloqueio de **pen drives e discos externos** no Windows, mantendo **teclado, mouse e fones USB** funcionando. Roda como serviço, com um ícone na bandeja e senha para desativar.

![USblock](docs/social-preview.png)

📲 **[Baixar o USblock.exe (versão 1.0)](https://github.com/euluas/usblock/releases/latest/download/USblock.exe)** · [Notas da versão](https://github.com/euluas/usblock/releases/latest)

## O que tem

| | Recurso | Na prática |
|---|---|---|
| 🛡️ | **Serviço do Windows** | Inicia no boot, antes do login, e é reiniciado pelo Windows se for encerrado à força |
| 🔒 | **Senha** | Necessária para desativar a proteção, trocar a senha ou desinstalar |
| ⌨️ | **Só armazenamento** | Teclado, mouse e áudio USB usam outros drivers e não são afetados |
| 🎨 | **Visual próprio** | Janelas e menu da bandeja nas cores da logo |
| 🪶 | **Leve** | Cerca de 250 KB, usando o .NET Framework 4.8 que já vem no Windows 10/11 |

## Como instalar

1. **[Baixe o `USblock.exe`](https://github.com/euluas/usblock/releases/latest/download/USblock.exe)**.
2. Clique com o botão direito no arquivo > **Propriedades** > marque **Desbloquear** > **OK**.
3. Dê dois cliques e autorize como **Administrador** (aviso do UAC).
4. **Crie a senha** e confirme.

Pronto: o serviço é registrado, o bloqueio já fica ativo e o ícone aparece na bandeja. O programa não é listado em "Aplicativos Instalados".

> O executável não tem assinatura digital, por isso o Windows (SmartScreen) ou o antivírus podem exibir um alerta.

**Prefere compilar?** Baixe o projeto (**Code > Download ZIP**), extraia e dê dois cliques em `build_csharp.bat`. Ele usa o compilador C# do próprio Windows e gera o `dist_cs\USblock.exe`.

> **Atualizando de uma versão anterior:** desinstale primeiro e depois instale a nova. Abrir o `.exe` novo não substitui a cópia instalada.

## Menu da bandeja

| Opção | O que faz |
|---|---|
| **Ativar proteção** | Bloqueia o armazenamento USB (sem senha, pois é o lado seguro) |
| **Desativar proteção (senha)** | Libera o armazenamento USB |
| **Trocar senha** | Pede a senha atual e a nova |
| **Desinstalar (admin+senha)** | Restaura o Registro e remove serviço, inicialização automática e pastas |
| **Fechar ícone** | Fecha só o ícone. **A proteção continua ativa** |

Também é possível desinstalar com `USblock.exe --uninstall`.

## Como funciona

```
  +----------------------------------+         +------------------------------+
  |  SERVIÇO USblock (LocalSystem)   |         |  BANDEJA (usuário logado)    |
  |  - Aplica e vigia o bloqueio     | <-----> |  - Ícone, menu e senha       |
  |  - Valida a senha (PBKDF2)       | arquivo |  - Só envia "pedidos"        |
  |  - Usuário comum não consegue    |         |  - Se fechar, a proteção     |
  |    parar                         |         |    continua                  |
  +----------------------------------+         +------------------------------+
```

Pense no serviço como o **porteiro** e na bandeja como o **interfone**: o interfone só leva o pedido, e quem confere a senha e abre a porta é o porteiro. Por isso a pasta de pedidos permite que o usuário comum **escreva, mas não leia**, e o hash da senha fica acessível só a SYSTEM e Administradores.

O bloqueio usa duas travas do Registro:

```
HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR    Start=4   (driver desativado)
HKLM\SYSTEM\CurrentControlSet\Services\UASPStor   Start=4
HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-...}
                                                  Deny_Read=1, Deny_Write=1
```

## Esqueci a senha

Como **Administrador**:

1. No Prompt de Comando: `sc stop USblock` e `sc delete USblock`.
2. Apague a pasta `C:\ProgramData\USblock`.
3. No Registro, volte `USBSTOR` e `UASPStor` para `Start=3` e apague a chave `RemovableStorageDevices`.
4. Apague o valor `USblock` em `HKLM\...\CurrentVersion\Run`.
5. Execute o `USblock.exe` novamente para reinstalar.

## Limites

- **Não é criptografia:** não protege os dados se o disco for lido em outra máquina.
- **Um administrador sempre pode desfazer.** A proteção é efetiva quando a conta de uso diário é do tipo **Padrão**.
- Em instalações enxutas do Windows pode ser preciso habilitar o **.NET Framework 4.8**.

## Estrutura

| Arquivo ou pasta | Conteúdo |
|---|---|
| `src/` | Código C# (serviço, bandeja, instalador) e manifesto |
| `build_csharp.bat` | Gera o `dist_cs\USblock.exe` |
| `logo.png`, `logo.ico` | Logo e ícone |
| `usblock.py` | Versão anterior em Python ([guia](docs/versao-python.md)) |
| `bloqueio_usb.py` | Primeira versão, mais simples ([guia](docs/versao-simples.md)) |
| `docs/` | Banner e guias das versões anteriores |
