# BloqueioUSB

> O repositório traz só o código-fonte: o `dist\BloqueioUSB.exe` citado abaixo precisa ser compilado antes.
> Os caminhos são relativos à raiz do projeto. Versão recomendada: [C#](../README.md).

Programa leve que **impede a leitura/escrita de pen drives e HDDs/SSDs externos**
(USB, adaptadores USB-SATA, leitores de cartão que aparecem como disco removível)
no Windows. Roda **só na bandeja do sistema** e **exige senha** para ser desligado
ou fechado.

---

## 1. Como funciona (o "porquê")

Bloquear USB de verdade no Windows **não é ficar vigiando as portas** — é dizer ao
próprio Windows para **não carregar o driver** de armazenamento USB e para **negar
leitura** a discos removíveis. Fazemos isso em duas chaves do Registro:

### a) Desligar o driver de armazenamento USB
```
HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR   ->  Start = 4   (desativado)
HKLM\SYSTEM\CurrentControlSet\Services\UASPStor  ->  Start = 4   (SSDs USB 3.x rápidos)
```
O valor `Start` controla quando o driver é carregado: `3` = sob demanda (padrão),
`4` = **desativado**. Com `4`, quando você espeta um pen drive o Windows nem monta o
driver — o dispositivo simplesmente não aparece. **Teclado e mouse USB continuam
funcionando**, porque usam drivers diferentes.

### b) Política "Acesso a Armazenamento Removível"
```
HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices
    \{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}   (classe "Discos Removíveis")
        Deny_Read  = 1
        Deny_Write = 1
```
É a mesma política que existe no Editor de Diretiva de Grupo
(*Configuração do Computador → Modelos Administrativos → Sistema → Acesso a
Armazenamento Removível*). Ela nega **leitura** mesmo para dispositivos que já
estavam conectados — por isso usamos as duas frentes juntas.

Quando você **desativa** a proteção, o programa restaura `Start = 3` e remove a
política, voltando tudo ao normal.

> Um analogia: a opção (b) é "a porta está trancada" (nega acesso); a opção (a) é
> "removemos a fechadura e a maçaneta" (o driver nem existe). Juntas, cobrem tanto o
> disco que você espeta agora quanto o que já estava plugado.

---

## 2. Recursos

| Pedido | Como foi atendido |
|---|---|
| Leve e em segundo plano | ~Python puro + bandeja; sem janela principal |
| Senha para fechar | Senha (PBKDF2-SHA256) exigida para **Sair** e para **Desativar** |
| Só na bandeja | Sem janela; ícone verde (bloqueado) / vermelho (liberado) |
| Resistente a mexidas | Um "vigia" re-aplica as chaves a cada 4 s |
| Não aparecer em "Aplicativos Instalados" | É **portátil** (um `.exe`, sem instalador) |

---

## 3. Instalação e uso (sem terminal)

O executável **já está pronto** em `dist\BloqueioUSB.exe`. Você não precisa digitar
nada em cmd/PowerShell.

1. **Dê duplo-clique em `dist\BloqueioUSB.exe`.**
2. Clique **"Sim"** no aviso do Windows (UAC) — o programa precisa de Administrador
   para mexer nas chaves de driver. Ele já vem configurado para pedir isso sozinho.
3. Na **primeira vez**, ele pede para você **criar uma senha**.
4. Pronto: aparece o ícone na bandeja (ao lado do relógio).

É **portátil** — pode copiar o `.exe` para a pasta que quiser (ou para um pendrive
seu, antes de ligar o bloqueio 🙂). Por não ter instalador, **não aparece em
"Aplicativos Instalados"**.

### Iniciar junto com o Windows (um clique, sem terminal)
No menu da bandeja (botão direito no ícone), marque **"Iniciar com o Windows"**.
Isso registra o programa para abrir sozinho no logon, já como Administrador (sem
pedir UAC de novo). Desmarque para desfazer.

> Só precisa recompilar o `.exe` (via `build.bat`) se você **alterar o código**.
> O script `instalar_inicializacao.ps1` continua disponível como alternativa
> avançada, mas o normal é usar a opção do menu acima.

---

## 4. Uso no dia a dia

Clique com o botão direito no ícone da bandeja:

- **Ativar proteção** — bloqueia (não pede senha; proteger é "o lado seguro").
- **Desativar proteção (senha)** — pede a senha.
- **Iniciar com o Windows** — marca/desmarca a abertura automática no logon.
- **Trocar senha** — pede a senha atual.
- **Sair (senha)** — pede a senha.

> Dica: após **ativar**, um pen drive já conectado pode continuar visível até ser
> removido e espetado de novo, ou até reiniciar. A partir daí, nada novo monta.

---

## 5. Limites honestos (leia isto!)

Você pediu "à prova de Ctrl+Alt+Del". Preciso ser transparente:

1. **Nenhum programa comum é realmente imatável por um Administrador.** Quem tem
   conta de administrador no PC pode, pelo Gerenciador de Tarefas, encerrar
   qualquer app em modo usuário — inclusive este. O que este programa faz bem é
   resistir a **mexidas casuais**: não tem janela para fechar, exige senha no menu,
   e o "vigia" reverte alterações no Registro em segundos **enquanto ele roda**.

2. **Resistência de verdade a ser morto** exige separar o programa em duas partes:
   um **serviço do Windows rodando como SYSTEM** (que faz o bloqueio e não pode ser
   encerrado por um usuário comum) + a interface na bandeja. Isso é o próximo passo
   natural se você quiser endurecer — posso montar essa versão em serviço.

3. **Quem é administrador** sempre pode desfazer as chaves do Registro manualmente.
   A proteção forte de verdade vem de **limitar a conta do usuário a "padrão"**
   (sem poderes de admin) e rodar o bloqueio como SYSTEM. Aí sim o usuário não
   consegue reverter.

4. **Isto não é anti-spyware nem criptografia.** É controle de dispositivo: impede
   montar/ler discos removíveis. Não protege contra quem retira o HD e lê em outra
   máquina.

Resumo: para um PC compartilhado, laboratório ou quiosque onde o usuário **não é
administrador**, essa abordagem é sólida e é exatamente como as empresas fazem. Se
o usuário for admin, o teto do que dá pra fazer é "dificultar", não "impedir".

---

## 6. Arquivos do projeto

| Arquivo | Função |
|---|---|
| `bloqueio_usb.py` | O programa (bandeja + bloqueio + senha + vigia) |
| `requirements.txt` | Dependências (`pystray`, `Pillow`) |
| `build.bat` | Gera `dist\BloqueioUSB.exe` portátil |
| `instalar_inicializacao.ps1` | Inicia com o Windows (ou `-Remover`) |
| `config.json` | Criado em uso: senha (hash) e estado — **guarde/perca a senha com cuidado** |

> Esqueceu a senha? Como admin, apague `config.json` (ao lado do `.exe`) e, se a
> proteção estava ligada, reverta as chaves: `USBSTOR`/`UASPStor` `Start = 3` e
> apague a chave `RemovableStorageDevices`. Depois é só abrir o programa de novo.
