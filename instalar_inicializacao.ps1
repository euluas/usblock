# ============================================================
#  Registra o BloqueioUSB para iniciar junto com o Windows,
#  ja com privilegios de Administrador (sem prompt do UAC a cada
#  logon). Usa o Agendador de Tarefas do Windows.
#
#  COMO USAR (clique direito > "Executar com o PowerShell" como admin,
#  ou num PowerShell de administrador):
#       .\instalar_inicializacao.ps1
#
#  Para REMOVER a inicializacao automatica:
#       .\instalar_inicializacao.ps1 -Remover
# ============================================================

param([switch]$Remover)

$ErrorActionPreference = "Stop"
$nomeTarefa = "BloqueioUSB"

# Descobre o executavel: prefere dist\BloqueioUSB.exe; senao, roda o .py com pythonw.
$pasta = Split-Path -Parent $MyInvocation.MyCommand.Path
$exe   = Join-Path $pasta "dist\BloqueioUSB.exe"

if ($Remover) {
    if (Get-ScheduledTask -TaskName $nomeTarefa -ErrorAction SilentlyContinue) {
        Unregister-ScheduledTask -TaskName $nomeTarefa -Confirm:$false
        Write-Host "Inicializacao automatica REMOVIDA."
    } else {
        Write-Host "Nao havia tarefa registrada."
    }
    return
}

if (Test-Path $exe) {
    $acao = New-ScheduledTaskAction -Execute $exe
} else {
    $pyw = (Get-Command pythonw.exe -ErrorAction SilentlyContinue).Source
    if (-not $pyw) { throw "pythonw.exe nao encontrado e dist\BloqueioUSB.exe tambem nao existe." }
    $script = Join-Path $pasta "bloqueio_usb.py"
    $acao = New-ScheduledTaskAction -Execute $pyw -Argument "`"$script`""
}

# Inicia no logon do usuario atual, com o nivel mais alto de privilegio.
$gatilho   = New-ScheduledTaskTrigger -AtLogOn
$principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
                -LogonType Interactive -RunLevel Highest
$config    = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries `
                -DontStopIfGoingOnBatteries -StartWhenAvailable

Register-ScheduledTask -TaskName $nomeTarefa -Action $acao -Trigger $gatilho `
    -Principal $principal -Settings $config -Force | Out-Null

Write-Host "Pronto. O BloqueioUSB iniciara automaticamente no proximo logon, ja como admin."
