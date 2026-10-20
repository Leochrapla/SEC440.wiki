# Lab 5 - The North Remembers

detection side lab for named pipe and psexec activity across two domain controllers. dc01 kingslanding (`10.2.10.10`, sevenkingdoms) is the attacker, dc03 meereen (`10.2.10.12`, essos) is the target.

## Logging Pre-Flight

on both DCs enable process creation auditing and command line logging:

- `auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable`
- `reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f`

start an application and verify sysmon is logging:

- `start cmd.exe`
- `Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-List TimeCreated, ID, Message`

## Named Pipe Server

upload `NamedPipes.exe` to dc01 with sliver and run it, then run `NamedPipesClient.exe` on dc03 pointed at `10.2.10.10`. in the server send:

`RUN cmd.exe /c echo "hello there" > C:\hello.txt`

the command runs on the client, so `C:\hello.txt` lands on dc03.

## Named Pipe Detection

on dc01 list the pipe while the server is up:

`pipelist64 -accepteula -nobanner | findstr /i MyCrossMachinePipe`

pull the process creation event on dc03:

`Get-WinEvent -LogName Security | Where-Object { $_.Id -eq 4688 -and $_.Message -match "Pipe" } | Format-List TimeCreated, Message`

the cmd.exe event shows the full command line and `NamedPipeClient.exe` as the creator process. check the sysmon pipe events on dc01:

`Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" | Where-Object { $_.Id -eq 17 -or $_.Id -eq 18 }`

then filter to the custom pipe:

`Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" | Where-Object { $_.Message -match "MyCrossMachinePipe" }`

## PsExec Execution

dc03 is cross forest so give the session an essos identity first:

`runas /netonly /user:ESSOS\Administrator cmd.exe`

from that window run the three simulations against dc03:

1. `PsExec64.exe -accepteula \\10.2.10.12 tasklist`
2. `PsExec64.exe \\10.2.10.12 -s cmd.exe` then `whoami` returns `nt authority\system`
3. `PsExec64.exe \\10.2.10.12 -d -i -s cmd.exe /c "echo Simulating CMD Execution"`

## PsExec Detection

on dc03 pull the network logons:

`Get-WinEvent -LogName Security | Where-Object { $_.Id -eq 4624 -and $_.Message -match "Logon Type:\s+3" } | Format-List TimeCreated, Id, Message`

these are Type 3 NTLM logons from `10.2.10.10`. then pull the sysmon artifacts, starting with event 1:

`Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" | Where-Object { $_.Id -eq 1 -and $_.Message -match "PSEXESVC" }`

run the same command for event 11, 13, 17 and 18 by changing the Id value. what each one shows:

- event 1: cmd.exe spawned by `C:\Windows\PSEXESVC.exe` as SYSTEM
- event 11: `C:\Windows\PSEXESVC.exe` written to disk
- event 13: `HKLM\System\CurrentControlSet\Services\PSEXESVC\Start`
- event 17: `\PSEXESVC` pipe created
- event 18: connect to `\PSEXESVC`


Done!!!

*formatting and creation of this tech doc was made with the assistance of AI