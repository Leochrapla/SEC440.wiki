# hunting insider threats and rats 

quasar on dc01, client `Client-Build.exe` run non-admin on the win11 victim (`DESKTOP-VOERISD`). all hunts on the victim, scoped with:

```
$t0 = Get-Date
```

## file drops

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=11;StartTime=$t0} |
  Where-Object { $_.Message -match 'Client-Build' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','TargetFilename' } }
```

client wrote `Hello.txt` to `C:\Users\Public\Documents` and `Important Update.txt` to the desktop.

## website

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$t0} |
  Where-Object { $_.Message -match 'champlain' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','Image','ParentImage','CommandLine' } }
```

`chrome.exe` with `https://champlain.edu/`, parent `Client-Build.exe`.

## background

wallpaper key not logged, so no registry event. proof is the `backround.png` drop above plus the transcoded copy:

```
Get-Item "$env:APPDATA\Microsoft\Windows\Themes\TranscodedWallpaper" | Select Name, LastWriteTime
```

## message box, keylogger, remote desktop

in-process, nothing on disk. only evidence is the live c2:

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=3;StartTime=$t0} |
  Where-Object { $_.Message -match 'Client-Build' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','DestinationIp','DestinationPort' } }
```

client to `10.2.10.10:4782`, the default quasar port.

## notepad kill

gui kill not attributed to the rat, run through the remote shell:

```
taskkill /IM notepad.exe /F
```

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$t0} |
  Where-Object { $_.Message -match 'taskkill' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','Image','ParentImage','CommandLine' } }
```

`taskkill.exe` parent `cmd.exe` back to `Client-Build.exe`.

## attacker account

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$t0} |
  Where-Object { $_.Message -match 'attacker' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','Image','ParentImage','CommandLine' } }
```

`net.exe` runs `net user attacker /add`, hands to `net1.exe`, parent `cmd.exe`.

## privilege escalation

```
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational';Id=1;StartTime=$t0} |
  Where-Object { $_.Message -match 'Client-Build.exe' } |
  ForEach-Object { ([xml]$_.ToXml()).Event.EventData.Data | Where-Object { $_.Name -in 'UtcTime','Image','IntegrityLevel','ParentImage' } }
```

first launch `Medium` (parent `explorer.exe`), after the elevate `Client-Build.exe` comes up `High`.

the loud actions all showed clean in sysmon. the notepad kill would not attribute to the rat through the gui so i ran it through the remote shell, and the message box, keylogger and remote desktop left nothing but the c2 since they run in-process.

Done!!!

formatting and creation of this tech doc was made with the assistance of AI