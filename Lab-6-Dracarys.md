# Lab 6 - Dracarys (aka dragonfire)

in this lab we are going to generate yara rules from our old lab samples with yarGen, hunt for them on DC01 with yara, and then use velociraptor to hunt for downloads, sysinternals usage, event logs, prefetch and running processes.

## yarGen Setup

to Begin we are going to set up yarGen in a python venv on kali.

1. make the venv and clone yarGen
   - `sudo apt install -y python3-venv`
   - `mkdir ~/lab6 && cd ~/lab6`
   - `python3 -m venv yargen_env`
   - `source yargen_env/bin/activate`
   - `git clone https://github.com/Neo23x0/yarGen.git`
   - `cd yarGen`
   - `pip3 install -r requirements.txt`
2. update the yarGen databases (around 900 MB, takes a few minutes)
   - `python3 yarGen.py --update`
3. close out of everything else eating ram before generating, yarGen loads the whole goodware db into memory
   - `free -h` should show around 4G+ available

## Threats Folder

now we are going to collect all the samples from the previous labs into a threats folder.

1. find the old samples
   - `sudo find / \( -iname "*.exe" -o -iname "*.dll" \) -newermt 2026-09-01 2>/dev/null | grep -v -e yargen_env -e /usr/share -e /proc`
2. copy them into `~/lab6/yarGen/threats/`
   - sliver implants: `runme.exe`, `beacon.exe`, `implant.exe`, `COOPERATIVE_DAYBED.exe`, `NARROW_PAD.exe`, `DISASTROUS_FOLDER.exe`, `ISOLATED_HUMOR.exe`
   - lab 4 messagebox dll: `Dll1.dll`
   - lab 5 named pipe tools: `NamedPipes.exe`, `NamedPipeClient.exe`
   - `sudo chown kali:kali threats/*`
3. verify everything is a real PE
   - `file threats/*`

## YARA Rule Generation

next we are going to generate the rules.

1. run yarGen against the threats folder, `-fs 200` is needed since the sliver implants are over the 10 MB default
   - `python3 yarGen.py -m threats/ -o yargen_rules.yar -fs 200 2>&1 | tee gen.log`
2. once this is done it should say it generated the simple and super rules and wrote them to `yargen_rules.yar` (7 simple, 12 super for me)

## Verifying the Rules

now we are going to look at the rules and test them. yarGen names the simple rules with the folder in front, so they come out as `threats_<filename>`.

1. list the rule names
   - `grep "^rule " yargen_rules.yar`
2. print the rules for two of the programs
   - `sed -n '/^rule threats_NamedPipes/,/^}/p' yargen_rules.yar`
   - `sed -n '/^rule threats_Dll1/,/^}/p' yargen_rules.yar`
3. install yara and test against the samples
   - `sudo apt install -y yara`
   - `yara -r yargen_rules.yar threats/`
   - `yara yargen_rules.yar threats/implant.exe`
4. negative test against kali's benign windows binaries, should come back with nothing
   - `yara -r yargen_rules.yar /usr/share/windows-resources/binaries/`

## YARA on DC01

now we are going to hunt with yara on DC01. start by staging the files in the kali web root.

1. on kali
   - `cd ~/lab6`
   - `wget https://github.com/VirusTotal/yara/releases/download/v4.5.2/yara-v4.5.2-2326-win64.zip`
   - `unzip yara-v4.5.2-2326-win64.zip -d yara-win`
   - `sudo cp yara-win/yara64.exe yarGen/yargen_rules.yar /var/www/html/`
   - `sudo chmod 644 /var/www/html/yara64.exe /var/www/html/yargen_rules.yar`
2. on DC01 in an admin powershell
   - `cd C:\Tools`
   - `Invoke-WebRequest -Uri "http://10.2.10.114/yara64.exe" -OutFile "yara64.exe" -UseBasicParsing`
   - `Invoke-WebRequest -Uri "http://10.2.10.114/yargen_rules.yar" -OutFile "yargen_rules.yar" -UseBasicParsing`
3. install the vc++ redist, yara won't run without it
   - serve `vc_redist.x64.exe` from kali the same way and run it
4. verify yara works and turn off defender
   - `.\yara64.exe --version`
   - `Set-MpPreference -DisableRealtimeMonitoring $true`

## YARA Hunting

next we are going to scan the common drop locations and then the whole drive.

1. targeted scans
   - `.\yara64.exe -r -w C:\Tools\yargen_rules.yar C:\Users\Public\Downloads`
   - `.\yara64.exe -r -w C:\Tools\yargen_rules.yar C:\Windows\Temp`
   - `.\yara64.exe -r -w C:\Tools\yargen_rules.yar C:\Users`
2. full scan saved to a results file
   - `mkdir C:\Results -Force`
   - `.\yara64.exe -r -w C:\Tools\yargen_rules.yar C:\ > C:\Results\yara_results.txt`
   - `Get-Content C:\Results\yara_results.txt`
3. filter out the noisy Dll1 rule to see the real hits
   - `Get-Content C:\Results\yara_results.txt | Select-String -NotMatch "^threats_Dll1 "`

hits were NamedPipes.exe and COOPERATIVE_DAYBED.exe in localuser's Downloads, plus the lab 3 beacon at `C:\Users\Public\OneDrive.exe`.

## Velociraptor Server

now we are going to start the velociraptor server on the ubuntu box. it is not a service so it has to be started by hand and the terminal has to stay open.

1. `cd /opt/velociraptor`
2. `sudo ./velociraptor-v0.77.2-linux-amd64 --config server.config.yaml frontend -v`
3. open firefox on ubuntu and go to `https://127.0.0.1:8889`, log in
4. search clients with a blank search and make sure kingslanding is green

## Evidence of Download

first hunt is evidence of download.

1. `Hunt Manager > + > Configure Hunt`, add a description and check **Start Hunt Immediately**
2. `Select Artifacts > Windows.Analysis.EvidenceOfDownload`
3. go through the other tabs without changing anything, then **Launch**
4. open the hunt and check `Results` for kingslanding

COOPERATIVE_DAYBED.exe shows `HostUrl=http://10.2.10.114/files/COOPERATIVE_DAYBED.exe`, straight back to the kali web server.

## Sysinternals Usage

same steps as above with the eula check artifact.

1. `Hunt Manager > + > Select Artifacts > Windows.Registry.Sysinternals.Eulacheck`
2. **Launch** and check the kingslanding results

shows ListDLLs, PipeList, Process Explorer, PsExec, Strings, System Monitor and TcpView under localuser.

## Event Log Hunt

now we are going to parse the sysmon log. since the old lab 4/5 events had rolled off, start by relaunching the samples on DC01 and leave them open.

1. relaunch the samples
   - `mkdir C:\Lab6 -Force`
   - `Invoke-WebRequest -Uri "http://10.2.10.114/Dll1.dll" -OutFile "C:\Lab6\Dll1.dll" -UseBasicParsing`
   - `Start-Process C:\Users\localuser\Downloads\NamedPipes.exe`
   - `Start-Process rundll32.exe -ArgumentList "C:\Lab6\Dll1.dll,DllMain"`
   - leave the "Missing entry" popup open, it keeps rundll32 alive with Dll1 loaded
2. `Hunt Manager > + > Select Artifacts > Windows.EventLogs.Evtx`
3. `Configure Parameters`, enter the following information:
   - EvtxGlob: `C:\Windows\System32\winevt\Logs\Microsoft-Windows-Sysmon%4Operational.evtx`
   - DateAfter: `2026-11-03T00:00:00Z`
4. **Launch**, then filter in the `Notebook` tab
   ```
   SELECT * FROM source(artifact="Windows.EventLogs.Evtx")
   WHERE ClientId = "C.124148434e16dfd3"
     AND serialize(item=EventData) =~ "(?i)namedpipe|dll1|rundll32"
   ```

## Prefetch

next we are going to hunt prefetch. prefetch is off by default on server 2019 so it has to be turned on first.

1. enable prefetch on DC01
   - `reg add "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters" /v EnablePrefetcher /t REG_DWORD /d 3 /f`
   - `Set-Service SysMain -StartupType Automatic`
   - `Enable-MMAgent -ApplicationLaunchPrefetching`
   - `Restart-Service SysMain`
2. relaunch NamedPipes and rundll32, wait about 15 seconds and check for the .pf files
   - `Get-ChildItem C:\Windows\Prefetch | Where-Object Name -match "NAMEDPIPES|RUNDLL32"`
3. `Hunt Manager > + > Select Artifacts > Windows.Forensics.Prefetch > Launch`
4. search the results for `NAMEDPIPES` and `RUNDLL32`

## Running Processes

last hunt is pslist with both samples still running.

1. `Hunt Manager > + > Select Artifacts > Windows.System.Pslist > Launch`
2. filter in the `Notebook` tab
   ```
   SELECT * FROM source(artifact="Windows.System.Pslist")
   WHERE ClientId = "C.124148434e16dfd3"
     AND Name =~ "(?i)namedpipes|rundll32"
   ```

## Quarantine

once all the hunts are done we are going to move the samples into quarantine.

- `mkdir C:\Results\Quarantine -Force`
- `Move-Item C:\Users\localuser\Downloads\NamedPipes.exe C:\Results\Quarantine -Force`
- `Move-Item C:\Users\localuser\Downloads\COOPERATIVE_DAYBED.exe C:\Results\Quarantine -Force`
- `Move-Item C:\Users\Public\OneDrive.exe C:\Results\Quarantine -Force`
- `Move-Item C:\Lab6\Dll1.dll C:\Results\Quarantine -Force`

## Reflection

overall this lab went pretty well once I got past the setup issues. yarGen worked fine but Firefox on kali had been open since September and was eating most of the ram, so I had to close it before generating. the rules worked and even caught my lab 3 beacon disguised as OneDrive.exe, which was never in the threats folder, since all the sliver builds share the same strings. the Dll1 rule was way too loose though and flagged a ton of legit microsoft dlls in WinSxS, and my negative test on kali didn't catch that because those were all exes, not microsoft dlls. . on the velociraptor side the server wasn't running because it was never set up as a service, so I had to find it in /opt/velociraptor and start it by hand. the biggest issue was the sysmon log on DC01 had rolled over and everything from labs 4 and 5 was gone, so I had to relaunch NamedPipes and Dll1. RunWithRunDLL32 just exited right away, so I ended up calling Dll1 with DllMain and leaving the error popup open to keep rundll32 alive with the dll loaded. prefetch was off on the server and the registry key alone didn't fix it, it took `Enable-MMAgent -ApplicationLaunchPrefetching` before any .pf files showed up. the main takeaway is that a lot of the evidence I expected to be there wasn't, between log rollover and prefetch being off, so in a real environment those logs need to be forwarded somewhere and the artifacts need to be turned on before you need them.

Done!!!

formatting and creation of this tech doc was made with the assistance of AI