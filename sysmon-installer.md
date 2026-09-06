[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
mkdir C:\Sysmon -Force
iwr "https://download.sysinternals.com/files/Sysmon.zip" -OutFile C:\Sysmon\s.zip -UseBasicParsing
Expand-Archive C:\Sysmon\s.zip C:\Sysmon -Force
iwr "https://raw.githubusercontent.com/olafhartong/sysmon-modular/master/sysmonconfig.xml" -OutFile C:\Sysmon\sysmonconfig.xml -UseBasicParsing
C:\Sysmon\Sysmon64.exe -accepteula -i C:\Sysmon\sysmonconfig.xml