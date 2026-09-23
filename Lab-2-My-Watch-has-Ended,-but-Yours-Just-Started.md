# My Watch has Ended, but Yours Just Started!

zeek install, traffic analysis, file carving, and recon detection against the goad domain.

## Zeek Install

now we are going to install zeek on the ubuntu box. first check the ubuntu version so the repo line matches:

1. run `lsb_release -a` and note the version
2. add the repo, matching `xUbuntu_24.04` to your version:
   - `echo 'deb https://download.opensuse.org/repositories/security:/zeek/xUbuntu_24.04/ /' | sudo tee /etc/apt/sources.list.d/security:zeek.list`
   - `curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_24.04/Release.key | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/security_zeek.gpg > /dev/null`
3. `sudo apt update`
4. `sudo apt install -y zeek-8.0`

next we are going to put zeek on the path. edit `~/.bashrc`, add these two lines at the end, then reload:

- `export PATH=$PATH:/opt/zeek/bin`
- `source ~/.bashrc`

confirm with `zeek --version`.

## Capture and Analyze

now we are going to capture some traffic. find the interface first with `ip -br a`, it is the line showing your ip.

1. `cd ~/traffic`
2. `sudo /opt/zeek/bin/zeek -i ens18 -C -w goad.pcap`
3. in a second session generate traffic: `ping -c 4 google.com`, `curl -o wikipedia.html https://wikipedia.org`
4. back in the capture window press `Ctrl+c`

check the file with `file goad.pcap`, then analyze it:

- `/opt/zeek/bin/zeek -C -r goad.pcap`
- `ls -1 *.log`

to read a log, `zeek-cut` pulls the fields you name:

- `cat conn.log | zeek-cut uid id.orig_h id.orig_p id.resp_h id.resp_p proto duration`

the pinged domains show up in `dns.log` under `query`, and the https ones show up in `ssl.log` under `server_name`.

## ZeekControl

next we are going to run zeek as a managed service. point it at your interface first:

1. `sudo nano /opt/zeek/etc/node.cfg` and set `interface=ens18` under `[zeek]`
2. `sudo /opt/zeek/bin/zeekctl`
3. at the prompt run `deploy` then `status`

`status` gives you the running state, type, host, and start time. use `df`, `scripts`, and `config` for the disk, loaded scripts, and paths.

## File Carving

now we are going to carve files out of a malware pcap using a script. get the pcap and `extract-all-files.zeek` onto kali, then scp them over:

1. `scp /home/kali/Downloads/2018-05-24-Trickbot-infection-in-AD-environment.pcap.zip champuser@10.2.10.174:~/traffic`
2. on ubuntu make a working dir: `mkdir ~/traffic/pcap1`
3. extract with the dated password: `unzip -P infected_20180524 ~/traffic/*.zip -d ~/traffic/pcap1`
4. copy the script in next to it, then `cd ~/traffic/pcap1`
5. run zeek with the script: `sudo /opt/zeek/bin/zeek -C -r 2018-05-24-Trickbot-infection-in-AD-environment.pcap extract-all-files.zeek`

a new `extract_files` directory shows up along with `files.log`. to check the types:

- `file extract_files/*` reads the real bytes
- `cat files.log | zeek-cut fuid mime_type` reads zeek's call

to find where each file came from, the fuid is the join key. grep a fuid across the logs:

- `grep FLJThI1Z4e87TuaiN4 ~/traffic/pcap1/*.log`

that walks one file through files.log, http.log (the `host` and `uri` it came from), and pe.log. files that moved over smb instead of http show up in `smb_files.log` rather than `http.log`.

## Recon Capture

now we are going to run recon against the domain and catch it. the ubuntu sensor cannot see traffic between kali and the DCs, so we capture on kali and analyze on ubuntu after.

1. on kali, start a capture: `sudo tcpdump -i eth0 -n -w /home/kali/recon.pcap`
2. in a second kali session run netexec: `sudo netexec smb 10.2.10.0/24 --generate-hosts-file hosts_file_GOAD`
3. `Ctrl+c` the capture once it finishes
4. move it over: `scp /home/kali/recon.pcap champuser@10.2.10.174:~/traffic`
5. on ubuntu: `mkdir ~/traffic/recon`, `cd ~/traffic/recon`, `sudo /opt/zeek/bin/zeek -C -r recon.pcap`

## Recon Analysis

next we are going to find the netexec activity in the zeek logs.

- the sweep is in `conn.log`: `sudo cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p service | grep 10.2.10.114`
- the service column tags the DC connections `gssapi,smb,ntlm` and `dce_rpc`
- the rpc queries are in `dce_rpc.log`: `sudo cat dce_rpc.log | zeek-cut id.orig_h id.resp_h endpoint operation`, showing `epmapper` / `ept_map` against each DC

then on the windows side, start by going to the KINGSLANDING console and clearing its logs first in an elevated `cmd.exe`:

- `for /F "tokens=*" %1 in ('wevtutil.exe el') DO wevtutil.exe cl "%1"`

after the recon, check the logs. `Event Viewer > Applications and Services Logs > Microsoft > Windows > Sysmon > Operational` for network connections (event id 3), and `Windows Logs > Security` filtered to `4624,4625,4634` for logons. use `Find` for `10.2.10.114` to jump to kali's activity.

## Nmap Scan

now we are going to run a full nmap scan the same way. reset first: `deploy` in zeekctl, and clear the windows logs again.

1. on kali start a fresh capture: `sudo tcpdump -i eth0 -n -w /home/kali/nmap_scan.pcap`
2. run the scan, adding win11 to the range: `sudo nmap -Pn -p- -sC -sV -oA full_scan_goad 10.2.10.10-12,22-23,238`
3. `Ctrl+c` the capture when nmap finishes, then scp it to ubuntu
4. `mkdir ~/traffic/nmap`, `cd ~/traffic/nmap`, `sudo /opt/zeek/bin/zeek -C -r nmap_scan.pcap`

## Nmap Analysis

next we are going to pull the scan fingerprint out of `conn.log`.

- count the connections from kali: `sudo cat conn.log | zeek-cut id.orig_h | grep -c 10.2.10.114`
- get the state distribution: `sudo cat conn.log | zeek-cut conn_state | sort | uniq -c | sort -rn`

the count runs into the hundreds of thousands, and the states are overwhelmingly `REJ` and `S0` against a tiny slice of `SF`. that ratio is the scan.

on the windows side, same steps as above. sysmon event id 3 catches the service-detection connections from `10.2.10.114` this time, `Initiated: false` marking them inbound. the security log `Find` for kali still comes back empty.


Done!!!

*formatting and creation of this tech doc was made with the assistance of AI

