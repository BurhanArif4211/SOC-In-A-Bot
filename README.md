# SOC In A BOT

An LLM powered Discord bot that enriches SIEM alert data with additional insights and mitigation guides.

![ bot output on discord 1 ](https://github.com/BurhanArif4211/soc-in-a-bot/raw/main/img/img2.png)
![ bot output on discord 2 ](https://github.com/BurhanArif4211/soc-in-a-bot/raw/main/img/img1.png)
# Contributors
- @burhanarif4211 ( Burhan Arif )
- @theCyberThrone ( Farzan Salmani )
# Basic Purpose:
- The bot lives on a Private server we are trying to monitor and protect.
- Triggers whenever a Security Event is reported by SIEM/IDS ([suricata](https://github.com/OISF/suricata) in this case).
- Takes all SIEM info and gives the context to AI Model/LLM to generate a Summary and mitigation guide on the alert.
- Sends a formatted message to discord.
- In future, 
    - we could add an option to elaborate further on a reported message through discord directly.
    - The bot currently broadcasts the alerts to all added channels. Might change this later

# Problems Encountered & Solved:
- The Suricata IDS writes the eve.json and the bot listens to the updates using tail. 
- For every single event, even though if the event is linked to a single alert, the message was being sent. 
- So we had to use an aggregator pattern here to aggregate compounded events and send only one message per alert.
- This approach saves us alot of bandwidth and reduced the alert channel flooding issue.

# Optional Evebox WebUI for event viewing:
![EveBox event viewer image ](https://github.com/BurhanArif4211/soc-in-a-bot/raw/main/img/siem-log.png)

# Flow of Use
- Install, configure Suricata IDS-mode on a machine.
- Install evebox optionally to view the event logs created by suricata.
- Create or edit `config.yaml` in the same directory as the executable, Add enviroment variable:

```yaml
suricata_log_path: "/var/log/suricata/eve.json" # look up where your eve.json lives
discord_token : ""
openrouter_api_key : ""
openrouter_model: "deepseek/deepseek-chat:free"
database_path: "./main.local.db" # local record for the channels the bot is allowed to message in.
log_level: "info" # debug
min_severity: 1   # 0 = all, 1 = only high & critical, etc.
aggregation_window_sec: 10   # collect repeats for 10 seconds
```
- Compile and run the go application 
```bash
go build -o soc-in-a-bot-0.0.1 ./cmd/soc-in-a-bot/main.go
```

# Usage (yours may differ):
- To Start Suricata SIEM IDS-MODE as a daemon process:
	- sudo systemctl start suricata
- To start off the log viewing evebox server:
	- sudo /home/bur/.local/bin/evebox server --sqlite /var/log/suricata/eve.json --host 0.0.0.0
- Start the bot:
	- cd soc-in-a-bot && ./soc-in-a-bot
	- edit the config.yaml for customization

# Simulate different attacks:
- nmap user-agent detection:
	- printf 'BREW / HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)\r\nConnection: close\r\n\r\n' | ncat -v 192.168.1.253 80
- do a nikto scan
	- nikto -h http://192.168.1.253/ 
- EXPLOIT Cisco ASA CVE-2020-3452:
	- This will trigger the SIEM for a known vulnerability in Cisco Security tech.
	- curl -v `http://192.168.1.253:80/+CSCOT+/translation-table?type=mst&textdomain=/%2bCSCOE%2b/portal_inc.lua&default-language&lang=../`
- CVE-2016-20017 D-Link DSL Cmd-Injection
    - http://192.168.1.253/login.cgi?cli=aa%20aa%27cat%20/etc/hosts

# VPS Startup checklist for demonstration:
`(specific to my private machine)`

```bash
ssh bur@192.168.1.253 -p 69 -i .\.ssh\boss  

sudo systemctl start suricata
sudo systemctl start httpd # local static html webserver
# Good looking WebUI to view the events from eve.json
sudo evebox server --sqlite /var/log/suricata/eve.json --host 0.0.0.0
cd soc-in-a-bot && ./soc-in-a-bot # actual go binary for running the bot
```

# TODOs / Lessons Learned:
- [ ] ENIP protocol uses IP stack to communicate with industrial, high availability equipment's like PLCs

Be Realistic
