<div align="center">

# 🛡️ SOC in a Box

**Your own Security Operations Center in 5 minutes: honeypots, a home-made SIEM,
MITRE ATT&CK correlation and automatic blocking of attackers.**

[Русская версия](README.md)

![Overview](docs/img/overview.png)

</div>

## What's inside

- 🍯 **Honeypots**: [Cowrie](https://github.com/cowrie/cowrie) SSH/Telnet plus a fake corporate portal with WordPress, phpMyAdmin, `.env`, `.git` and `backup.zip` baits.
- 🧠 **Lightweight SIEM** (FastAPI + PostgreSQL): normalization, GeoIP, real-time correlation (single, threshold, sequence and multi-source rules).
- 📜 **11 YAML rules mapped to MITRE ATT&CK**, hot-reloaded: brute force, honeypot login, malware download, recon, port scan, web recon, SQLi/XSS/LFI/RCE, multi-vector attacks.
- 🎫 **Incidents and playbooks**: a plain-language story of what the attacker did, auto-steps, timeline, comments, false-positive handling.
- 🚫 **Auto-ban**: the SIEM decides and the agent puts the IP into an nftables set with a timeout, dropped before Docker.
- 📊 **SOC metrics**: MTTD, MTTR, time to first attack, top IPs, countries and credentials, CSV export.
- 🔌 **Monitor your website**: the Python agent ships SSH events and selected nginx access-log metadata.

Runs on a 1 vCPU / 2 GB VPS. No Elasticsearch, no Java, no license fees. The UI is in Russian; translations are welcome.

## Quick start

On a fresh **Ubuntu 22.04+ / Debian 11+** VPS:

```bash
curl -fsSL https://raw.githubusercontent.com/rashik001/soc-in-a-box/main/install.sh | sudo bash
```

The script installs Docker, generates secrets, starts the SIEM and honeypots and prints the URL and password.
The web UI is only reachable from your current IP, and your own SSH is never banned.

**Try it on a laptop** (Docker + Python only):

```bash
git clone https://github.com/rashik001/soc-in-a-box && cd soc-in-a-box && ./demo.sh
# http://127.0.0.1:8000  admin / demo
```

**Connect your own server or website** to the SIEM:

```bash
sudo soclab connect 203.0.113.50 my-site
```

Run the generated command on your web server. Configure nginx for the virtual host you want to monitor. See the [integration guide](sensor/integrations/README.md) for the log format and setup steps.

## Screenshots

| Incident card | Event pipeline |
|---|---|
| ![](docs/img/incident-card.png) | ![](docs/img/integration.png) |
| **Incidents** | **Metrics** |
| ![](docs/img/incidents.png) | ![](docs/img/metrics.png) |

## How it works

Bots hit the honeypot ports. nftables logs SYNs, Cowrie and the decoy site log everything, and the agent tails
these logs and sends batches over HTTPS. The SIEM parses them into one schema, adds GeoIP and runs them
through the correlation rules in milliseconds. Hits become incidents with playbooks. Bans flow back to the agent
every 4 seconds and land in nftables. See [docs/architecture.md](docs/architecture.md).

The local demo sends synthetic events to the ingestion API for correlation and incident triage.

## License

[MIT](LICENSE). Third-party components: Cowrie (BSD), Angie (BSD-2), Alpine.js and Chart.js (MIT), DB-IP Lite (CC BY 4.0), Natural Earth (public domain).

If this project helped you, please give it a ⭐.
