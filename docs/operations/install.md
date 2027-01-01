# Install

This page installs WAFio v2.4.0 with `install.sh`. Related pages: [upgrade and go back](upgrade-and-rollback.md),
[backup and restore](production-backup.md), [remove](remove.md), [agent certificates](agent-certificates.md),
[what visitors see](service-interruptions.md). Written 2026-12-30.

## The three parts

| Part | systemd unit | What it does |
|---|---|---|
| Control plane | `wafio` | Dashboard, API and database. Visitors do not pass through it. |
| WAF agent | `wafio-waf-agent` | Reverse proxy. Visitors pass through it. |
| Host agent | `wafio-host-agent` | Firewall and runtime tracing in the Linux kernel of one server. |

One server can run all three. Other servers can run agents only.

## What you need

- A Debian, Ubuntu or RHEL family server, 64-bit x86, with systemd. Run the installer as root.
- `curl`, `tar`, `openssl`, `python3` and `setpriv` (package `util-linux`).
- HTTPS access to `wafio.cloud`.
- WAF agent: glibc 2.28 or newer.
- Host agent: Linux 5.10 or newer with BTF (`ls /sys/kernel/btf/vmlinux`).
- Control plane: PostgreSQL 17 or newer with TimescaleDB. The installer can set it up.

## Get the installer and check it

Follow "Check the installer and the bundles" in the [README of WAFio](https://github.com/Wafio/wafio). It downloads `install.sh` and its
signature and verifies them.

## Install

```sh
sudo bash install.sh
```

A pre-release installs only when you name it: `sudo bash install.sh --version v2.4.0-rc.4`.

The installer asks:

1. What to install: everything, control plane, WAF agent or host agent. You can also name it: `install.sh all`, `controlplane`, `waf-agent` or `host-agent`.
2. For the control plane, where the database runs. `--db` answers this in advance.
   - `docker`: its own container `wafio-db`, reachable from this server only, data in `/var/lib/wafio/postgresql`. Docker must be installed.
   - `host`: the installer installs PostgreSQL 17 and TimescaleDB on this server.
   - `existing`: a PostgreSQL 17 or newer that you run. The installer asks for an administrator login.
3. The path the dashboard is mounted on. Press Enter for the root.
4. The address the dashboard listens on. The default is `127.0.0.1:9087`.
5. The name, email address and password of the first administrator. The password has 12 to 72 characters.

The installer needs a terminal for the first administrator. `sudo bash install.sh --help` lists the options that answer the other questions.

If the installation stops before the administrator exists, correct the cause and run the same command again. It keeps the settings it
wrote and goes on with the administrator, the first project and the agents.

After the installation you set up projects, applications, hosts and rules in the dashboard. The HTTP API behind it has no documentation and
can change with every release.

The dashboard is plain HTTP. With the default address, reach it from your computer with `ssh -L 9087:127.0.0.1:9087 <server>` and open
`http://localhost:9087`. For other users, put a reverse proxy with TLS in front of it and add the proxy to `server.trusted_proxies` in
`/etc/wafio/config.yaml`.

## Where things are

| Path | Contents |
|---|---|
| `/etc/wafio/config.yaml` | Settings and secrets of the control plane |
| `/etc/wafio/waf-agent.env`, `/etc/wafio/host-agent.env` | Settings of the agents |
| `/etc/wafio/certs/waf`, `/etc/wafio/certs/host` | Certificate and key of each agent |
| `/usr/local/bin/wafio`, `wafio-waf-agent`, `wafio-host-agent` | Programs |
| `/opt/wafio` | Dashboard files, database migrations, downloaded data, host agent eBPF objects |

## Check

```sh
sudo systemctl status wafio wafio-waf-agent wafio-host-agent
sudo journalctl -u wafio -n 50
curl -fsS http://127.0.0.1:9087/health
```

Use only the units you installed. Use your own port if you changed it.

## Add an agent on another server

The agent connects to the control plane on TCP port 9090. Allow that port from the agent's server. The dashboard must be reachable over
HTTPS from that server.

1. In the dashboard, register the server under Hosts and copy the host key. It is shown once.
2. Run the command that "Connect this host" shows, on that server, within 24 hours. It asks for the host key.

## Protect a website

The WAF agent serves an application on the address you give the application in the dashboard. Two programs cannot listen on the same port.
When your web server holds port 80 or 443, first move it to another port on `127.0.0.1`, then give the application the public port and set
the web server as its backend. The installer names a program that holds port 80 or 443. Write down what you changed: you need it to
[remove the WAF agent](remove.md).
