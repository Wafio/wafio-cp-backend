# Remove WAFio

Remove the agents first, then the control plane, then the database. An agent without a control plane keeps running with its last settings.
Written 2026-12-30.

## WAF agent, and ports 80 and 443 back to your web server

Visitors pass through the WAF agent, so do this in one sitting. Between step 3 and step 4 the site does not answer.

1. Check which ports it holds: `sudo ss -ltnp | grep wafio-waf`.
2. Change your web server back to ports 80 and 443. Give it a TLS certificate of its own if the WAF agent held the certificate. Test the
   configuration (for nginx `sudo nginx -t`), and do not reload yet.
3. `sudo systemctl disable --now wafio-waf-agent`
4. Restart your web server (for nginx `sudo systemctl restart nginx`). Open the site from another computer.
5. `/var/lib/wafio-waf-agent` holds the certificates and keys that the agent obtained or received. Copy them first if you need them.
   Then remove the files:

```sh
sudo rm -rf /etc/systemd/system/wafio-waf-agent.service /etc/systemd/system/wafio-waf-agent.service.d
sudo rm -f /usr/local/bin/wafio-waf-agent /opt/wafio/wafio-waf-agent
sudo rm -f /usr/lib/wafio/libwafio_semantic_engine.so /usr/lib/wafio/libwafio_semantic_engine.so.sha256
sudo rm -rf /var/cache/wafio-waf /var/lib/wafio-waf-agent
sudo rm -rf /etc/wafio/certs/waf /etc/wafio/waf-agent.env /etc/wafio/security-data
[ ! -f /opt/wafio/installed-versions ] || sudo sed -i '/^waf-agent=/d' /opt/wafio/installed-versions
sudo systemctl daemon-reload
```

6. In the dashboard, delete the agent and revoke its certificate under the project's credentials.

If your web server read the visitor's address from a header that the WAF agent set, remove that setting too. The installers have no command
that removes the WAF agent.

## Host agent

```sh
sudo bash install.sh host-agent --uninstall
```

It stops the service and removes the program, the unit, the eBPF objects and the tables in the kernel. The firewall and tracing are then off.
If it reports that a filter is still attached, reboot.

It keeps `/etc/wafio` and `/var/lib/wafio-host-agent`. Delete the host in the dashboard. If you turned on Kill blocking, run
`sudo wafio-host-agent lsm disable` before the uninstall, so that the kernel boot setting is taken back.

## Control plane

Take a [backup](production-backup.md) first if you may want the data again.

```sh
sudo systemctl disable --now wafio
sudo rm -rf /etc/systemd/system/wafio.service /etc/systemd/system/wafio.service.d
sudo systemctl daemon-reload
sudo rm -f /usr/local/bin/wafio /opt/wafio/wafio /opt/wafio/config.yaml /opt/wafio/installed-versions
sudo rm -rf /opt/wafio/frontend /opt/wafio/migrations /opt/wafio/config /opt/wafio/security-data /var/log/wafio
```

## Database

This deletes all projects, settings and events.

Database in Docker:

```sh
sudo docker rm -f wafio-db
sudo rm -rf /var/lib/wafio/postgresql
```

PostgreSQL on this server or on your own server:

```sh
sudo -u postgres dropdb wafio
sudo -u postgres dropuser wafio
```

Use the database name in `database.name` of `config.yaml` if it is not `wafio`. `dropuser` fails while another database belongs to `wafio`, for example one
from a restore test: drop that database first.

PostgreSQL itself stays installed and running, because other programs may use it. If the installer added it and nothing else needs it,
stop it with `sudo systemctl disable --now postgresql` or remove the packages of PostgreSQL and TimescaleDB with your package manager.

## Last files and users

When all three parts and the database are gone:

```sh
sudo rm -rf /etc/wafio /opt/wafio /var/lib/wafio /var/lib/wafio-host-agent
sudo userdel wafio-cp
sudo userdel wafio
if getent group wafio; then sudo groupdel wafio; fi
```

Keep the user and group `wafio` while an agent is still installed. Backups that you made stay where you put them.
