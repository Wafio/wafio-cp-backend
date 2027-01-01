# Upgrade and go back

For installations made with `install.sh`. Covers v2.2.1 and v2.3.0 to v2.4.0, and back. Written 2026-12-30.

| Release | Database schema version |
|---|---|
| v2.2.1 | 127 |
| v2.3.0 | 129 |
| v2.4.0 | 150 |

`sudo -u postgres psql -d wafio -c "select version, dirty from schema_migrations"` shows the version in force. With the Docker database:
`sudo docker exec wafio-db psql -U postgres -d wafio -c "select version, dirty from schema_migrations"`.

## Before you upgrade

1. Read the release notes of every version you pass. From v2.2.1 these are [v2.3.0](../releases/v2.3.0.md) and
   [v2.4.0](../releases/v2.4.0.md).
2. Make the backup below. The installer makes no database backup and keeps no copy of the programs it replaces.

Set `old` to the version you run now, then dump the database. With the Docker database:

```sh
old=v2.3.0
sudo sh -c "umask 077; docker exec wafio-db pg_dump -U postgres -Fc wafio > /root/wafio-$old.dump"
```

With PostgreSQL on this server, this one instead. Do not run both: they write the same file.

```sh
old=v2.3.0
sudo sh -c "umask 077; sudo -u postgres pg_dump -Fc wafio > /root/wafio-$old.dump"
```

Check that the dump can be read. It lists tables, and an empty dump gives an error:

```sh
sudo sh -c "pg_restore -l /root/wafio-$old.dump | grep -c 'TABLE DATA'"                        # PostgreSQL on this server
sudo sh -c "docker exec -i wafio-db pg_restore -l < /root/wafio-$old.dump | grep -c 'TABLE DATA'"   # database in Docker
```

Then the files:

```sh
sudo sh -c "umask 077; tar -C / -czpf /root/wafio-$old-files.tar.gz usr/local/bin/wafio opt/wafio/frontend opt/wafio/migrations"
sudo sh -c "umask 077; tar -C / --exclude=etc/wafio/security-data --exclude=etc/wafio/host-data -czpf /root/wafio-$old-etc.tar.gz etc/wafio"
```

On each server with an agent:

```sh
old=v2.3.0
sudo tar -C / -czpf /root/wafio-$old-host-agent.tar.gz usr/local/bin/wafio-host-agent opt/wafio/ebpf etc/systemd/system/wafio-host-agent.service
sudo tar -C / -czpf /root/wafio-$old-waf-agent.tar.gz usr/local/bin/wafio-waf-agent usr/lib/wafio etc/systemd/system/wafio-waf-agent.service
```

Leave out a path that does not exist on your server, such as `usr/lib/wafio`. An agent installed with the installer inside its bundle has its
program in `/opt/wafio`, and the host agent keeps its eBPF objects in `/etc/wafio/ebpf`. The dump and the `etc` archive hold keys: store
them only encrypted. [Backup and restore](production-backup.md) says what each key is for.

## Upgrade

The control plane first, then the agents.

```sh
sudo bash install.sh controlplane
sudo bash install.sh waf-agent     # on each server with a WAF agent
sudo bash install.sh host-agent    # on each server with a host agent
```

Take the `install.sh` of the new release. For a pre-release, add `--version` with its name to each command.

The installer sees the existing installation and keeps:

- `/etc/wafio/config.yaml`. It adds `totp.enc_key` when the file has none, and writes a copy `config.yaml.bak.<time>` beside it.
- The administrators, projects and agent certificates, and the agent settings files.
- The path the dashboard is mounted on, if you press Enter at that question.

It replaces the programs, the dashboard, the migrations, the downloaded data and the systemd units. Your own changes inside a unit file are
lost. Changes in a drop-in (`systemctl edit`) stay. It stops the control plane, applies the new migrations (128 or 130 up to 150) and
starts it again. [What visitors see](service-interruptions.md) describes the interruption.

If the upgrade fails, read the message, correct the cause and run the same command again.

## Go back

The installer has no command for this. `install.sh` installs only the release that the download server offers, so you restore your own
files. `--allow-downgrade` permits an older release and does not undo database migrations.

Take the control plane back first, then the agents.

### To v2.3.0

Follow "Going back" in the [v2.4.0 release notes](../releases/v2.4.0.md#going-back). It says what data is lost.

### To v2.2.1

We have not tested going back from v2.4.0 to v2.2.1. The database migrations have a way down to version 127, but nobody has run the old
programs on the result. Two ways exist.

**Restore the backup you made before the upgrade.** Everything written since the upgrade is lost. Restore `wafio-v2.2.1.dump` into a new,
empty database as described under "Restore a plain dump" in [backup and restore](production-backup.md#restore-a-plain-dump), set
`database.name` in `/etc/wafio/config.yaml` to the new database, and put the files back:

```sh
sudo systemctl stop wafio
sudo tar -tzf /root/wafio-v2.2.1-files.tar.gz > /dev/null &&
  sudo rm -rf /opt/wafio/migrations /opt/wafio/frontend /opt/wafio/installed-versions &&
  sudo tar -C / -xzpf /root/wafio-v2.2.1-files.tar.gz
sudo systemctl start wafio
```

**Or take the migrations down**, while v2.4.0 is still installed, and then run the block above:

```sh
sudo systemctl stop wafio
cd /opt/wafio && sudo -u wafio-cp /usr/local/bin/wafio migrate down --to 127 --migrations /opt/wafio/migrations
```

This loses what the v2.4.0 release notes list under "Going back", and also the action of correlation chains (every chain only escalates) and
two built-in runtime rules.

With either way, `/etc/systemd/system/wafio.service` stays as v2.4.0 wrote it, which runs the control plane as the user `wafio-cp`.

Then, on each server with an agent:

```sh
sudo systemctl stop wafio-waf-agent
sudo tar -C / -xzpf /root/wafio-v2.2.1-waf-agent.tar.gz
sudo systemctl daemon-reload && sudo systemctl start wafio-waf-agent

sudo systemctl stop wafio-host-agent
sudo tar -C / -xzpf /root/wafio-v2.2.1-host-agent.tar.gz
sudo systemctl daemon-reload && sudo systemctl start wafio-host-agent
```

Check each unit with `systemctl status` and check that the dashboard shows the agents as connected.
