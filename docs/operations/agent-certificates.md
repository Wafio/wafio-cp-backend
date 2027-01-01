# Agent certificates

Each agent signs in to the control plane with a client certificate. Written 2026-12-30.

## How long they last

- A certificate made by the one-command install (host key) is valid for 365 days.
- A certificate issued on the Credentials page is valid for 365 days unless you enter another number of days.
- The certificates that `install.sh` makes for the agents it installs beside the control plane are valid for 365 days.
- No certificate outlives the authority of your control plane, which lasts 10 years.

Nothing renews an agent certificate by itself. Once it has expired, the agent can no longer connect. It keeps protecting with its last
settings, receives no changes and reports nothing.

## Where you see the date

In the dashboard, open the project's Credentials page. It shows an expiry date for each certificate, marks it "Expiring soon" 30 days before
and "Expired" after, and has the filter "Expired or expiring". WAFio sends no mail for this. The control plane also writes `[cert-monitor]`
lines to its log every six hours: `sudo journalctl -u wafio | grep cert-monitor`.

`mtls.cert_warn_before_days` in `config.yaml` changes the 30 days.

On the agent's server: `sudo openssl x509 -enddate -noout -in /etc/wafio/certs/waf/client.crt` (`host` for the host agent).

## Renew

The paths below are the installer's. If the agent's settings file names other certificate paths, use those. The same steps work before and after the date. The Credentials page shows whether a certificate is bound to a host.

### Bound to a host (one-command install)

1. In the dashboard, open the host and choose "Rotate key". Copy the new key. It is shown once, and it opens 24 hours for enrollment.
   An agent that has the old host key in its settings file is refused at its next reconnect until you give it the new one.
2. On the agent's server, run the command that "Connect this host" shows, for each agent there. Enter the new key.

The command runs the installer, so it also brings that agent to the release the download server offers. The agent restarts.

### Not bound to a host

1. On the Credentials page, issue a new certificate for the same agent type and download the bundle (`.tar`). The private key is shown once.
2. Copy the file to the agent's server and unpack it over the old files.

For the WAF agent:

```sh
sudo tar --no-same-owner -xf <bundle>.tar -C /etc/wafio/certs/waf ca.crt client.crt client.key
sudo chgrp -R wafio /etc/wafio/certs/waf
sudo chmod 0640 /etc/wafio/certs/waf/client.key
sudo systemctl restart wafio-waf-agent
```

For the host agent:

```sh
sudo tar --no-same-owner -xf <bundle>.tar -C /etc/wafio/certs/host ca.crt client.crt client.key
sudo chmod 0600 /etc/wafio/certs/host/client.key
sudo systemctl restart wafio-host-agent
```

3. Check that the dashboard shows the agent as connected, then revoke the old certificate.
4. Delete the copies of the `.tar` file.

A restart interrupts the service for a moment. See [what visitors see](service-interruptions.md).
