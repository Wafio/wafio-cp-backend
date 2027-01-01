# What visitors see during a restart, an upgrade or a failure

Visitors pass through the WAF agent. They do not pass through the control plane. Written 2026-12-30.

## Control plane stopped, upgraded or killed

Visitors see no change. The agents keep protecting with their last settings. The dashboard is away, and settings cannot be changed.
If the control plane crashes or is killed, systemd starts it again after 5 seconds.

## WAF agent

**Restart** (`systemctl restart wafio-waf-agent`). The agent stops accepting new connections at once. Requests in progress get up to 30
seconds to finish. New connections are refused until the new process listens. In our tests that took 0.3 to 0.4 seconds.
When the control plane does not answer, the new process waits one second for it, then serves with the settings it saved last.

**Reload** (`systemctl reload wafio-waf-agent`). The new process takes over the listening sockets and the old one finishes its connections.
No new connection is refused.

**Upgrade.** The installer stops the WAF agent, replaces it and starts it. New connections are refused in between. In our tests
that took 2.2 to 2.8 seconds.

**Killed or crashed.** Open connections break. systemd starts the agent again after 5 seconds. New connections are refused until it listens,
5.4 seconds in our test.
An agent that you stop with `systemctl stop` stays stopped.

**Reboot.** The agent starts with the server. It applies the settings it saved last before it reaches the control plane, so it serves your
applications even when the control plane is down. On our test server with 2 cores the site was away for 14 seconds.

A browser that connects to the WAF agent directly shows a connection error while the agent is not listening. With your own proxy in front,
the proxy shows its error page, such as 502.

## Host agent

While the host agent is stopped, starting or being replaced, its firewall rules and runtime tracing are not applied. Traffic is not blocked
by WAFio in that time. On a Linux kernel older than 6.6, filters of a killed agent can stay in place until the agent starts again.

A restart or an upgrade keeps the connection table, so open connections that the policy allows go on. After a reboot the agent applies the
last firewall policy it saved. A crashed or killed agent starts again after 5 seconds.
