package tracefilter

// What a trace event tells about a service: the service it belongs to, the kind of program it
// starts, the checks that need no history, and the entry of the service's learned list. The control
// plane and the host agent read these. Nothing here stores or changes an event.

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/hostpolicy"
)

const (
	maxServiceBytes = 256
	maxTargetBytes  = 512
)

var (
	// A person's login has a scope of its own. Everything else is a service: cron, at, and a
	// service that runs su (session-c<number>.scope) included.
	loginSession = regexp.MustCompile(`^session-\d+\.scope$`)
	// Units named after a counter or a container id, which differs at every start.
	transientUnit = regexp.MustCompile(`^(session-c|run-[urp]|(?:docker|libpod-conmon|libpod|crio-conmon|crio|cri-containerd)-)(?:\d[\di-]*|[0-9a-f]{6,})\.(scope|service)$`)
	idUnit        = regexp.MustCompile(`^[0-9a-f]{64}(-[0-9a-f]+)?\.(service|scope|timer)$`)
	containerUnit = regexp.MustCompile(`^(docker|libpod|crio|cri-containerd)-[0-9a-f]{6,}`)
)

// timerUnits run whatever their jobs name, so what one job runs says nothing of the next.
var timerUnits = map[string]bool{
	"cron.service": true, "crond.service": true, "cronie.service": true, "anacron.service": true, "atd.service": true,
}

// packageServices change the system as their job.
var packageServices = map[string]bool{
	"apt-daily.service": true, "apt-daily-upgrade.service": true, "unattended-upgrades.service": true,
	"packagekit.service": true, "dnf-automatic.service": true, "dnf-automatic-install.service": true,
	"dnf-automatic-download.service": true, "dnf-automatic-notifyonly.service": true, "dnf5-automatic.service": true,
}

// ServiceOf names the service t belongs to: its systemd unit, or its container image without the
// tag. False means t is not judged: it comes from a person's login, a package service or systemd
// itself (init.scope), or it names no unit, as from an agent that does not send one and from a host
// without systemd.
func ServiceOf(t *TraceEventPayload) (string, bool) {
	if t.Unit == "" || t.Unit == "init.scope" || loginSession.MatchString(t.Unit) || packageServices[t.Unit] {
		return "", false
	}
	name := imageName(t.ContainerImage)
	if name == "" {
		name = unitName(t.Unit)
	}
	return keyText(name, maxServiceBytes), true
}

func imageName(ref string) string {
	if strings.HasPrefix(ref, "sha256:") {
		return ref
	}
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndexByte(ref, ':'); i > strings.LastIndexByte(ref, '/') {
		ref = ref[:i]
	}
	return ref
}

// unitName is a unit without the numbers and ids that tell its instances apart.
func unitName(unit string) string {
	unit = uuid.ReplaceAllString(unit, "*") // snap names a scope after a new one at every run
	if transientUnit.MatchString(unit) {
		return transientUnit.ReplaceAllString(unit, "$1*.$2")
	}
	if idUnit.MatchString(unit) {
		return "*" + path.Ext(unit)
	}
	template, instance, ok := strings.Cut(unit, "@")
	if !ok {
		return unit
	}
	ext := path.Ext(instance)
	instance = strings.TrimSuffix(instance, ext)
	// A unit started for one connection is named after its addresses.
	if template == "sshd" || template == "ssh" || strings.ContainsRune(instance, ':') {
		instance = "*"
	}
	return template + "@" + digitRun.ReplaceAllString(instance, "*") + ext
}

var programAliases = map[string]string{
	"dash": "sh", "rbash": "bash", "bsd-csh": "csh",
	"ncat": "nc", "netcat": "nc", "nc.openbsd": "nc", "nc.traditional": "nc",
	"telnet.netkit": "telnet", "inetutils-telnet": "telnet",
	"luajit": "lua", "nodejs": "node", "httpd": "apache", "postmaster": "postgres",
	"bash-static": "bash", "busybox.static": "busybox",
	"sshd-session": "sshd", "sshd-auth": "sshd", "mysqld": "mariadbd",
	// On Ubuntu a running Redis is the file redis-check-rdb.
	"redis-server": "redis", "redis-sentinel": "redis", "redis-check-rdb": "redis", "redis-check-aof": "redis",
	"valkey-server": "valkey", "valkey-sentinel": "valkey", "valkey-check-rdb": "valkey", "valkey-check-aof": "valkey",
}

var (
	shellPrograms = map[string]bool{
		"sh": true, "bash": true, "ash": true, "zsh": true, "ksh": true, "mksh": true, "lksh": true,
		"csh": true, "tcsh": true, "fish": true, "sash": true, "posh": true, "yash": true,
	}
	downloaderPrograms = map[string]bool{"curl": true, "wget": true, "nc": true, "socat": true, "telnet": true}
	runnerPrograms     = map[string]bool{"python": true, "perl": true, "ruby": true, "lua": true, "node": true, "ld-linux": true}
	serverPrograms     = map[string]bool{
		"nginx": true, "haproxy": true, "caddy": true, "varnishd": true, "envoy": true, "traefik": true, "lighttpd": true,
		"mariadbd": true, "redis": true, "valkey": true, "memcached": true, "mongod": true, "named": true, "unbound": true,
	}
	scriptHostPrograms = map[string]bool{"php-fpm": true, "php-cgi": true, "lsphp": true, "frankenphp": true, "apache": true, "postgres": true}

	loaderName = regexp.MustCompile(`^ld(-linux|-musl-|64\.so|\.so|-\d[\d.]*\.so)`)
	// Debian names some binaries after the architecture too: perl5.40-x86_64-linux-gnu.
	archSuffix = regexp.MustCompile(`-[0-9a-z_]+-linux-(gnu|musl)[0-9a-z]*$`)
)

// programName is the name a program is compared by: its file name without the version, with the
// names one program goes by made one.
func programName(name string) string {
	if loaderName.MatchString(name) {
		return "ld-linux"
	}
	name = archSuffix.ReplaceAllString(name, "")
	if v := strings.TrimRight(name, "0123456789."); v != "" {
		name = v
	}
	if alias, ok := programAliases[name]; ok {
		return alias
	}
	return name
}

// exeFile is the program t's process runs, "" when it is not known.
func exeFile(t *TraceEventPayload) string {
	return strings.TrimSuffix(t.ExePath, " (deleted)")
}

// actorName is the name of the program of t's process: that of its file, or the process name when
// the file is not known or is one file for many programs.
func actorName(t *TraceEventPayload) string {
	if file := exeFile(t); file != "" && !isBusybox(file) {
		return programName(path.Base(file))
	}
	return programName(t.Comm)
}

func isBusybox(file string) bool { return programName(path.Base(file)) == "busybox" }

// ServiceKind says which kinds of server program run in a service. The control plane keeps it with
// the service and adds ServiceKindOf of each of its events.
type ServiceKind uint8

const (
	// ServiceServer: a web server, database, cache or name server.
	ServiceServer ServiceKind = 1 << iota
	// ServiceScriptHost: PHP, Apache, PostgreSQL, Exim or Postfix.
	ServiceScriptHost
)

// ServiceKindOf is what t shows to run in its service. cron and at have no kind.
func ServiceKindOf(t *TraceEventPayload) ServiceKind { return kindOf(t, actorName(t)) }

// kindOf is ServiceKindOf for a caller that has actorName(t) already.
func kindOf(t *TraceEventPayload, actor string) ServiceKind {
	var kind ServiceKind
	if timerUnits[t.Unit] {
		return kind
	}
	for _, name := range []string{actor, programName(t.ParentComm)} {
		switch {
		case serverPrograms[name]:
			kind |= ServiceServer
		// Elsewhere exim is what a program that sends mail turns into: sendmail links to it.
		case scriptHostPrograms[name], name == "exim" && strings.Contains(t.Unit+t.ContainerImage, "exim"):
			kind |= ServiceScriptHost
		}
	}
	if strings.Contains(exeFile(t), "/postfix/") {
		kind |= ServiceScriptHost
	}
	return kind
}

func inContainer(t *TraceEventPayload) bool {
	return t.IsContainer || containerUnit.MatchString(t.Unit)
}

// serviceKind is what is known to run in t's service, with what t itself shows. Containers without a
// known image share one service name, so what is known of the name is of none of them.
func serviceKind(t *TraceEventPayload, known ServiceKind) ServiceKind {
	return knownKind(t, known) | ServiceKindOf(t)
}

func knownKind(t *TraceEventPayload, known ServiceKind) ServiceKind {
	if timerUnits[t.Unit] || t.ContainerImage == "" && containerUnit.MatchString(t.Unit) {
		return 0
	}
	return known
}

// StartKind says what kind of program a start runs. One start can be several.
type StartKind uint8

const (
	StartDownloader StartKind = 1 << iota
	StartScriptRunner
	// StartTemporaryFile: the program, or the script it is given, is below /tmp, /var/tmp or /dev/shm.
	StartTemporaryFile
	// StartMemoryFile: a file without a name.
	StartMemoryFile
	StartShell
	// StartBareShell: a shell with no command and no script, which takes its commands from a pipe,
	// a socket or a keyboard.
	StartBareShell
)

// start is what an exec event starts. The attempt (execve, execveat) has the arguments; the
// successful return (exec_exit) has the file that runs and the path that was asked for.
type start struct {
	returned bool
	file     string // the program: as asked for in an attempt, the file that runs on return
	name     string
	script   string // the script it reads, when known
	applet   string // what busybox is run as
	inline   byte   // the option that says the commands are in no file
	kind     StartKind
	open     bool   // asked for through an open descriptor, behind which any file can be
	opener   string // what starts it from memory as its work, when that is not a file of the host
}

func startOf(t *TraceEventPayload) (start, bool) {
	var s start
	switch {
	case t.EventName == "execve" || t.EventName == "execveat":
		if t.Filename != "" {
			s.file = joinDir(t.Cwd, t.Filename)
			if s.open = openFile.MatchString(s.file); s.open && t.ran != "" {
				s.file = t.ran
			}
			s.name = programName(path.Base(s.file))
		} else {
			s.open = t.EventName == "execveat"
		}
		if s.open && t.ran == "" {
			switch name := opener(t); {
			case name == "":
				s.kind = StartMemoryFile
			case !t.ExeOnHost:
				s.opener = name
			}
		}
		args := t.Args
		if s.name == "busybox" {
			s.applet, args, _ = strings.Cut(args, " ")
			s.name = programName(s.applet)
		}
		operand, inline := scriptArgument(s.name, args)
		s.inline = inline
		if shellPrograms[s.name] && inline != 'c' && (operand == "" || standardInput(operand)) {
			s.kind |= StartBareShell
		}
		s.script = joinDir(t.Cwd, operand)
	case t.EventName == "exec_exit" && t.RetVal == 0:
		s.returned, s.file, s.name = true, exeFile(t), actorName(t)
		asked := joinDir(t.Cwd, t.AskedPath)
		if s.open = openFile.MatchString(asked); s.open {
			asked = "" // it names no program and no script
		}
		// Without a path, what was asked for tells: a descriptor, another link of /proc, or nothing, when
		// two threads asked for one. The process then has the name of the descriptor.
		unread := s.file == "" && (s.open || strings.HasPrefix(asked, "/proc/") && asked != "/proc/self/exe" ||
			asked == "" && openFileName.MatchString(t.Comm))
		memory := strings.HasPrefix(s.file, "/memfd:")
		switch {
		case unread && t.opener != "", memory && containerRuntimes[t.opener]:
			s.opener = t.opener
		case unread || memory:
			s.kind = StartMemoryFile
		case s.file == "":
			s.file = asked // the file that runs could not be read
		case isBusybox(s.file):
			// Applets are links in the four program folders. What is asked for elsewhere is a
			// script or a copy.
			s.applet = t.Comm
			if asked != "" && !appletFolders[path.Dir(asked)] && !isBusybox(asked) {
				s.script = asked
			}
		case readsScript(s.name, asked):
			s.script = asked
		}
		if temporary(asked) && !packageScript(t, s.name, asked) {
			s.kind |= StartTemporaryFile
		}
	default:
		return s, false
	}
	if temporary(s.file) || temporary(s.script) && !packageScript(t, s.name, s.script) {
		s.kind |= StartTemporaryFile
	}
	switch {
	case downloaderPrograms[s.name]:
		s.kind |= StartDownloader
	case runnerPrograms[s.name]:
		s.kind |= StartScriptRunner
	case shellPrograms[s.name]:
		s.kind |= StartShell
	}
	return s, true
}

// openFile is a path that leads to a file the process has open.
var openFile = regexp.MustCompile(`^(/proc/[^/]+/root)*(/proc/(\d+|self|thread-self)(/task/\d+)?/fd|/dev/fd)/\d+$|^/dev/std(in|out|err)$`)

// openFileName is the name of a process that runs one.
var openFileName = regexp.MustCompile(`^(\d+|std(in|out|err))$`)

// containerRuntimes run a copy of themselves from memory before they enter a container, also for a
// command in a running one.
var containerRuntimes = map[string]bool{
	"runc": true, "docker-runc": true, "buildkit-runc": true, "crun": true, "youki": true, "conmon": true,
	"lxc-start": true, "lxc-attach": true,
}

// opener is the program that starts an open descriptor in the attempt t, when it is one that does so as
// its work: a container runtime, or systemd for its executor. Only the name of its file is looked at.
// ExeOnHost shows that the file is the host's own, which it never does in a container, in a sandbox or for
// a runtime that no root started.
func opener(t *TraceEventPayload) string {
	file := exeFile(t)
	switch name := path.Base(file); {
	case temporary(file):
	case containerRuntimes[name]:
		return name
	case name == "systemd", name == "systemd-executor": // the second when the exec was faster than the agent
		return "systemd"
	}
	return ""
}

// StartsOpenFile reports an exec that names an open descriptor of the process instead of a file.
func StartsOpenFile(t *TraceEventPayload) bool {
	s, _ := startOf(t)
	return s.open
}

// OpenedBy is the container runtime, or the systemd that is not the host's, that starts an open
// descriptor in the attempt t, "" for any other. own reports a runtime of the host: nothing the container
// does is in its start, so neither that nor its return is one of the container's service.
func OpenedBy(t *TraceEventPayload) (name string, own bool) {
	if t.EventName == "exec_exit" || !StartsOpenFile(t) {
		return "", false
	}
	if name = opener(t); name == "systemd" && t.ExeOnHost {
		return "", false // its returns tell enough
	}
	return name, name != "" && t.ExeOnHost
}

// NameOpener gives a return the program its attempt is OpenedBy.
func NameOpener(back *TraceEventPayload, name string) { back.opener = name }

// NameOpenFile gives the attempt of an exec that StartsOpenFile the file its return names, so that it is
// judged like any other start of that file.
func NameOpenFile(attempt, back *TraceEventPayload) {
	if file := exeFile(back); !strings.HasPrefix(file, "/memfd:") {
		attempt.ran = file
	}
}

var appletFolders = map[string]bool{"/bin": true, "/sbin": true, "/usr/bin": true, "/usr/sbin": true}

// readsScript reports that the program named name runs the script at asked: it is one that reads
// scripts, and asked is not itself under another of its names.
func readsScript(name, asked string) bool {
	return asked != "" && asked != "/proc/self/exe" && (isInterpreter(name) || name == "env") &&
		!isInterpreter(programName(path.Base(asked)))
}

// standardInput reports a script name that stands for a pipe or an open descriptor.
func standardInput(file string) bool {
	return file == "/dev/stdin" || strings.HasPrefix(file, "/dev/fd/") || strings.HasPrefix(file, "/proc/self/fd/")
}

// StartKindOf is the kind of program t starts, 0 when t starts none of these kinds.
func StartKindOf(t *TraceEventPayload) StartKind {
	s, _ := startOf(t)
	return s.kind
}

// joinDir is name as a clean path, from the folder dir when it is relative and dir is known.
func joinDir(dir, name string) string {
	switch {
	case name == "":
		return ""
	case path.IsAbs(name):
		return path.Clean(name)
	case path.IsAbs(dir):
		return path.Join(dir, name)
	}
	return name
}

func temporary(file string) bool {
	return strings.HasPrefix(file, "/tmp/") || strings.HasPrefix(file, "/var/tmp/") || strings.HasPrefix(file, "/dev/shm/")
}

// packageScript reports a scriptlet of an RPM package, which rpm runs as root from /var/tmp.
func packageScript(t *TraceEventPayload, name, script string) bool {
	return t.UID == 0 && shellPrograms[name] && strings.HasPrefix(script, "/var/tmp/rpm-tmp.")
}

// argSyntax is how an interpreter reads its options before the script file.
type argSyntax struct {
	inline string   // the commands are in no file: in the next word or on standard input
	value  string   // takes a value: the rest of the word, else the next word
	rest   string   // takes the rest of the word only
	script string   // the value is the script file
	long   []string // long options that take the next word
}

var shellSyntax = argSyntax{inline: "cs", value: "oO", long: []string{"--rcfile", "--init-file"}}

var argSyntaxes = map[string]argSyntax{
	"python":  {inline: "cm", value: "WXQ"},
	"perl":    {inline: "eE", value: "IM", rest: "imxFCDd"},
	"ruby":    {inline: "e", value: "IrCE", rest: "WKTFix0"},
	"lua":     {inline: "e", value: "l"},
	"node":    {inline: "ep", value: "r", long: []string{"--require", "--import", "--loader", "--experimental-loader", "--eval", "--print"}},
	"php":     {inline: "rR", value: "bcdStzBE", script: "fF"},
	"php-cgi": {value: "bcdz", script: "f"},
	"ld-linux": {long: []string{"--library-path", "--argv0", "--preload", "--audit", "--inhibit-rpath",
		"--glibc-hwcaps-prepend", "--glibc-hwcaps-mask"}},
}

func syntaxOf(name string) (argSyntax, bool) {
	if shellPrograms[name] {
		return shellSyntax, true
	}
	syntax, ok := argSyntaxes[name]
	return syntax, ok
}

func isInterpreter(name string) bool {
	_, ok := syntaxOf(name)
	return ok
}

// ScriptArgument is the script file in the arguments of an interpreter, as written. program is a
// path or a process name. It is "" when program is no shell, script runner or php, or is given no
// file. A relative one starts from the folder of the process, which the agent then sends as cwd.
func ScriptArgument(program, args string) string {
	operand, _ := scriptArgument(programName(path.Base(program)), args)
	return operand
}

// scriptArgument is ScriptArgument for a program name; inline is the option that says the commands
// are in no file.
func scriptArgument(name, args string) (operand string, inline byte) {
	syntax, ok := syntaxOf(name)
	if !ok {
		return "", 0
	}
	shell := shellPrograms[name]
	words := strings.Fields(args)
	for i := 0; i < len(words); i++ {
		word := words[i]
		switch {
		case word == "--" || word == "-" && shell:
			if i+1 < len(words) {
				return words[i+1], 0
			}
			return "", 0
		case word == "-":
			return "", 's'
		case strings.HasPrefix(word, "--"):
			if slices.Contains(syntax.long, word) {
				i++
			}
		case len(word) > 1 && (word[0] == '-' || word[0] == '+' && shell):
			for j := 1; j < len(word); j++ {
				c := word[j]
				if strings.IndexByte(syntax.inline, c) >= 0 {
					return "", c
				}
				if strings.IndexByte(syntax.script, c) >= 0 && j+1 < len(word) {
					return word[j+1:], 0
				}
				if strings.IndexByte(syntax.value, c) >= 0 {
					if j == len(word)-1 {
						i++
					}
					break
				}
				if strings.IndexByte(syntax.rest, c) >= 0 {
					break
				}
			}
		default:
			return word, 0
		}
	}
	return "", 0
}

// The checks that need no history, by the name a rule turns them on with.
const (
	// CheckLoginService: sshd, as root and outside a login session, starts another program than
	// itself, the password check or a key command.
	CheckLoginService = "login_service"
	// CheckServerStart: a web server, database, cache or name server starts another program.
	CheckServerStart = "server_start"
	// CheckScriptHost: a service that runs PHP, Apache, PostgreSQL or a mail server starts, as a
	// user other than root, a downloader, a script runner, a file from a temporary folder or in
	// memory, or a shell other than /bin/sh -c from a program that is no shell; or one of its
	// shells opens a connection.
	CheckScriptHost = "script_host"
	// CheckTemporaryStart: a service starts a file from a temporary folder or in memory, or a bare
	// shell.
	CheckTemporaryStart = "temporary_start"
	// CheckMadePermanent: a service with a server or script host writes where that makes a program
	// run again or gives a way back in.
	CheckMadePermanent = "made_permanent"
)

// BehaviourChecks names the checks CheckBehaviour knows.
var BehaviourChecks = []string{CheckLoginService, CheckServerStart, CheckScriptHost, CheckTemporaryStart, CheckMadePermanent}

// CheckBehaviour reports whether the named check holds for t. known is what the control plane has
// seen to run in t's service; what t itself shows is added. It never holds for an event that
// ServiceOf does not judge or that a policy has stopped.
func CheckBehaviour(check string, t *TraceEventPayload, known ServiceKind) bool {
	return slices.Contains(HoldingChecks(t, known), check)
}

// HoldingChecks are the checks of BehaviourChecks that hold for t, in that order. It reads t once.
func HoldingChecks(t *TraceEventPayload, known ServiceKind) []string {
	if _, judged := ServiceOf(t); !judged || stopped(t) || t.OutcomeUpdate {
		return nil
	}
	actor := actorName(t)
	known = knownKind(t, known) | kindOf(t, actor)
	s, isStart := startOf(t)
	attempt := isStart && !s.returned
	var holding []string
	holds := func(check string, yes bool) {
		if yes {
			holding = append(holding, check)
		}
	}
	holds(CheckLoginService, attempt && t.UID == 0 && actor == "sshd" && !startsItself(t, s) && !loginHelper(s.file))
	holds(CheckServerStart, attempt && serverPrograms[actor] && !startsItself(t, s) && !ownHelper(t, s))
	holds(CheckScriptHost, known&ServiceScriptHost != 0 && t.UID != 0 && scriptHostStart(t, s, actor, attempt))
	// The first process of a container, or of a docker exec, is started by runc and may well be a
	// shell. A process can give itself that name, so it counts only in a container, and there a
	// server or script host is still reported.
	holds(CheckTemporaryStart, s.kind&(StartTemporaryFile|StartMemoryFile) != 0 ||
		s.kind&StartBareShell != 0 && (t.Comm != runcInit || known != 0 || !inContainer(t)))
	holds(CheckMadePermanent, known != 0 && madePermanent(writtenPath(t)))
	return holding
}

// scriptHostStart is what CheckScriptHost reports of a service that runs a script host.
func scriptHostStart(t *TraceEventPayload, s start, actor string, attempt bool) bool {
	if ipConnect(t) {
		return shellPrograms[actor]
	}
	if s.kind&(StartDownloader|StartScriptRunner|StartTemporaryFile|StartMemoryFile) != 0 {
		return true
	}
	// A command of docker exec without root's Docker: its runtime has the login account of the person. A
	// script host has none.
	if s.opener != "" && !(inContainer(t) && t.UID >= 1000 && t.UID < 65534) {
		return true
	}
	// mail(), image tools and archive_command run exactly this one shell.
	return attempt && s.kind&StartShell != 0 && !(s.file == "/bin/sh" && s.inline == 'c' && !shellPrograms[actor])
}

const runcInit = "runc:[2:INIT]"

// stopped reports an event a policy stopped: the process was killed or its connection refused. After
// an alert or a simulated kill the program runs, so its event is judged.
func stopped(t *TraceEventPayload) bool {
	return t.Action == int(hostpolicy.ActionKill) || t.Action == int(hostpolicy.ActionBlock)
}

var (
	// The C compiler, as varnishd runs it on the configuration. The agent sends the first 127 bytes of
	// an argument, so only they are compared: what a longer command says after them is not part of this
	// rule.
	varnishCompiler = regexp.MustCompile("^exec ([a-z0-9_]+-)*(gcc|cc|clang)(-\\d+(\\.\\d+)*)? [^;|&$`\n]*$")
	varnishCleanup  = regexp.MustCompile(`^rm -rf (-- )?(vmod_cache vext_cache worker_tmpdir|_\.vsm_mgt|_\.vsm_child)$`)
	// One program with plain arguments.
	plainCommand = regexp.MustCompile("^(?:exec )?([^ ;|&$`<>()\n]+)( [^;|&$`<>()\n]*)?$")
	systemPHPCGI = regexp.MustCompile(`^/usr/bin/php-cgi(\d+(\.\d+)*)?$`)
)

// ownHelper reports the starts that are part of a server's own work: varnishd compiling its
// configuration and clearing its work folders, lighttpd running its configuration scripts and PHP.
func ownHelper(t *TraceEventPayload, s start) bool {
	command, byShell := "", s.file == "/bin/sh"
	if byShell {
		command, byShell = strings.CutPrefix(t.Args, "-c ")
		command = strings.TrimPrefix(command, "-- ")
	}
	switch actorName(t) {
	case "varnishd":
		if s.name == "rm" && systemFile(s.file) {
			return varnishCleanup.MatchString("rm " + t.Args)
		}
		return byShell && (varnishCompiler.MatchString(command) || varnishCleanup.MatchString(command))
	case "lighttpd":
		program := s.file
		if byShell {
			word := plainCommand.FindStringSubmatch(command)
			if word == nil {
				return false
			}
			program = path.Clean(word[1])
		}
		return systemPHPCGI.MatchString(program) || t.UID == 0 && strings.HasPrefix(program, "/usr/share/lighttpd/")
	}
	return false
}

// startsItself reports a program that runs its own again: nginx at an upgrade, sshd starting
// sshd-session.
func startsItself(t *TraceEventPayload, s start) bool {
	if s.file == "" {
		return false
	}
	return s.file == exeFile(t) || s.file == "/proc/self/exe" || s.name == actorName(t) && systemFile(s.file)
}

// systemFile reports a file in a folder of the system's own programs. Of /usr/local that is bin and
// sbin.
func systemFile(file string) bool {
	if local, ok := strings.CutPrefix(file, "/usr/local/"); ok {
		return strings.HasPrefix(local, "bin/") || strings.HasPrefix(local, "sbin/")
	}
	return slices.ContainsFunc([]string{"/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/"},
		func(dir string) bool { return strings.HasPrefix(file, dir) })
}

// loginHelpers are what sshd runs besides itself before a session: the password check, the key
// commands of Google and SSSD, and the certificate handler of Entra ID.
var loginHelpers = map[string]bool{
	"unix_chkpwd": true, "sss_ssh_authorizedkeys": true, "aad_certhandler": true,
	"google_authorized_keys": true, "google_authorized_keys_sk": true, "google_authorized_principals": true,
}

func loginHelper(file string) bool {
	return systemFile(file) && loginHelpers[path.Base(file)]
}

// ipConnect reports a connection to an address. Port 0 only looks up the way to one.
func ipConnect(t *TraceEventPayload) bool {
	return t.EventName == "connect" && (t.AddrFamily == 2 || t.AddrFamily == 10) && t.Port != 0
}

// Where a file makes a program run again or gives a way back in.
var permanentPlaces = []string{
	"/etc/cron", "/var/spool/cron/",
	"/etc/systemd/system/", "/etc/systemd/user/", "/run/systemd/system/", "/run/systemd/user/",
	"/usr/lib/systemd/system/", "/usr/lib/systemd/user/", "/lib/systemd/system/", "/lib/systemd/user/",
	"/usr/local/lib/systemd/system/", "/usr/local/lib/systemd/user/",
	"/etc/ld.so.preload", "/etc/profile.d/", "/root/.ssh/", "/etc/sudoers.d/",
}

func madePermanent(file string) bool {
	return slices.ContainsFunc(permanentPlaces, func(place string) bool { return strings.HasPrefix(file, place) })
}

// writtenPath is the file t writes: one opened for writing, or the new name of a move or a link,
// which the agent reports as a rename. It is "" when t writes none.
func writtenPath(t *TraceEventPayload) string {
	file := ""
	switch t.EventName {
	case "openat":
		// Write access, O_CREAT or O_TRUNC. An open that found no file wrote nothing.
		if t.Flags&(3|64|512) != 0 && !openFoundNoFile(t.RetVal) {
			file = t.Filename
		}
	case "rename":
		file = t.Args
	}
	if !path.IsAbs(file) {
		return ""
	}
	return path.Clean(file)
}

// Question is what an entry of a service's learned list records.
type Question string

const (
	QuestionStart   Question = "start"
	QuestionWrite   Question = "write"
	QuestionConnect Question = "connect"
)

// ListKey names one entry of a service's learned list.
type ListKey struct {
	Service  string
	Question Question
	Target   string
}

// ListEntry is the entry of its service's learned list that t belongs to. Writes are those to files
// of the sensitive classes and to the places of CheckMadePermanent. The list records starts from
// exec_exit, which names the file that runs; an attempt has a key too, for the report of a check.
func ListEntry(t *TraceEventPayload) (ListKey, bool) {
	service, judged := ServiceOf(t)
	if !judged || stopped(t) || t.OutcomeUpdate {
		return ListKey{}, false
	}
	var question Question
	var target string
	if s, ok := startOf(t); ok {
		question, target = QuestionStart, startTarget(t, s)
	} else if ipConnect(t) {
		question, target = QuestionConnect, connectTarget(t)
	} else if file := writtenPath(t); madePermanent(file) || filePathTier(file) >= tierNetconfig {
		question, target = QuestionWrite, equalNumbers(file)
	}
	if target == "" {
		return ListKey{}, false
	}
	return ListKey{service, question, keyText(target, maxTargetBytes)}, true
}

// startTarget is what a start is listed under: one entry for all temporary files and one for all
// files in memory, one for what each container runtime starts from memory, one of its own for a shell with
// no command, the path for a script, the name for a shell, script runner or downloader, "busybox" and the applet, else the path of the program.
func startTarget(t *TraceEventPayload, s start) string {
	switch {
	case s.opener != "":
		return s.opener + " from memory"
	case s.open && !s.returned && t.ran == "" && s.kind&StartMemoryFile == 0:
		return "" // its return tells
	case s.kind&StartTemporaryFile != 0:
		return "temporary file"
	case s.kind&StartMemoryFile != 0:
		return "file in memory"
	case s.kind&StartBareShell != 0:
		return "bare " + s.name
	}
	if s.returned {
		if s.script != "" {
			return equalNumbers(s.script)
		}
		// The kernel sets the process name from the name the program was run by.
		asked := programName(t.Comm)
		switch {
		case shellPrograms[s.name] && shellPrograms[asked]:
			return asked // /bin/sh is dash on one system and bash on another
		case t.AskedPath == "" && isInterpreter(s.name) && asked != "" && !isInterpreter(asked):
			return s.name + " " + equalNumbers(t.Comm) // a script whose path was not sent
		}
	}
	switch {
	case shellPrograms[s.name] || runnerPrograms[s.name] || downloaderPrograms[s.name]:
		return s.name
	case s.applet != "" && s.name != "busybox":
		return "busybox " + s.applet
	case s.file == "":
		return equalNumbers(t.Comm)
	}
	return equalNumbers(s.file)
}

// connectTarget is the address and port of a connection, of a public one the port only. A
// connection a shell opens itself is an entry of its own.
func connectTarget(t *TraceEventPayload) string {
	address := t.Addr
	switch destScope(address) {
	case DestScopeNone:
		return ""
	case DestScopePublic:
		address = ""
	}
	target := net.JoinHostPort(address, strconv.Itoa(t.Port))
	if name := actorName(t); shellPrograms[name] {
		target = name + " " + target
	}
	return target
}

var (
	liveDomain = regexp.MustCompile(`^/etc/letsencrypt/live/[^/]+/`)
	uuid       = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	sedOutput  = regexp.MustCompile(`^sed[0-9A-Za-z]{6}$`)
	digitRun   = regexp.MustCompile(`\d+`)
	alnumRun   = regexp.MustCompile(`[0-9A-Za-z]+`)
)

// equalNumbers replaces what differs from one release, site or run to the next with "*": every
// number, commit id and UUID, the domain of a certificate folder, and the random names of crontab
// and sed -i.
func equalNumbers(file string) string {
	switch dir, name := path.Split(file); {
	case strings.HasPrefix(name, "tmp."):
		file = dir + "tmp.*"
	case sedOutput.MatchString(name):
		file = dir + "sed*"
	}
	file = uuid.ReplaceAllString(liveDomain.ReplaceAllString(file, "/etc/letsencrypt/live/*/"), "*")
	return alnumRun.ReplaceAllStringFunc(file, func(word string) string {
		if len(word) >= 7 && strings.Trim(word, "0123456789abcdef") == "" && strings.ContainsAny(word, "0123456789") {
			return "*"
		}
		return digitRun.ReplaceAllString(word, "*")
	})
}

// keyText is s as part of a key: text that can be stored and shown, of at most most bytes. A longer
// one keeps its start and gets a digest of the whole, so two long names stay two.
func keyText(s string, most int) string {
	s = storableText(s)
	if len(s) <= most {
		return s
	}
	sum := sha256.Sum256([]byte(s))
	mark := "..." + hex.EncodeToString(sum[:8])
	return strings.ToValidUTF8(s[:most-len(mark)], "") + mark
}

// CleanText is s without what a database or a terminal cannot take, cut to most bytes.
func CleanText(s string, most int) string { return keyText(s, most) }

// StartFile is the path a start is about: the script or program in a temporary folder when there is
// one, else the program. It never holds arguments. "" when t starts nothing or names no file.
func StartFile(t *TraceEventPayload) string {
	s, ok := startOf(t)
	if !ok {
		return ""
	}
	files := []string{s.script}
	if s.returned {
		files = append(files, joinDir(t.Cwd, t.AskedPath))
	}
	for _, file := range files {
		if temporary(file) {
			return file
		}
	}
	return s.file
}

// RanFile is the program that ran when its name is another one than that of what attempt asked for, by
// the successful return of the same exec: a link with another name, or the interpreter of a script. ""
// when the names are the same or both are shells, as /bin/sh is dash on one system and bash on another.
func RanFile(attempt, back *TraceEventPayload) string {
	asked, ok := startOf(attempt)
	ran, returned := startOf(back)
	if !ok || !returned || asked.name == ran.name || shellPrograms[asked.name] && shellPrograms[ran.name] {
		return ""
	}
	return exeFile(back)
}

// LearningPeriod is how long a service is watched before something new in it is reported.
const LearningPeriod = 7 * 24 * time.Hour

// EntryState is where an entry of a learned list stands.
type EntryState string

const (
	// EntryLearned: seen while learning, or of a sort that is only recorded.
	EntryLearned EntryState = "learned"
	// EntryPleaseCheck: seen while learning, of a kind the checks look for, and none reported it.
	EntryPleaseCheck EntryState = "please_check"
	// EntryNew: first seen after learning. Reported each time until accepted.
	EntryNew EntryState = "new"
	// EntryAccepted: a person accepted it. Neither the list nor a check reports it.
	EntryAccepted EntryState = "accepted"
)

// Alarms reports whether the list reports an entry in this state.
func (s EntryState) Alarms() bool { return s == EntryNew }

// EntryStateAt is the state of the entry t belongs to when t arrives at now, "" for an event with
// no entry. current is the state the entry has, "" when the list does not hold it: a held entry
// keeps its state, and only a person makes it accepted. watchedSince is when the service was first
// seen, reported whether a check has reported this entry.
func EntryStateAt(current EntryState, t *TraceEventPayload, known ServiceKind, reported bool, watchedSince, now time.Time) EntryState {
	key, ok := ListEntry(t)
	s, _ := startOf(t)
	switch {
	case !ok:
		return ""
	case current != "":
		return current
	case key.Question == QuestionConnect:
		return EntryLearned // connections are recorded, never reported
	case now.Sub(watchedSince) < LearningPeriod:
		if !reported && (s.kind&^StartShell != 0 || s.opener != "" || madePermanent(writtenPath(t))) {
			return EntryPleaseCheck
		}
		return EntryLearned
	case readyEntry(t, key, s, serviceKind(t, known)):
		return EntryLearned
	case t.UnitFresh && key.Question == QuestionStart && harmless(t, s):
		return EntryLearned
	}
	return EntryNew
}

// harmless is a start with nothing the checks look for. A service that is coming up makes many, so
// they are not new. A script runner is harmless with a script of the system. With another script, or
// none that exec_exit names, the runner has to be a file of the system: a confirmed one on a host, by
// its path in a container, where no file is confirmed.
func harmless(t *TraceEventPayload, s start) bool {
	switch {
	case s.opener != "" || s.kind&(StartDownloader|StartTemporaryFile|StartMemoryFile|StartBareShell) != 0:
		return false
	case s.kind&StartScriptRunner == 0:
		return true
	case systemFile(s.script):
		return true
	}
	return s.returned && (t.ExeOnHost || inContainer(t)) && systemFile(s.file)
}

// readyEntry reports an entry every list holds from the start, so that a rarely used one is not new
// later: mail and the one shell for PHP and Apache, mail and the password check for cron and its
// relatives, the password check for sshd. PHP and sshd run by root are entries of their own services: a
// reload has PHP run its file again, and an update brings sshd-session. It accepts nothing: the checks still
// look at what it names. Only a program of the system, and a script of the system, is one of them.
// Mail is also whatever /usr/sbin/sendmail links to.
func readyEntry(t *TraceEventPayload, key ListKey, s start, known ServiceKind) bool {
	if !systemFile(s.file) || path.IsAbs(key.Target) && !systemFile(key.Target) {
		return false
	}
	// Accounts other than root write in /usr/local on some hosts. A service with a view of its own of the
	// file system (PrivateTmp) has no confirmed file, so the other folders do not ask for one.
	own := t.UID == 0 && (t.ExeOnHost || inContainer(t) || !strings.HasPrefix(s.file, "/usr/local/"))
	name := path.Base(key.Target)
	mail := name == "sendmail" || name == "exim" || name == "exim*" || t.AskedPath == "/usr/sbin/sendmail"
	if timerUnits[key.Service] {
		return mail || name == "unix_chkpwd"
	}
	switch key.Service {
	case "ssh.service", "sshd.service", "ssh@*.service", "sshd@*.service":
		return name == "unix_chkpwd" || s.name == "sshd" && own
	}
	return known&ServiceScriptHost != 0 && (mail || key.Target == "sh" || s.name == "php-fpm" && own)
}
