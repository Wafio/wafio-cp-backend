package repository

import (
	"github.com/wafio/wafio-cp-backend/internal/domain"
	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// behaviourRules turn on the checks of what a service does (migration 000147). The control plane runs
// them after the detection rules; the agent does not get them. They are listed before every other rule.
func behaviourRules(projectID string) []domain.DetectionRule {
	high := 3
	rule := func(priority int, check, name, description string) domain.DetectionRule {
		return domain.DetectionRule{
			ProjectID:        projectID,
			Name:             name,
			Description:      description + " Opens an incident; nothing is stopped.",
			BuiltIn:          true,
			Enabled:          true,
			Action:           domain.RuleActionEscalate,
			SeverityOverride: &high,
			Conditions:       []domain.RuleCondition{{Field: tracefilter.BehaviourField, Op: "eq", Value: check}},
			Priority:         priority,
			Tags:             []string{"behaviour"},
		}
	}
	return []domain.DetectionRule{
		rule(-5, tracefilter.CheckLoginService, "Login service starts a program",
			"sshd, as root and outside a login session, starts a program other than itself, the password check or a key command."),
		rule(-4, tracefilter.CheckServerStart, "Web server or database starts a program",
			"A web server, database, cache or name server starts a program other than its own."),
		rule(-3, tracefilter.CheckScriptHost, "PHP, Apache, PostgreSQL or mail starts a tool",
			"A service that runs PHP, Apache, PostgreSQL or a mail server starts, as a user other than root, a downloader, a script runner, a program from a temporary folder or in memory, or a shell other than one /bin/sh -c; or one of its shells opens a connection."),
		rule(-2, tracefilter.CheckTemporaryStart, "Service starts a temporary file or a bare shell",
			"A service starts a file from /tmp, /var/tmp or /dev/shm, a program held in memory, or a shell without a command, which takes its commands from a pipe, a socket or a keyboard."),
		rule(-1, tracefilter.CheckMadePermanent, "Server or PHP service makes a file that runs again",
			"A service with a web server, database, PHP or mail server writes, moves or links a file into cron, a systemd unit folder, ld.so.preload, profile.d, the SSH folder of root or sudoers.d."),
	}
}
