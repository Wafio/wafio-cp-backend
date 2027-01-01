package tracefilter

import (
	"strconv"
	"time"
)

// TraceEventPayload is one Runtime Security trace event as the host agent
// sends it; classification and detection rules adjust it before storage.
type TraceEventPayload struct {
	EventID         string `json:"event_id,omitempty"`
	OutcomeUpdate   bool   `json:"outcome_update,omitempty"`
	Timestamp       string `json:"timestamp"`
	PID             int    `json:"pid"`
	TID             int    `json:"tid"`
	PPID            int    `json:"ppid"`
	UID             int    `json:"uid"`
	GID             int    `json:"gid"`
	EventType       int    `json:"event_type"`
	EventName       string `json:"event_name"`
	Category        string `json:"category"`
	Severity        int    `json:"severity"`
	SeverityName    string `json:"severity_name"`
	Comm            string `json:"comm"`
	Filename        string `json:"filename"`
	Args            string `json:"args"`
	Flags           int64  `json:"flags"`
	RetVal          int    `json:"ret_val"`
	Detail          int64  `json:"detail"`
	Port            int    `json:"port"`
	AddrFamily      int    `json:"addr_family"`
	Addr            string `json:"addr"`
	Description     string `json:"description"`
	Action          int    `json:"action"`
	ActionName      string `json:"action_name"`
	SignalOutcome   string `json:"signal_outcome,omitempty"`
	SignalError     *int32 `json:"signal_error,omitempty"`
	ActivityOutcome string `json:"activity_outcome,omitempty"`
	ProcessStartNS  string `json:"process_start_ns,omitempty"`
	PolicyID        int    `json:"policy_id"`

	// Process lineage (Phase 1)
	ParentComm      string `json:"parent_comm"`
	GrandparentComm string `json:"grandparent_comm"`

	// ExeVerified: the kernel saw the process in the agent-verified protected
	// set when it produced the event. Absent (false) from agents and
	// trace objects that predate it. Used by rule evaluation only; not stored.
	ExeVerified bool `json:"exe_verified,omitempty"`
	// ExePath: the program the process runs, as /proc/<pid>/exe names it. A
	// process in a mount namespace of its own can have any path there. Empty
	// when it was not read and from agents that predate the field.
	ExePath string `json:"exe_path,omitempty"`
	// ExeOnHost: that program is the file at ExePath on the host, runs in the
	// host's own mount namespace, and only root can change the file or a folder
	// on the way. Rules on exe_path match only such events.
	ExeOnHost bool `json:"exe_on_host,omitempty"`
	// PathUnresolved: Filename is relative and its directory could not be
	// read. No column: normalizeTracePaths marks the stored
	// description with [path-unresolved].
	PathUnresolved bool `json:"path_unresolved,omitempty"`
	// Unit: the systemd unit of the cgroup the process runs in, or "container" when that cgroup is
	// below no unit of the host and the container's image is known. Empty from agents that do not
	// send it, on hosts without systemd outside such containers, and when the agent could not read
	// it; ServiceOf does not judge such an event. A login is session-<number>.scope, which the agent
	// sends only for the cgroup /user.slice/user-<number>.slice/session-<number>.scope.
	Unit string `json:"unit,omitempty"`
	// UnitFresh: less than a minute before the event the agent first saw this cgroup, or systemd
	// started the process or its parent as a command in it.
	UnitFresh bool `json:"unit_fresh,omitempty"`
	// AskedPath: on exec_exit, the absolute path the exec named. For a script or a link it is not
	// the file that runs (ExePath).
	AskedPath string `json:"asked_path,omitempty"`
	// FirstSeen: the agent has not sent this entry of the learned list lately, so the forwarding
	// filter lets the event through. It does not make ingest store it.
	FirstSeen bool `json:"first_seen,omitempty"`
	// Cwd: the folder a relative Filename starts from. Read for the kind of a start only: rules see
	// Filename as sent, and this is not stored.
	Cwd string `json:"cwd,omitempty"`

	// corrTechnique/corrTactic: MITRE attribution of a correlation chain
	// this event completed (ingest only; drives incident grouping).
	corrTechnique string
	corrTactic    string

	// ran is the file an exec of an open descriptor ran, which only its return tells (NameOpenFile).
	ran string
	// opener is the runtime that a return is of (NameOpener).
	opener string

	// Container context (Phase 3: optional, enriched by host agent)
	ContainerID    string `json:"container_id,omitempty"`
	ContainerImage string `json:"container_image,omitempty"`
	ContainerName  string `json:"container_name,omitempty"`
	IsContainer    bool   `json:"is_container,omitempty"`
	IsPrivileged   bool   `json:"is_privileged,omitempty"`
	K8sPod         string `json:"k8s_pod,omitempty"`
	K8sNamespace   string `json:"k8s_namespace,omitempty"`
	CgroupID       uint64 `json:"cgroup_id,omitempty"`
}

// SetCorrelation records the MITRE attribution of a correlation chain this
// event completed. The fields stay unexported so a payload decoded from a
// host agent's JSON can never carry them.
func (t *TraceEventPayload) SetCorrelation(technique, tactic string) {
	t.corrTechnique, t.corrTactic = technique, tactic
}

// Correlation returns what SetCorrelation recorded.
func (t *TraceEventPayload) Correlation() (technique, tactic string) {
	return t.corrTechnique, t.corrTactic
}

// ToCorrelationEvent projects the ingest payload onto the temporal
// correlation engine's minimal event view.
func ToCorrelationEvent(t *TraceEventPayload, ts time.Time) CorrelationEvent {
	var startNS uint64
	if t.ProcessStartNS != "" {
		startNS, _ = strconv.ParseUint(t.ProcessStartNS, 10, 64)
	}
	return CorrelationEvent{
		EventName:      t.EventName,
		Category:       t.Category,
		Comm:           t.Comm,
		ParentComm:     t.ParentComm,
		Filename:       t.Filename,
		Addr:           t.Addr,
		ExeVerified:    t.ExeVerified,
		Severity:       uint32(t.Severity),
		PID:            uint32(t.PID),
		ProcessStartNS: startNS,
		CgroupID:       t.CgroupID,
		Timestamp:      ts,
	}
}
