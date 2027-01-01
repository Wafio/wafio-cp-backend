package domain

import (
	"context"
	"errors"
	"time"

	"github.com/wafio/wafio-cp-backend/shared/tracefilter"
)

// What a behaviour incident reports (host_incidents.behaviour; empty for any other incident).
const (
	BehaviourOne      = "one"      // one thing a service did
	BehaviourGroup    = "group"    // the new harmless things of a service within a short time
	BehaviourOverflow = "overflow" // the further things of a service with many open incidents or a full list
)

// BehaviourAccepted is the state the API shows for an entry that a person accepted.
const BehaviourAccepted = string(tracefilter.EntryAccepted)

// BehaviourQuery names what one trace batch asks of the lists of its host.
type BehaviourQuery struct {
	ProjectID, HostID, AgentID string
	Services                   []string
	Keys                       []tracefilter.ListKey
}

// BehaviourState is what the lists hold of a BehaviourQuery. The decision changes it, and the store writes
// what is marked Changed.
type BehaviourState struct {
	Alerts bool // the project reports behaviour
	// The entries of the host: of starts and writes, and of connections, which are counted apart.
	HostEntries     int
	HostConnections int
	Services        map[string]*BehaviourService
	Entries         map[tracefilter.ListKey]*BehaviourEntry
	Accepted        map[tracefilter.ListKey]bool // for this host or for every host of the project
	Groups          map[string]*BehaviourOpenGroup
}

// BehaviourService is what a host keeps of one service.
type BehaviourService struct {
	Kind         tracefilter.ServiceKind
	WatchedSince time.Time
	Unlisted     bool // started too much while it was learned to have a list
	// LastFreshAt is the newest start of the service. GraceBegan and GracedAt are the first and the newest
	// of the last starts that learned its new harmless programs. All by the agent's time.
	LastFreshAt time.Time
	GraceBegan  time.Time
	GracedAt    time.Time
	SeenAt      time.Time // to the day; a nearly full host forgets a service not seen for long
	Entries     int
	Connections int
	Changed     bool
}

// BehaviourEntry is one thing in the list of a service.
type BehaviourEntry struct {
	State    tracefilter.EntryState
	LastSeen time.Time
	Reported bool   // set by the decision
	Incident string // the unresolved incident of this agent that reports it
	Changed  bool
}

// BehaviourOpenGroup is a group incident of a service that is young enough to take more.
type BehaviourOpenGroup struct {
	Incident string
	Targets  []string
}

// BehaviourReport is one incident to open or to add to.
type BehaviourReport struct {
	Incident          string // to add to; empty, or resolved meanwhile: a new one
	Repeat            bool   // of an entry the incident reports already, which keeps its text
	Kind              string
	Service           string
	Technique, Tactic string
	Target            string // of its first entry
	Text              string // the sample of the incident
	Count             int64
	Entries           []tracefilter.ListKey
}

// BehaviourStore keeps the lists of what services do and writes their incidents.
type BehaviourStore interface {
	// Behaviour reads what q asks for under a lock of the host, lets decide change it, and stores the
	// changes and the reports decide returns.
	Behaviour(ctx context.Context, q BehaviourQuery, decide func(*BehaviourState) []*BehaviourReport) error
}

// BehaviourRef is an entry an incident reports.
type BehaviourRef struct {
	ID       string `json:"id"`
	Question string `json:"question"`
	Target   string `json:"target"`
	Accepted bool   `json:"accepted"`
}

// BehaviourEntryRow is an entry as the API shows it. State is accepted while an accept covers it.
type BehaviourEntryRow struct {
	ID          string           `json:"id"`
	HostID      string           `json:"host_id"`
	Service     string           `json:"service"`
	Question    string           `json:"question"`
	Target      string           `json:"target"`
	State       string           `json:"state"`
	FirstSeenAt time.Time        `json:"first_seen_at"`
	LastSeenAt  time.Time        `json:"last_seen_at"`
	ReportedAt  *time.Time       `json:"reported_at,omitempty"`
	Accept      *BehaviourAccept `json:"accept,omitempty"`
}

// BehaviourAccept is a person's "accept as normal". Without a host it holds for every host of the project.
type BehaviourAccept struct {
	ID         string    `json:"id"`
	HostID     *string   `json:"host_id"`
	Service    string    `json:"service"`
	Question   string    `json:"question"`
	Target     string    `json:"target"`
	AcceptedBy *string   `json:"accepted_by"`
	AcceptedAt time.Time `json:"accepted_at"`
}

// BehaviourUnlisted is a service that has no learned list.
type BehaviourUnlisted struct {
	HostID  string `json:"host_id"`
	Service string `json:"service"`
}

// BehaviourPage is the list of what services do, with the switch of the project. PleaseCheck and
// WouldReport count entries no accept covers, over the same host.
type BehaviourPage struct {
	Alerts         bool                `json:"alerts"`
	PleaseCheck    int                 `json:"please_check"`
	WouldReport    int                 `json:"would_report"`
	Unlisted       []BehaviourUnlisted `json:"unlisted"`
	Data           []BehaviourEntryRow `json:"data"`
	Total          int                 `json:"total"`
	ProjectAccepts []BehaviourAccept   `json:"project_accepts"`
}

// BehaviourFilter narrows the list.
type BehaviourFilter struct {
	HostID, State, IncidentID string
	Limit, Offset             int
}

// ErrBehaviourRefused marks a failure that the same batch would meet every time: a value the database refuses.
var ErrBehaviourRefused = errors.New("behaviour values refused by the database")
