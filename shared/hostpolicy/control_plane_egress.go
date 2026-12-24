package hostpolicy

// PortPolicyFeatureControlPlaneEgress is the firewall feature (host_info.firewall_features) of a
// host agent that applies control_plane_egress. An older agent ignores the field.
const PortPolicyFeatureControlPlaneEgress = "control_plane_egress"

// Who may open connections to the control plane's address and port past the egress policy.
// Absent means any_process.
const (
	ControlPlaneEgressAnyProcess = "any_process"
	ControlPlaneEgressAgentsOnly = "agents_only"
)

// ValidControlPlaneEgress reports whether v is a value of control_plane_egress.
func ValidControlPlaneEgress(v string) bool {
	switch v {
	case "", ControlPlaneEgressAnyProcess, ControlPlaneEgressAgentsOnly:
		return true
	}
	return false
}
