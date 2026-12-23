package hostpolicy

import (
	"slices"
	"strconv"
)

// PortPolicyFeatureOtherProtocols is the firewall feature (host_info.firewall_features) of a host
// agent that applies the other_protocols settings and port rules with port 0. An older agent
// refuses the whole desired state on such a rule.
const PortPolicyFeatureOtherProtocols = "other_protocols"

// What a default deny does with protocols other than TCP and UDP. Absent means allow.
const (
	OtherProtocolsAllow     = "allow"
	OtherProtocolsEssential = "essential"
	OtherProtocolsDeny      = "deny"
)

var ruleProtocolNumbers = map[string]uint8{
	"icmp": 1, "igmp": 2, "ipip": 4, "gre": 47, "esp": 50, "ah": 51,
	"icmpv6": 58, "vrrp": 112, "sctp": 132, "udplite": 136,
}

// RuleProtocolNumber reads the proto of a port rule with port 0: one of the names, or a decimal
// number from 1 to 255 other than TCP and UDP.
func RuleProtocolNumber(proto string) (uint8, bool) {
	if n, ok := ruleProtocolNumbers[proto]; ok {
		return n, true
	}
	n, err := strconv.ParseUint(proto, 10, 8)
	if err != nil || n == 0 || uint8(n) == ProtoTCP || uint8(n) == ProtoUDP {
		return 0, false
	}
	return uint8(n), true
}

// RuleProtocolName is how a rule spells protocol n: its name, else the number.
func RuleProtocolName(n uint8) string {
	for name, number := range ruleProtocolNumbers {
		if number == n {
			return name
		}
	}
	return strconv.Itoa(int(n))
}

// ValidOtherProtocols reports whether v is a value of the other_protocols settings.
func ValidOtherProtocols(v string) bool {
	switch v {
	case "", OtherProtocolsAllow, OtherProtocolsEssential, OtherProtocolsDeny:
		return true
	}
	return false
}

func restrictsOtherProtocols(v string) bool {
	return v == OtherProtocolsEssential || v == OtherProtocolsDeny
}

// NeedsOtherProtocols reports whether the policy holds something that only an agent with
// PortPolicyFeatureOtherProtocols applies.
func NeedsOtherProtocols(cfg *PortPolicyConfigAPI, rules []PortPolicyAPI) bool {
	if cfg != nil && (restrictsOtherProtocols(cfg.OtherProtocolsIngress) || restrictsOtherProtocols(cfg.OtherProtocolsEgress)) {
		return true
	}
	return slices.ContainsFunc(rules, func(p PortPolicyAPI) bool { return p.Port == 0 })
}

// otherProtocolWarnings names what a restrictive mode takes away under a default deny. The guard
// cannot see tunnels, so it mentions them until a tunnel protocol has an allow rule.
func (in FirewallSafetyInput) otherProtocolWarnings(rules map[portRuleKey]PortPolicyAPI) []FirewallWarning {
	cfg := in.PortPolicyConfig
	if cfg == nil {
		return nil
	}
	var tunnel, ping4, ping6 bool
	check := func(deny bool, mode string, dir uint8) {
		if !deny || !restrictsOtherProtocols(mode) {
			return
		}
		allowed := func(name string) bool { return alwaysAllowed(rules, 0, ruleProtocolNumbers[name], dir) }
		tunnel = tunnel || !(allowed("esp") || allowed("gre") || allowed("ipip"))
		ping4 = ping4 || mode == OtherProtocolsDeny && !allowed("icmp")
		ping6 = ping6 || mode == OtherProtocolsDeny && !allowed("icmpv6")
	}
	check(in.ingressDeny(), cfg.OtherProtocolsIngress, dirIngress)
	check(in.egressDeny(), cfg.OtherProtocolsEgress, dirEgress)

	var out []FirewallWarning
	if tunnel {
		out = append(out, FirewallWarning{
			Code: WarnOtherProtocolsTunnel,
			Message: "If you manage this host through an IPsec, GRE or IPIP tunnel that ends on it, " +
				"first add an allow rule for the tunnel protocol (esp, gre or ipip): the default deny drops it.",
		})
	}
	if ping4 || ping6 {
		family, add := "", "icmp (icmpv6 for IPv6)"
		switch {
		case !ping6:
			family, add = " over IPv4", "icmp"
		case !ping4:
			family, add = " over IPv6", "icmpv6"
		}
		out = append(out, FirewallWarning{
			Code: WarnOtherProtocolsPing,
			Message: "\"deny\" stops ping" + family + ", so monitoring that pings this host" + family + " fails. " +
				"Add an allow rule for " + add + ", or choose essential.",
		})
	}
	return out
}
