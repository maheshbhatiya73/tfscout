package model

import (
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Rule is one security group rule with exactly one peer. Terraform and AWS
// both group several peers into a rule in different ways, so both are split
// into this form before they are compared.
type Rule struct {
	Protocol string // tcp, udp, icmp, icmpv6, all, or a protocol number
	From, To int64
	Peer     string // CIDR, security group ID or prefix list ID
}

const allProtocols = "all"

var protocolNames = map[string]string{
	"-1": allProtocols, "1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6",
}

// NewRule returns a normalised rule.
func NewRule(protocol string, from, to int64, peer string) Rule {
	protocol = strings.ToLower(protocol)
	if name, ok := protocolNames[protocol]; ok {
		protocol = name
	}
	switch protocol {
	case "tcp", "udp", "icmp", "icmpv6":
	default:
		// AWS ignores ports for every other protocol, and the two sides
		// disagree on whether to store 0, -1 or nothing.
		from, to = 0, 0
	}
	return Rule{Protocol: protocol, From: from, To: to, Peer: normalisePeer(peer)}
}

func normalisePeer(peer string) string {
	if p, err := netip.ParsePrefix(peer); err == nil {
		return p.Masked().String()
	}
	// A group in another account can be written as "123456789012/sg-abc".
	if i := strings.LastIndex(peer, "/sg-"); i >= 0 {
		return peer[i+1:]
	}
	return peer
}

// String formats the rule, for example "tcp/22 0.0.0.0/0". The direction is
// not included, because the field name already gives it.
func (r Rule) String() string {
	switch {
	case r.Protocol == "tcp" || r.Protocol == "udp":
		if r.From == r.To {
			return fmt.Sprintf("%s/%d %s", r.Protocol, r.From, r.Peer)
		}
		return fmt.Sprintf("%s/%d-%d %s", r.Protocol, r.From, r.To, r.Peer)
	case strings.HasPrefix(r.Protocol, "icmp") && (r.From != -1 || r.To != -1):
		return fmt.Sprintf("%s/type=%d,code=%d %s", r.Protocol, r.From, r.To, r.Peer)
	}
	return r.Protocol + " " + r.Peer
}

// ParseRule reads the format written by String.
func ParseRule(s string) (Rule, bool) {
	head, peer, ok := strings.Cut(s, " ")
	if !ok {
		return Rule{}, false
	}
	proto, ports, hasPorts := strings.Cut(head, "/")
	r := Rule{Protocol: proto, Peer: peer}
	if strings.HasPrefix(proto, "icmp") {
		r.From, r.To = -1, -1
		if hasPorts {
			if _, err := fmt.Sscanf(ports, "type=%d,code=%d", &r.From, &r.To); err != nil {
				return Rule{}, false
			}
		}
		return r, true
	}
	if !hasPorts {
		return r, true
	}
	lo, hi, isRange := strings.Cut(ports, "-")
	if !isRange {
		hi = lo
	}
	var err1, err2 error
	r.From, err1 = strconv.ParseInt(lo, 10, 64)
	r.To, err2 = strconv.ParseInt(hi, 10, 64)
	return r, err1 == nil && err2 == nil
}

// World reports whether the peer is the whole internet.
func (r Rule) World() bool { return r.Peer == "0.0.0.0/0" || r.Peer == "::/0" }

// CoversTCP reports whether the rule allows the TCP port.
func (r Rule) CoversTCP(port int64) bool {
	return r.Protocol == allProtocols || r.Protocol == "tcp" && r.From <= port && port <= r.To
}

// RuleStrings returns sorted, de-duplicated rules as comparable strings.
func RuleStrings(rules []Rule) []string {
	out := make([]string, len(rules))
	for i, r := range rules {
		out[i] = r.String()
	}
	return SortedSet(out)
}

// SortedSet returns a sorted copy without empty or repeated values. It never
// returns nil, because nil would read as "unknown".
func SortedSet(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
