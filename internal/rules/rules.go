// Package rules decides how serious a finding is, and what counts as waste.
package rules

import (
	"fmt"

	"github.com/maheshbhatiya73/tfscout/internal/compare"
	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// sensitivePorts are remote login and data store ports that should never be
// open to the whole internet.
var sensitivePorts = []struct {
	port int64
	name string
}{
	{22, "SSH"}, {3389, "RDP"}, {1433, "SQL Server"}, {3306, "MySQL"},
	{5432, "PostgreSQL"}, {6379, "Redis"}, {9200, "Elasticsearch"},
	{11211, "Memcached"}, {27017, "MongoDB"},
}

// Rate sets the severity of every finding, and adds the reason to the message
// of those that expose something to the internet.
func Rate(findings []model.Finding) {
	for i := range findings {
		f := &findings[i]
		switch f.Kind {
		case model.KindDrift:
			f.Severity = drift(f)
		case model.KindMissing:
			f.Severity = model.Medium
		case model.KindUnmanaged:
			f.Severity = unmanaged(f)
		case model.KindWaste:
			f.Severity = model.Low
		}
	}
}

func drift(f *model.Finding) model.Severity {
	exp, _ := f.Expected.([]string)
	act, _ := f.Actual.([]string)
	added, removed := compare.ListDiff(exp, act)
	switch f.Field {
	case compare.FieldTags:
		return model.Low
	case model.AttrIngress:
		if reason := exposed(added); reason != "" {
			f.Message += " (" + reason + ")"
			return model.High
		}
	case model.AttrPublicAccess:
		if len(removed) > 0 {
			return model.High
		}
	}
	return model.Medium
}

func unmanaged(f *model.Finding) model.Severity {
	if rules, ok := f.Resource.Attributes[model.AttrIngress].([]string); ok {
		if reason := exposed(rules); reason != "" {
			f.Message += " (" + reason + ")"
			return model.High
		}
	}
	if on, ok := f.Resource.Attributes[model.AttrPublicAccess].([]string); ok && len(on) < model.PublicAccessSettings {
		f.Message += " (public access is not fully blocked)"
		return model.High
	}
	return model.Medium
}

// exposed explains the first rule that opens a sensitive port to everyone.
func exposed(ruleStrings []string) string {
	for _, s := range ruleStrings {
		r, ok := model.ParseRule(s)
		if !ok || !r.World() {
			continue
		}
		if r.Protocol == "all" {
			return "all traffic open to " + r.Peer
		}
		for _, p := range sensitivePorts {
			if r.CoversTCP(p.port) {
				return fmt.Sprintf("%s open to %s", p.name, r.Peer)
			}
		}
	}
	return ""
}

// Waste returns resources that exist but are not used.
func Waste(live []model.Resource) []model.Finding {
	var out []model.Finding
	for _, r := range live {
		msg := ""
		switch r.Type {
		case model.TypeInstance:
			if r.Attributes[model.AttrInstanceState] == "stopped" {
				msg = "instance is stopped; its volumes still exist"
			}
		case model.TypeEBSVolume:
			if r.Attributes[model.AttrAttached] == false {
				msg = fmt.Sprintf("volume is not attached (%d GiB)", r.Attributes[model.AttrSize])
			}
		case model.TypeEIP:
			if r.Attributes[model.AttrAssociated] == false {
				msg = "address is not associated"
			}
		case model.TypeLB:
			if r.Attributes[model.AttrRegisteredTargets] == int64(0) {
				msg = "load balancer has no registered targets"
			}
		}
		if msg != "" {
			out = append(out, model.Finding{Kind: model.KindWaste, Resource: r, Message: msg})
		}
	}
	return out
}
