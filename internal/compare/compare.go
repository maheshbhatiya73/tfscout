// Package compare finds the differences between Terraform state and AWS.
// Severity is not decided here; see package rules.
package compare

import (
	"fmt"
	"reflect"
	"sort"
	"strings"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// FieldTags is the Field of a tag finding.
const FieldTags = "tags"

// Drift compares managed resources with AWS. A type that is not in checked
// could not be listed, so nothing is said about it.
func Drift(expected, live []model.Resource, checked map[string]bool) []model.Finding {
	byKey := make(map[model.Key]model.Resource, len(live))
	for _, r := range live {
		byKey[r.Key()] = r
	}
	var out []model.Finding
	for _, want := range expected {
		if !checked[want.Type] {
			continue
		}
		got, ok := byKey[want.Key()]
		if !ok {
			out = append(out, model.Finding{
				Kind: model.KindMissing, Resource: want,
				Message: "in Terraform state but not found in AWS",
			})
			continue
		}
		out = append(out, fields(want, got)...)
	}
	return out
}

func fields(want, got model.Resource) []model.Finding {
	var out []model.Finding
	for _, name := range model.DriftFields(want.Type) {
		exp, ok1 := want.Attributes[name]
		act, ok2 := got.Attributes[name]
		if !ok1 || !ok2 || reflect.DeepEqual(exp, act) {
			continue
		}
		out = append(out, model.Finding{
			Kind: model.KindDrift, Resource: want, Field: name,
			Expected: exp, Actual: act, Message: message(name, exp, act),
		})
	}
	if want.Tags != nil && got.Tags != nil {
		if exp, act, msg := tagDiff(want.Tags, got.Tags); msg != "" {
			out = append(out, model.Finding{
				Kind: model.KindDrift, Resource: want, Field: FieldTags,
				Expected: exp, Actual: act, Message: msg,
			})
		}
	}
	return out
}

func message(name string, exp, act any) string {
	e, ok1 := exp.([]string)
	a, ok2 := act.([]string)
	if !ok1 || !ok2 {
		return fmt.Sprintf("%s changed: %s -> %s", name, show(exp), show(act))
	}
	added, removed := ListDiff(e, a)
	var parts []string
	if len(added) > 0 {
		parts = append(parts, "added "+strings.Join(added, ", "))
	}
	if len(removed) > 0 {
		parts = append(parts, "removed "+strings.Join(removed, ", "))
	}
	return name + " changed: " + strings.Join(parts, "; ")
}

func show(v any) string {
	if s, ok := v.(string); ok && s == "" {
		return "(none)"
	}
	return fmt.Sprint(v)
}

// ListDiff returns the values only in actual, and the values only in expected.
func ListDiff(expected, actual []string) (added, removed []string) {
	return minus(actual, expected), minus(expected, actual)
}

func minus(a, b []string) []string {
	in := make(map[string]bool, len(b))
	for _, s := range b {
		in[s] = true
	}
	var out []string
	for _, s := range a {
		if !in[s] {
			out = append(out, s)
		}
	}
	return out
}

// tagDiff returns only the tags that differ. Tags starting with "aws:" are set
// by AWS itself and are skipped.
func tagDiff(want, got map[string]string) (exp, act map[string]string, msg string) {
	exp, act = map[string]string{}, map[string]string{}
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		if !strings.HasPrefix(k, "aws:") {
			sorted = append(sorted, k)
		}
	}
	sort.Strings(sorted)

	var parts []string
	for _, k := range sorted {
		w, inWant := want[k]
		g, inGot := got[k]
		if inWant == inGot && w == g {
			continue
		}
		if inWant {
			exp[k] = w
		}
		if inGot {
			act[k] = g
		}
		switch {
		case !inWant:
			parts = append(parts, fmt.Sprintf("added %s=%q", k, g))
		case !inGot:
			parts = append(parts, "removed "+k)
		default:
			parts = append(parts, fmt.Sprintf("%s: %q -> %q", k, w, g))
		}
	}
	if len(parts) == 0 {
		return nil, nil, ""
	}
	return exp, act, "tags changed: " + strings.Join(parts, "; ")
}

// Unmanaged returns the live resources that no state file controls.
func Unmanaged(live []model.Resource, managed map[model.Key]bool, includeDefaultGroups bool) []model.Finding {
	// Importing an instance also imports its root volume, so the volume is not
	// a second problem.
	root := map[string]bool{}
	for _, r := range live {
		if id, ok := r.Attributes[model.AttrRootVolume].(string); ok {
			root[id] = true
		}
	}
	var out []model.Finding
	for _, r := range live {
		switch {
		case managed[r.Key()],
			r.Region == "", // Region unknown: already listed as not checked.
			r.Type == model.TypeEBSVolume && root[r.ID],
			r.Attributes[model.AttrDefaultGroup] == true && !includeDefaultGroups:
			continue
		}
		out = append(out, model.Finding{
			Kind: model.KindUnmanaged, Resource: r,
			Message: "exists in AWS but not in the given state",
		})
	}
	return out
}
