// Package model holds the types shared by every stage of a scan.
package model

import (
	"fmt"
	"sort"
	"strings"
)

// Terraform resource types supported by tfscout.
const (
	TypeInstance      = "aws_instance"
	TypeSecurityGroup = "aws_security_group"
	TypeS3Bucket      = "aws_s3_bucket"
	TypeEBSVolume     = "aws_ebs_volume"
	TypeEIP           = "aws_eip"
	TypeLB            = "aws_lb"
)

// Attribute names. The first block is compared for drift; the second block is
// only used by the unmanaged and waste rules.
const (
	AttrInstanceType   = "instance_type"
	AttrSecurityGroups = "security_groups"
	AttrIngress        = "ingress"
	AttrEgress         = "egress"
	AttrPublicAccess   = "public_access_block"
	AttrVersioning     = "versioning"
	AttrEncryption     = "encryption"
	AttrSize           = "size"
	AttrVolumeType     = "type"
	AttrEncrypted      = "encrypted"
	AttrInstance       = "instance"
	AttrScheme         = "scheme"

	AttrInstanceState     = "instance_state"
	AttrRootVolume        = "root_volume_id"
	AttrDefaultGroup      = "default_group"
	AttrAttached          = "attached"
	AttrAssociated        = "associated"
	AttrRegisteredTargets = "registered_targets"
)

var driftFields = map[string][]string{
	TypeInstance:      {AttrInstanceType, AttrSecurityGroups},
	TypeSecurityGroup: {AttrIngress, AttrEgress},
	TypeS3Bucket:      {AttrPublicAccess, AttrVersioning, AttrEncryption},
	TypeEBSVolume:     {AttrSize, AttrVolumeType, AttrEncrypted},
	TypeEIP:           {AttrInstance},
	TypeLB:            {AttrScheme, AttrSecurityGroups},
}

// DriftFields returns the attributes compared for a type. Tags are compared
// separately for every type.
func DriftFields(resourceType string) []string { return driftFields[resourceType] }

// Types returns every supported Terraform type in a stable order.
func Types() []string {
	out := make([]string, 0, len(driftFields))
	for t := range driftFields {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// Supported reports whether tfscout can scan the type.
func Supported(resourceType string) bool {
	_, ok := driftFields[resourceType]
	return ok
}

// Resource is one resource, from either Terraform state or AWS.
//
// Attribute values are only string, bool, int64 or a sorted []string, so both
// sides can be compared directly. An attribute that is absent is unknown and
// is never compared. The same is true of nil Tags; an empty map means the
// resource is known to have no tags.
type Resource struct {
	Type       string            `json:"type"`
	ID         string            `json:"id"`
	Address    string            `json:"address,omitempty"` // empty if from AWS
	Region     string            `json:"region,omitempty"`
	Tags       map[string]string `json:"tags,omitempty"`
	Attributes map[string]any    `json:"attributes,omitempty"`
}

// Key identifies a resource across state and AWS.
type Key struct{ Type, ID string }

// Key returns the resource's identity.
func (r Resource) Key() Key { return Key{r.Type, r.ID} }

// Name returns the Terraform address if known, otherwise the type and ID.
func (r Resource) Name() string {
	if r.Address != "" {
		return r.Address
	}
	return r.Type + "/" + r.ID
}

// Finding kinds.
const (
	KindDrift     = "drift"
	KindMissing   = "missing"
	KindUnmanaged = "unmanaged"
	KindWaste     = "waste"
)

// Severity of a finding.
type Severity string

// Severities, from least to most serious.
const (
	Low    Severity = "low"
	Medium Severity = "medium"
	High   Severity = "high"
)

func (s Severity) rank() int {
	switch s {
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	}
	return 0
}

// AtLeast reports whether s is as serious as other, or more.
func (s Severity) AtLeast(other Severity) bool { return s.rank() >= other.rank() }

// ParseSeverity validates a severity given by the user.
func ParseSeverity(s string) (Severity, error) {
	sev := Severity(strings.ToLower(s))
	if sev.rank() == 0 {
		return "", fmt.Errorf("invalid severity %q: use low, medium or high", s)
	}
	return sev, nil
}

// Finding is one problem reported to the user.
type Finding struct {
	Kind     string   `json:"kind"`
	Severity Severity `json:"severity"`
	Resource Resource `json:"resource"`
	Field    string   `json:"field,omitempty"`
	Expected any      `json:"expected,omitempty"`
	Actual   any      `json:"actual,omitempty"`
	Message  string   `json:"message"`
}

// SortFindings orders findings by severity (highest first), then by resource.
func SortFindings(f []Finding) {
	sort.SliceStable(f, func(i, j int) bool {
		a, b := f[i], f[j]
		if a.Severity != b.Severity {
			return a.Severity.rank() > b.Severity.rank()
		}
		if a.Resource.Type != b.Resource.Type {
			return a.Resource.Type < b.Resource.Type
		}
		if a.Resource.ID != b.Resource.ID {
			return a.Resource.ID < b.Resource.ID
		}
		return a.Field < b.Field
	})
}

// NotChecked records something tfscout could not read. A scan with any
// NotChecked entry is incomplete.
type NotChecked struct {
	Type    string `json:"type"`
	ID      string `json:"id,omitempty"`    // empty if the whole type failed
	Field   string `json:"field,omitempty"` // empty if the whole resource failed
	Message string `json:"message"`
}
