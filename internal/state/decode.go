package state

import (
	"encoding/json"
	"errors"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// builder collects resources first and settings second, because Terraform can
// store one AWS object across several resources, modules and files.
type builder struct {
	resources []model.Resource
	managed   map[model.Key]bool

	ingress, egress map[string][]model.Rule // by security group ID
	bucketSettings  map[string]map[string]any
	eipInstance     map[string]string   // allocation ID -> instance ID
	eniGroups       map[string][]string // network interface ID -> groups
	instanceENI     map[string]string   // instance ID -> primary interface
}

func newBuilder() *builder {
	return &builder{
		managed:        map[model.Key]bool{},
		ingress:        map[string][]model.Rule{},
		egress:         map[string][]model.Rule{},
		bucketSettings: map[string]map[string]any{},
		eipInstance:    map[string]string{},
		eniGroups:      map[string][]string{},
		instanceENI:    map[string]string{},
	}
}

var decoders = map[string]func(*builder, resource) error{
	"aws_instance":               (*builder).instance,
	"aws_spot_instance_request":  (*builder).spotInstance,
	"aws_security_group":         (*builder).securityGroup,
	"aws_default_security_group": (*builder).securityGroup,
	"aws_security_group_rule":    (*builder).securityGroupRule,
	"aws_vpc_security_group_ingress_rule": func(b *builder, r resource) error {
		return b.vpcRule(r, b.ingress)
	},
	"aws_vpc_security_group_egress_rule": func(b *builder, r resource) error {
		return b.vpcRule(r, b.egress)
	},
	"aws_network_interface_sg_attachment":                (*builder).sgAttachment,
	"aws_s3_bucket":                                      (*builder).bucket,
	"aws_s3_bucket_public_access_block":                  (*builder).bucketPublicAccess,
	"aws_s3_bucket_versioning":                           (*builder).bucketVersioning,
	"aws_s3_bucket_server_side_encryption_configuration": (*builder).bucketEncryption,
	"aws_ebs_volume":                                     (*builder).volume,
	"aws_eip":                                            (*builder).eip,
	"aws_eip_association":                                (*builder).eipAssociation,
	"aws_lb":                                             (*builder).loadBalancer,
	"aws_alb":                                            (*builder).loadBalancer, // Alias of aws_lb.
}

func (b *builder) manage(resourceType, id string) {
	if id != "" {
		b.managed[model.Key{Type: resourceType, ID: id}] = true
	}
}

func (b *builder) add(r model.Resource) error {
	if r.ID == "" {
		return errors.New("resource has no id")
	}
	if b.managed[r.Key()] && b.has(r.Key()) {
		return nil // The same resource in two state files.
	}
	b.managed[r.Key()] = true
	b.resources = append(b.resources, r)
	return nil
}

func (b *builder) has(k model.Key) bool {
	for i := range b.resources {
		if b.resources[i].Key() == k {
			return true
		}
	}
	return false
}

// build joins the separate settings to their resources.
func (b *builder) build() *State {
	for i := range b.resources {
		r := &b.resources[i]
		switch r.Type {
		case model.TypeSecurityGroup:
			joinRules(r, model.AttrIngress, b.ingress[r.ID])
			joinRules(r, model.AttrEgress, b.egress[r.ID])
		case model.TypeS3Bucket:
			for k, v := range b.bucketSettings[r.ID] {
				r.Attributes[k] = v
			}
		case model.TypeEIP:
			// The association is newer than the copy stored in aws_eip.
			if inst, ok := b.eipInstance[r.ID]; ok {
				r.Attributes[model.AttrInstance] = inst
			}
		case model.TypeInstance:
			extra := b.eniGroups[b.instanceENI[r.ID]]
			if groups, ok := r.Attributes[model.AttrSecurityGroups].([]string); ok && len(extra) > 0 {
				r.Attributes[model.AttrSecurityGroups] = model.SortedSet(append(groups, extra...))
			}
		}
	}
	return &State{Resources: b.resources, Managed: b.managed}
}

func joinRules(r *model.Resource, field string, separate []model.Rule) {
	inline, known := r.Attributes[field].([]string)
	if !known && len(separate) == 0 {
		return
	}
	r.Attributes[field] = model.SortedSet(append(inline, model.RuleStrings(separate)...))
}

type blockDevice struct {
	VolumeID string `json:"volume_id"`
}

func (b *builder) instance(r resource) error {
	var v struct {
		common
		InstanceType   string        `json:"instance_type"`
		SecurityGroups []string      `json:"vpc_security_group_ids"`
		PrimaryENI     string        `json:"primary_network_interface_id"`
		Root           []blockDevice `json:"root_block_device"`
		EBS            []blockDevice `json:"ebs_block_device"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeInstance, r.Address)
	if v.InstanceType != "" {
		res.Attributes[model.AttrInstanceType] = v.InstanceType
	}
	if v.SecurityGroups != nil {
		res.Attributes[model.AttrSecurityGroups] = model.SortedSet(v.SecurityGroups)
	}
	if v.PrimaryENI != "" {
		b.instanceENI[v.ID] = v.PrimaryENI
	}
	for _, d := range append(v.Root, v.EBS...) {
		b.manage(model.TypeEBSVolume, d.VolumeID)
	}
	return b.add(res)
}

func (b *builder) spotInstance(r resource) error {
	var v struct {
		InstanceID string        `json:"spot_instance_id"`
		Root       []blockDevice `json:"root_block_device"`
		EBS        []blockDevice `json:"ebs_block_device"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	b.manage(model.TypeInstance, v.InstanceID)
	for _, d := range append(v.Root, v.EBS...) {
		b.manage(model.TypeEBSVolume, d.VolumeID)
	}
	return nil
}

type inlineRule struct {
	Protocol    string   `json:"protocol"`
	From        int64    `json:"from_port"`
	To          int64    `json:"to_port"`
	CIDRs       []string `json:"cidr_blocks"`
	IPv6CIDRs   []string `json:"ipv6_cidr_blocks"`
	PrefixLists []string `json:"prefix_list_ids"`
	Groups      []string `json:"security_groups"`
	Self        bool     `json:"self"`
}

func (ir inlineRule) rules(groupID string) []model.Rule {
	var peers []string
	peers = append(peers, ir.CIDRs...)
	peers = append(peers, ir.IPv6CIDRs...)
	peers = append(peers, ir.PrefixLists...)
	peers = append(peers, ir.Groups...)
	if ir.Self {
		peers = append(peers, groupID)
	}
	out := make([]model.Rule, 0, len(peers))
	for _, p := range peers {
		if p != "" {
			out = append(out, model.NewRule(ir.Protocol, ir.From, ir.To, p))
		}
	}
	return out
}

func (b *builder) securityGroup(r resource) error {
	var v struct {
		common
		Ingress []inlineRule `json:"ingress"`
		Egress  []inlineRule `json:"egress"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeSecurityGroup, r.Address)
	for field, inline := range map[string][]inlineRule{model.AttrIngress: v.Ingress, model.AttrEgress: v.Egress} {
		if inline == nil {
			continue
		}
		var rules []model.Rule
		for _, ir := range inline {
			rules = append(rules, ir.rules(v.ID)...)
		}
		res.Attributes[field] = model.RuleStrings(rules)
	}
	return b.add(res)
}

func (b *builder) securityGroupRule(r resource) error {
	var v struct {
		inlineRule
		Type        string `json:"type"`
		GroupID     string `json:"security_group_id"`
		SourceGroup string `json:"source_security_group_id"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	// source_security_group_id is also filled in when self is true.
	v.Groups = []string{v.SourceGroup}
	target := b.ingress
	if v.Type == "egress" {
		target = b.egress
	}
	target[v.GroupID] = append(target[v.GroupID], v.rules(v.GroupID)...)
	return nil
}

func (b *builder) vpcRule(r resource, target map[string][]model.Rule) error {
	var v struct {
		GroupID    string `json:"security_group_id"`
		Protocol   string `json:"ip_protocol"`
		From       int64  `json:"from_port"`
		To         int64  `json:"to_port"`
		IPv4       string `json:"cidr_ipv4"`
		IPv6       string `json:"cidr_ipv6"`
		PrefixList string `json:"prefix_list_id"`
		Group      string `json:"referenced_security_group_id"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	for _, peer := range []string{v.IPv4, v.IPv6, v.PrefixList, v.Group} {
		if peer != "" {
			target[v.GroupID] = append(target[v.GroupID], model.NewRule(v.Protocol, v.From, v.To, peer))
		}
	}
	return nil
}

func (b *builder) sgAttachment(r resource) error {
	var v struct {
		GroupID string `json:"security_group_id"`
		ENI     string `json:"network_interface_id"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	b.eniGroups[v.ENI] = append(b.eniGroups[v.ENI], v.GroupID)
	return nil
}

type sseRule struct {
	Default []struct {
		Algorithm string `json:"sse_algorithm"`
		KMSKey    string `json:"kms_master_key_id"`
	} `json:"apply_server_side_encryption_by_default"`
}

func encryption(rules []sseRule) string {
	for _, r := range rules {
		for _, d := range r.Default {
			return model.Encryption(d.Algorithm, d.KMSKey)
		}
	}
	return ""
}

func (b *builder) bucket(r resource) error {
	var v struct {
		common
		Bucket     string `json:"bucket"`
		Versioning []struct {
			Enabled bool `json:"enabled"`
		} `json:"versioning"`
		Encryption []struct {
			Rules []sseRule `json:"rule"`
		} `json:"server_side_encryption_configuration"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeS3Bucket, r.Address)
	if res.ID == "" {
		res.ID = v.Bucket
	}
	// Since provider v4 these two blocks are copies of what AWS returned, and
	// are filled in even if nobody configured them. Values equal to the AWS
	// defaults therefore say nothing about intent and are left out.
	if len(v.Versioning) > 0 && v.Versioning[0].Enabled {
		res.Attributes[model.AttrVersioning] = "Enabled"
	}
	if len(v.Encryption) > 0 {
		if e := encryption(v.Encryption[0].Rules); e != "" && e != model.EncryptionAES256 {
			res.Attributes[model.AttrEncryption] = e
		}
	}
	return b.add(res)
}

func (b *builder) setBucket(bucket, field string, value any) {
	if b.bucketSettings[bucket] == nil {
		b.bucketSettings[bucket] = map[string]any{}
	}
	b.bucketSettings[bucket][field] = value
}

func (b *builder) bucketPublicAccess(r resource) error {
	var v struct {
		Bucket string `json:"bucket"`
		model.PublicAccessBlock
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	b.setBucket(v.Bucket, model.AttrPublicAccess, v.Enabled())
	return nil
}

func (b *builder) bucketVersioning(r resource) error {
	var v struct {
		Bucket string `json:"bucket"`
		Config []struct {
			Status string `json:"status"`
		} `json:"versioning_configuration"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	if len(v.Config) > 0 && v.Config[0].Status != "" {
		b.setBucket(v.Bucket, model.AttrVersioning, v.Config[0].Status)
	}
	return nil
}

func (b *builder) bucketEncryption(r resource) error {
	var v struct {
		Bucket string    `json:"bucket"`
		Rules  []sseRule `json:"rule"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	if e := encryption(v.Rules); e != "" {
		b.setBucket(v.Bucket, model.AttrEncryption, e)
	}
	return nil
}

func (b *builder) volume(r resource) error {
	var v struct {
		common
		Size      int64  `json:"size"`
		Type      string `json:"type"`
		Encrypted *bool  `json:"encrypted"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeEBSVolume, r.Address)
	if v.Size > 0 {
		res.Attributes[model.AttrSize] = v.Size
	}
	if v.Type != "" {
		res.Attributes[model.AttrVolumeType] = v.Type
	}
	if v.Encrypted != nil {
		res.Attributes[model.AttrEncrypted] = *v.Encrypted
	}
	return b.add(res)
}

func (b *builder) eip(r resource) error {
	var v struct {
		common
		Instance *string `json:"instance"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeEIP, r.Address)
	if v.Instance != nil {
		res.Attributes[model.AttrInstance] = *v.Instance
	}
	return b.add(res)
}

func (b *builder) eipAssociation(r resource) error {
	var v struct {
		AllocationID string `json:"allocation_id"`
		InstanceID   string `json:"instance_id"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	b.eipInstance[v.AllocationID] = v.InstanceID
	return nil
}

func (b *builder) loadBalancer(r resource) error {
	var v struct {
		common
		Internal       *bool    `json:"internal"`
		Type           string   `json:"load_balancer_type"`
		SecurityGroups []string `json:"security_groups"`
	}
	if err := json.Unmarshal(r.Values, &v); err != nil {
		return err
	}
	res := v.resource(model.TypeLB, r.Address)
	if v.Internal != nil && v.Type != "gateway" {
		res.Attributes[model.AttrScheme] = "internet-facing"
		if *v.Internal {
			res.Attributes[model.AttrScheme] = "internal"
		}
	}
	if v.SecurityGroups != nil {
		res.Attributes[model.AttrSecurityGroups] = model.SortedSet(v.SecurityGroups)
	}
	return b.add(res)
}
