package aws

import (
	"context"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

func ec2Tags(in []types.Tag) map[string]string {
	out := make(map[string]string, len(in))
	for _, t := range in {
		out[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
	}
	return out
}

type instanceScanner struct {
	api    ec2.DescribeInstancesAPIClient
	region string
}

func (s *instanceScanner) Type() string { return model.TypeInstance }

func (s *instanceScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	var out []model.Resource
	pages := ec2.NewDescribeInstancesPaginator(s.api, &ec2.DescribeInstancesInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, res := range page.Reservations {
			for _, inst := range res.Instances {
				if r, ok := s.convert(inst); ok {
					out = append(out, r)
				}
			}
		}
	}
	return out, nil
}

func (s *instanceScanner) convert(inst types.Instance) (model.Resource, bool) {
	state := types.InstanceStateName("")
	if inst.State != nil {
		state = inst.State.Name
	}
	// AWS lists deleted instances for about an hour.
	if state == types.InstanceStateNameTerminated || state == types.InstanceStateNameShuttingDown {
		return model.Resource{}, false
	}
	groups := make([]string, 0, len(inst.SecurityGroups))
	for _, g := range inst.SecurityGroups {
		groups = append(groups, awssdk.ToString(g.GroupId))
	}
	attrs := map[string]any{
		model.AttrInstanceType:   string(inst.InstanceType),
		model.AttrSecurityGroups: model.SortedSet(groups),
		model.AttrInstanceState:  string(state),
	}
	for _, d := range inst.BlockDeviceMappings {
		if d.Ebs != nil && awssdk.ToString(d.DeviceName) == awssdk.ToString(inst.RootDeviceName) {
			attrs[model.AttrRootVolume] = awssdk.ToString(d.Ebs.VolumeId)
		}
	}
	return model.Resource{
		Type: model.TypeInstance, ID: awssdk.ToString(inst.InstanceId), Region: s.region,
		Tags: ec2Tags(inst.Tags), Attributes: attrs,
	}, true
}

type securityGroupScanner struct {
	api    ec2.DescribeSecurityGroupsAPIClient
	region string
}

func (s *securityGroupScanner) Type() string { return model.TypeSecurityGroup }

func (s *securityGroupScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	var out []model.Resource
	pages := ec2.NewDescribeSecurityGroupsPaginator(s.api, &ec2.DescribeSecurityGroupsInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, g := range page.SecurityGroups {
			out = append(out, model.Resource{
				Type: model.TypeSecurityGroup, ID: awssdk.ToString(g.GroupId), Region: s.region,
				Tags: ec2Tags(g.Tags),
				Attributes: map[string]any{
					model.AttrIngress:      model.RuleStrings(permissionRules(g.IpPermissions)),
					model.AttrEgress:       model.RuleStrings(permissionRules(g.IpPermissionsEgress)),
					model.AttrDefaultGroup: awssdk.ToString(g.GroupName) == "default",
				},
			})
		}
	}
	return out, nil
}

func permissionRules(perms []types.IpPermission) []model.Rule {
	var out []model.Rule
	for _, p := range perms {
		add := func(peer *string) {
			if v := awssdk.ToString(peer); v != "" {
				out = append(out, model.NewRule(awssdk.ToString(p.IpProtocol),
					int64(awssdk.ToInt32(p.FromPort)), int64(awssdk.ToInt32(p.ToPort)), v))
			}
		}
		for _, r := range p.IpRanges {
			add(r.CidrIp)
		}
		for _, r := range p.Ipv6Ranges {
			add(r.CidrIpv6)
		}
		for _, r := range p.PrefixListIds {
			add(r.PrefixListId)
		}
		for _, r := range p.UserIdGroupPairs {
			add(r.GroupId)
		}
	}
	return out
}

type volumeScanner struct {
	api    ec2.DescribeVolumesAPIClient
	region string
}

func (s *volumeScanner) Type() string { return model.TypeEBSVolume }

func (s *volumeScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	var out []model.Resource
	pages := ec2.NewDescribeVolumesPaginator(s.api, &ec2.DescribeVolumesInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, v := range page.Volumes {
			if v.State == types.VolumeStateDeleting || v.State == types.VolumeStateDeleted {
				continue
			}
			out = append(out, model.Resource{
				Type: model.TypeEBSVolume, ID: awssdk.ToString(v.VolumeId), Region: s.region,
				Tags: ec2Tags(v.Tags),
				Attributes: map[string]any{
					model.AttrSize:       int64(awssdk.ToInt32(v.Size)),
					model.AttrVolumeType: string(v.VolumeType),
					model.AttrEncrypted:  awssdk.ToBool(v.Encrypted),
					model.AttrAttached:   v.State != types.VolumeStateAvailable,
				},
			})
		}
	}
	return out, nil
}

type addressAPI interface {
	DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
}

type addressScanner struct {
	api    addressAPI
	region string
}

func (s *addressScanner) Type() string { return model.TypeEIP }

func (s *addressScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	page, err := s.api.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{}) // Not paginated by AWS.
	if err != nil {
		return nil, err
	}
	var out []model.Resource
	for _, a := range page.Addresses {
		id := awssdk.ToString(a.AllocationId)
		if id == "" {
			id = awssdk.ToString(a.PublicIp)
		}
		out = append(out, model.Resource{
			Type: model.TypeEIP, ID: id, Region: s.region, Tags: ec2Tags(a.Tags),
			Attributes: map[string]any{
				model.AttrInstance: awssdk.ToString(a.InstanceId),
				// NAT gateways and load balancers use an interface, not an instance.
				model.AttrAssociated: awssdk.ToString(a.AssociationId) != "" ||
					awssdk.ToString(a.InstanceId) != "" || awssdk.ToString(a.NetworkInterfaceId) != "",
			},
		})
	}
	return out, nil
}
