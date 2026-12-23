package aws

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"strings"
	"testing"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/maheshbhatiya73/tfscout/internal/compare"
	"github.com/maheshbhatiya73/tfscout/internal/model"
)

var (
	bg  = context.Background()
	str = awssdk.String
)

func apiError(service, op, code string) error {
	return &smithy.OperationError{ServiceID: service, OperationName: op, Err: &smithy.GenericAPIError{Code: code, Message: "details"}}
}

// page returns the items of one page and the token of the next.
func page[T any](items []T, token *string, size int) ([]T, *string) {
	start, _ := strconv.Atoi(awssdk.ToString(token))
	end := min(start+size, len(items))
	if end < len(items) {
		return items[start:end], str(strconv.Itoa(end))
	}
	return items[start:end], nil
}

type fakeEC2 struct {
	instances []ec2types.Instance
	groups    []ec2types.SecurityGroup
	volumes   []ec2types.Volume
	addresses []ec2types.Address
	err       error
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	items, next := page(f.instances, in.NextToken, 100)
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: items}}, NextToken: next}, f.err
}

func (f *fakeEC2) DescribeSecurityGroups(_ context.Context, in *ec2.DescribeSecurityGroupsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error) {
	items, next := page(f.groups, in.NextToken, 100)
	return &ec2.DescribeSecurityGroupsOutput{SecurityGroups: items, NextToken: next}, f.err
}

func (f *fakeEC2) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	items, next := page(f.volumes, in.NextToken, 100)
	return &ec2.DescribeVolumesOutput{Volumes: items, NextToken: next}, f.err
}

func (f *fakeEC2) DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	return &ec2.DescribeAddressesOutput{Addresses: f.addresses}, f.err
}

func scanOK(t *testing.T, s Scanner) []model.Resource {
	t.Helper()
	out, err := s.Scan(bg)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func equal(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s\n got %#v\nwant %#v", what, got, want)
	}
}

func TestInstances(t *testing.T) {
	state := func(n ec2types.InstanceStateName) *ec2types.InstanceState { return &ec2types.InstanceState{Name: n} }
	out := scanOK(t, &instanceScanner{&fakeEC2{instances: []ec2types.Instance{
		{InstanceId: str("i-dead"), State: state("terminated")},
		{InstanceId: str("i-dying"), State: state("shutting-down")},
		{
			InstanceId: str("i-1"), InstanceType: "t3.micro", State: state("stopped"), RootDeviceName: str("/dev/xvda"),
			SecurityGroups: []ec2types.GroupIdentifier{{GroupId: str("sg-b")}, {GroupId: str("sg-a")}},
			BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{
				{DeviceName: str("/dev/sdf"), Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: str("vol-data")}},
				{DeviceName: str("/dev/xvda"), Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: str("vol-root")}},
			},
			Tags: []ec2types.Tag{{Key: str("k"), Value: str("v")}},
		},
	}}, "r"})
	equal(t, "instances", out, []model.Resource{{
		Type: "aws_instance", ID: "i-1", Region: "r", Tags: map[string]string{"k": "v"},
		Attributes: map[string]any{
			"instance_type": "t3.micro", "security_groups": []string{"sg-a", "sg-b"},
			"instance_state": "stopped", "root_volume_id": "vol-root",
		},
	}})
}

func TestSecurityGroups(t *testing.T) {
	out := scanOK(t, &securityGroupScanner{&fakeEC2{groups: []ec2types.SecurityGroup{{
		GroupId: str("sg-1"), GroupName: str("default"),
		IpPermissions: []ec2types.IpPermission{
			{
				IpProtocol: str("tcp"), FromPort: awssdk.Int32(443), ToPort: awssdk.Int32(443),
				IpRanges:         []ec2types.IpRange{{CidrIp: str("0.0.0.0/0")}},
				Ipv6Ranges:       []ec2types.Ipv6Range{{CidrIpv6: str("::/0")}},
				PrefixListIds:    []ec2types.PrefixListId{{PrefixListId: str("pl-1")}},
				UserIdGroupPairs: []ec2types.UserIdGroupPair{{GroupId: str("sg-1")}},
			},
			{IpProtocol: str("icmp"), FromPort: awssdk.Int32(-1), ToPort: awssdk.Int32(-1), IpRanges: []ec2types.IpRange{{CidrIp: str("10.0.0.0/8")}}},
		},
		IpPermissionsEgress: []ec2types.IpPermission{{IpProtocol: str("-1"), IpRanges: []ec2types.IpRange{{CidrIp: str("0.0.0.0/0")}}}},
	}}}, "r"})
	equal(t, "attributes", out[0].Attributes, map[string]any{
		"ingress":       []string{"icmp 10.0.0.0/8", "tcp/443 0.0.0.0/0", "tcp/443 ::/0", "tcp/443 pl-1", "tcp/443 sg-1"},
		"egress":        []string{"all 0.0.0.0/0"},
		"default_group": true,
	})
}

func TestVolumes(t *testing.T) {
	out := scanOK(t, &volumeScanner{&fakeEC2{volumes: []ec2types.Volume{
		{VolumeId: str("gone"), State: "deleting"},
		{VolumeId: str("free"), State: "available", Size: awssdk.Int32(8), VolumeType: "gp3"},
		{VolumeId: str("used"), State: "in-use", Encrypted: awssdk.Bool(true)},
	}}, "r"})
	if len(out) != 2 {
		t.Fatalf("got %d volumes, want 2", len(out))
	}
	equal(t, "free", out[0].Attributes, map[string]any{"size": int64(8), "type": "gp3", "encrypted": false, "attached": false})
	equal(t, "used", out[1].Attributes, map[string]any{"size": int64(0), "type": "", "encrypted": true, "attached": true})
}

func TestAddresses(t *testing.T) {
	out := scanOK(t, &addressScanner{&fakeEC2{addresses: []ec2types.Address{
		{AllocationId: str("free"), PublicIp: str("192.0.2.1")},
		{AllocationId: str("nat"), AssociationId: str("a"), NetworkInterfaceId: str("eni-1")},
		{PublicIp: str("192.0.2.9"), InstanceId: str("i-1")},
	}}, "r"})
	equal(t, "free", out[0].Attributes, map[string]any{"instance": "", "associated": false})
	equal(t, "nat", out[1].Attributes, map[string]any{"instance": "", "associated": true})
	equal(t, "without allocation", out[2].ID, "192.0.2.9")
}

type fakeS3 struct {
	buckets []s3types.Bucket
	errs    map[string]string // "Operation bucket" -> error code
}

func (f *fakeS3) fail(op string, bucket *string) error {
	if code := f.errs[op+" "+*bucket]; code != "" {
		return apiError("S3", op, code)
	}
	return nil
}

func (f *fakeS3) ListBuckets(_ context.Context, in *s3.ListBucketsInput, _ ...func(*s3.Options)) (*s3.ListBucketsOutput, error) {
	items, next := page(f.buckets, in.ContinuationToken, 2)
	return &s3.ListBucketsOutput{Buckets: items, ContinuationToken: next}, nil
}

func (f *fakeS3) GetBucketLocation(_ context.Context, in *s3.GetBucketLocationInput, _ ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error) {
	loc := s3types.BucketLocationConstraint("")
	if *in.Bucket == "old-eu" {
		loc = "EU"
	} else if strings.HasPrefix(*in.Bucket, "mumbai") {
		loc = "ap-south-1"
	}
	return &s3.GetBucketLocationOutput{LocationConstraint: loc}, f.fail("GetBucketLocation", in.Bucket)
}

func (f *fakeS3) GetBucketTagging(_ context.Context, in *s3.GetBucketTaggingInput, _ ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error) {
	return &s3.GetBucketTaggingOutput{TagSet: []s3types.Tag{{Key: str("k"), Value: str("v")}}}, f.fail("GetBucketTagging", in.Bucket)
}

func (f *fakeS3) GetBucketVersioning(_ context.Context, in *s3.GetBucketVersioningInput, _ ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error) {
	return &s3.GetBucketVersioningOutput{}, f.fail("GetBucketVersioning", in.Bucket)
}

func (f *fakeS3) GetPublicAccessBlock(_ context.Context, in *s3.GetPublicAccessBlockInput, _ ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error) {
	return &s3.GetPublicAccessBlockOutput{PublicAccessBlockConfiguration: &s3types.PublicAccessBlockConfiguration{
		BlockPublicAcls: awssdk.Bool(true),
	}}, f.fail("GetPublicAccessBlock", in.Bucket)
}

func (f *fakeS3) GetBucketEncryption(_ context.Context, in *s3.GetBucketEncryptionInput, _ ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error) {
	return &s3.GetBucketEncryptionOutput{ServerSideEncryptionConfiguration: &s3types.ServerSideEncryptionConfiguration{
		Rules: []s3types.ServerSideEncryptionRule{{ApplyServerSideEncryptionByDefault: &s3types.ServerSideEncryptionByDefault{SSEAlgorithm: "AES256"}}},
	}}, f.fail("GetBucketEncryption", in.Bucket)
}

func TestBuckets(t *testing.T) {
	f := &fakeS3{
		buckets: []s3types.Bucket{
			{Name: str("mumbai-full")}, {Name: str("mumbai-bare"), BucketRegion: str("ap-south-1")},
			{Name: str("virginia")}, {Name: str("old-eu")}, {Name: str("mumbai-denied")},
			{Name: str("mumbai-deleted")}, {Name: str("hidden")},
		},
		errs: map[string]string{
			"GetBucketTagging mumbai-bare":       "NoSuchTagSet",
			"GetPublicAccessBlock mumbai-bare":   "NoSuchPublicAccessBlockConfiguration",
			"GetBucketEncryption mumbai-bare":    "ServerSideEncryptionConfigurationNotFoundError",
			"GetBucketTagging mumbai-denied":     "AccessDenied",
			"GetPublicAccessBlock mumbai-denied": "AccessDenied",
			"GetBucketVersioning mumbai-deleted": "NoSuchBucket",
			"GetBucketLocation hidden":           "AccessDenied",
		},
	}
	out, err := (&bucketScanner{f, "ap-south-1"}).Scan(bg)
	var partial *IncompleteError
	if !errors.As(err, &partial) {
		t.Fatalf("err = %v, want IncompleteError", err)
	}
	equal(t, "not checked", partial.Items, []model.NotChecked{
		{Type: "aws_s3_bucket", ID: "mumbai-denied", Field: "tags", Message: "permission denied: s3:GetBucketTagging"},
		{Type: "aws_s3_bucket", ID: "mumbai-denied", Field: "public_access_block", Message: "permission denied: s3:GetBucketPublicAccessBlock"},
		{Type: "aws_s3_bucket", ID: "hidden", Field: "region", Message: "permission denied: s3:GetBucketLocation"},
	})
	got := map[string]model.Resource{}
	for _, r := range out {
		got[r.ID] = r
	}
	if len(got) != 4 {
		t.Errorf("got %d buckets, want 4 (other regions and deleted ones are left out)", len(got))
	}
	equal(t, "full", got["mumbai-full"].Attributes, map[string]any{
		"versioning": "Disabled", "public_access_block": []string{"block_public_acls"}, "encryption": "AES256",
	})
	equal(t, "bare", got["mumbai-bare"].Attributes, map[string]any{
		"versioning": "Disabled", "public_access_block": []string{}, "encryption": "none",
	})
	if tags := got["mumbai-bare"].Tags; tags == nil || len(tags) != 0 {
		t.Error("no tags must be an empty map")
	}
	if got["mumbai-denied"].Tags != nil {
		t.Error("denied tags must be unknown")
	}
	for region, bucket := range map[string]string{"us-east-1": "virginia", "eu-west-1": "old-eu"} {
		if loc, _ := (&bucketScanner{f, ""}).location(bg, bucket); loc != region {
			t.Errorf("location(%s) = %s, want %s", bucket, loc, region)
		}
	}
}

type fakeELB struct {
	lbs     []elbtypes.LoadBalancer
	targets map[string]int // load balancer ARN -> targets
	errs    map[string]error
	maxTags int
}

func (f *fakeELB) DescribeLoadBalancers(_ context.Context, in *elb.DescribeLoadBalancersInput, _ ...func(*elb.Options)) (*elb.DescribeLoadBalancersOutput, error) {
	items, next := page(f.lbs, in.Marker, 10)
	return &elb.DescribeLoadBalancersOutput{LoadBalancers: items, NextMarker: next}, nil
}

func (f *fakeELB) DescribeTargetGroups(_ context.Context, in *elb.DescribeTargetGroupsInput, _ ...func(*elb.Options)) (*elb.DescribeTargetGroupsOutput, error) {
	if _, ok := f.targets[*in.LoadBalancerArn]; !ok {
		return &elb.DescribeTargetGroupsOutput{}, f.errs["groups"]
	}
	return &elb.DescribeTargetGroupsOutput{TargetGroups: []elbtypes.TargetGroup{{TargetGroupArn: in.LoadBalancerArn}}}, nil
}

func (f *fakeELB) DescribeTargetHealth(_ context.Context, in *elb.DescribeTargetHealthInput, _ ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error) {
	return &elb.DescribeTargetHealthOutput{TargetHealthDescriptions: make([]elbtypes.TargetHealthDescription, f.targets[*in.TargetGroupArn])}, f.errs["health"]
}

func (f *fakeELB) DescribeTags(_ context.Context, in *elb.DescribeTagsInput, _ ...func(*elb.Options)) (*elb.DescribeTagsOutput, error) {
	f.maxTags = max(f.maxTags, len(in.ResourceArns))
	out := &elb.DescribeTagsOutput{}
	for _, arn := range in.ResourceArns {
		out.TagDescriptions = append(out.TagDescriptions, elbtypes.TagDescription{ResourceArn: str(arn), Tags: []elbtypes.Tag{{Key: str("arn"), Value: str(arn)}}})
	}
	return out, f.errs["tags"]
}

func TestLoadBalancers(t *testing.T) {
	f := &fakeELB{targets: map[string]int{"lb-0": 2, "lb-1": 0}, errs: map[string]error{}}
	for i := range 45 {
		f.lbs = append(f.lbs, elbtypes.LoadBalancer{LoadBalancerArn: str(fmt.Sprintf("lb-%d", i)), Scheme: "internal", SecurityGroups: []string{"sg-1"}})
	}
	f.lbs[2].Type = elbtypes.LoadBalancerTypeEnumGateway
	out := scanOK(t, &loadBalancerScanner{f, "r", true})
	if len(out) != 45 || f.maxTags != 20 {
		t.Errorf("%d load balancers, %d tags per call; want 45 and 20", len(out), f.maxTags)
	}
	if out[44].Tags["arn"] != "lb-44" {
		t.Error("tags joined to the wrong load balancer")
	}
	equal(t, "lb-0", out[0].Attributes, map[string]any{"scheme": "internal", "security_groups": []string{"sg-1"}, "registered_targets": int64(2)})
	equal(t, "lb-1", out[1].Attributes["registered_targets"], int64(0))
	equal(t, "gateway", out[2].Attributes, map[string]any{"security_groups": []string{"sg-1"}, "registered_targets": int64(0)})

	f.errs["groups"] = apiError("Elastic Load Balancing v2", "DescribeTargetGroups", "TargetGroupNotFound")
	out = scanOK(t, &loadBalancerScanner{f, "r", true})
	equal(t, "no target groups", out[3].Attributes["registered_targets"], int64(0))

	f.lbs = f.lbs[:1]
	f.errs["tags"] = apiError("Elastic Load Balancing v2", "DescribeTags", "AccessDenied")
	f.errs["health"] = apiError("Elastic Load Balancing v2", "DescribeTargetHealth", "Throttling")
	out, err := (&loadBalancerScanner{f, "r", true}).Scan(bg)
	var partial *IncompleteError
	if !errors.As(err, &partial) || len(partial.Items) != 2 {
		t.Fatalf("err = %v", err)
	}
	if out[0].Tags != nil || out[0].Attributes["registered_targets"] != nil {
		t.Error("failed fields must be unknown")
	}
	if want := "AWS rate limit reached: elasticloadbalancing:DescribeTargetHealth"; partial.Items[1].Message != want {
		t.Errorf("message = %q", partial.Items[1].Message)
	}
}

func TestDeniedTypeIsNotChecked(t *testing.T) {
	denied := &fakeEC2{err: apiError("EC2", "DescribeInstances", "UnauthorizedOperation")}
	res := ScanAll(bg, []Scanner{&instanceScanner{denied, "r"}, &volumeScanner{&fakeEC2{}, "r"}})
	equal(t, "checked", res.Checked, map[string]bool{"aws_ebs_volume": true})
	equal(t, "not checked", res.NotChecked, []model.NotChecked{{Type: "aws_instance", Message: "permission denied: ec2:DescribeInstances"}})
	managed := []model.Resource{{Type: "aws_instance", ID: "i-1"}}
	if f := compare.Drift(managed, res.Resources, res.Checked); len(f) != 0 {
		t.Error("a denied type must never be reported as missing")
	}
}

func TestDescribe(t *testing.T) {
	if got := describe(apiError("EC2", "DescribeVolumes", "Odd")); got != "ec2:DescribeVolumes failed: Odd: details" {
		t.Errorf("got %q", got)
	}
	if got := describe(errors.New("plain")); got != "plain" {
		t.Errorf("got %q", got)
	}
}

// A large account: 1,000 resources over many pages, with one real change.
func TestThousandResources(t *testing.T) {
	f := &fakeEC2{}
	var expected []model.Resource
	for i := range 500 {
		id := fmt.Sprintf("i-%04d", i)
		f.instances = append(f.instances, ec2types.Instance{InstanceId: str(id), InstanceType: "t3.micro"})
		vol := fmt.Sprintf("vol-%04d", i)
		f.volumes = append(f.volumes, ec2types.Volume{VolumeId: str(vol), Size: awssdk.Int32(8), State: "in-use"})
		expected = append(expected,
			model.Resource{Type: "aws_instance", ID: id, Tags: map[string]string{}, Attributes: map[string]any{"instance_type": "t3.micro"}},
			model.Resource{Type: "aws_ebs_volume", ID: vol, Attributes: map[string]any{"size": int64(8)}})
	}
	f.instances[321].InstanceType = "t3.large"
	res := ScanAll(bg, []Scanner{&instanceScanner{f, "r"}, &volumeScanner{f, "r"}})
	if len(res.Resources) != 1000 {
		t.Fatalf("got %d resources", len(res.Resources))
	}
	got := compare.Drift(expected, res.Resources, res.Checked)
	if len(got) != 1 || got[0].Resource.ID != "i-0321" {
		t.Errorf("got %d findings, want 1", len(got))
	}
}
