package state

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

func load(t *testing.T, names ...string) *State {
	t.Helper()
	paths := make([]string, len(names))
	for i, n := range names {
		paths[i] = filepath.Join("..", "..", "testdata", n)
	}
	s, err := Load(paths, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func find(t *testing.T, s *State, address string) model.Resource {
	t.Helper()
	for _, r := range s.Resources {
		if r.Address == address {
			return r
		}
	}
	t.Fatalf("%s not found", address)
	return model.Resource{}
}

func fromJSON(t *testing.T, resources string) *State {
	t.Helper()
	s, err := Load([]string{"-"}, strings.NewReader(
		`{"format_version":"1.0","values":{"root_module":{"resources":[`+resources+`]}}}`))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func wantAttrs(t *testing.T, r model.Resource, want map[string]any) {
	t.Helper()
	if !reflect.DeepEqual(r.Attributes, want) {
		t.Errorf("%s attributes\n got %#v\nwant %#v", r.Address, r.Attributes, want)
	}
}

func TestSimple(t *testing.T) {
	s := load(t, "simple.json")
	if len(s.Resources) != 6 {
		t.Fatalf("got %d resources, want 6 (data sources and other types are skipped)", len(s.Resources))
	}
	web := find(t, s, "aws_instance.web")
	wantAttrs(t, web, map[string]any{"instance_type": "t3.micro", "security_groups": []string{"sg-0aaa0000000000001"}})
	if web.Tags["team"] != "platform" {
		t.Error("tags_all must be preferred, so default_tags are included")
	}
	if web.Region != "ap-south-1" {
		t.Errorf("region = %q", web.Region)
	}
	wantAttrs(t, find(t, s, "aws_security_group.web"), map[string]any{
		"ingress": []string{"tcp/443 0.0.0.0/0", "tcp/443 10.0.0.0/8", "tcp/443 sg-0aaa0000000000001"},
		"egress":  []string{"all 0.0.0.0/0"},
	})
	// Encryption is only the AWS default copied by the provider, so it is unknown.
	wantAttrs(t, find(t, s, "aws_s3_bucket.logs"), map[string]any{
		"versioning":          "Enabled",
		"public_access_block": []string{"block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"},
	})
	wantAttrs(t, find(t, s, "aws_ebs_volume.data"), map[string]any{"size": int64(20), "type": "gp3", "encrypted": true})
	wantAttrs(t, find(t, s, "aws_eip.web"), map[string]any{"instance": "i-0aaa0000000000001"})
	wantAttrs(t, find(t, s, "aws_lb.web"), map[string]any{
		"scheme": "internet-facing", "security_groups": []string{"sg-0aaa0000000000001"},
	})
	if !s.Managed[model.Key{Type: "aws_ebs_volume", ID: "vol-0aaa000000000root"}] {
		t.Error("root volume must be managed")
	}
}

func TestNestedModulesAndSeparateRules(t *testing.T) {
	s := load(t, "nested.json")
	wantAttrs(t, find(t, s, "module.app.aws_security_group.app"), map[string]any{
		"ingress": []string{"tcp/22 10.1.0.0/16", "tcp/443 0.0.0.0/0"},
		"egress":  []string{"all 0.0.0.0/0"},
	})
	in, skipped := s.InRegion("ap-south-1")
	if len(in) != 1 || skipped != 1 {
		t.Errorf("InRegion = %d kept, %d skipped; want 1 and 1", len(in), skipped)
	}
}

func TestEmptyAndRepeatedFiles(t *testing.T) {
	if s := load(t, "empty.json"); len(s.Resources) != 0 {
		t.Error("empty state must have no resources")
	}
	if s := load(t, "simple.json", "simple.json"); len(s.Resources) != 6 {
		t.Errorf("got %d resources, want 6 without duplicates", len(s.Resources))
	}
}

func TestBadInput(t *testing.T) {
	for name, tc := range map[string]struct{ in, want string }{
		"not json":     {`resource "aws_instance"`, "not valid JSON"},
		"raw tfstate":  {`{"version":4,"serial":3,"resources":[]}`, "raw .tfstate"},
		"other json":   {`{"a":1}`, "format_version is missing"},
		"plan":         {`{"format_version":"1.2","planned_values":{}}`, "this is a plan"},
		"new format":   {`{"format_version":"2.0"}`, "unsupported format_version"},
		"no id":        {`{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"aws_eip.a","mode":"managed","type":"aws_eip","values":{}}]}}}`, "aws_eip.a: resource has no id"},
		"invalid type": {`{"format_version":"1.0","values":{"root_module":{"child_modules":[{"resources":[{"address":"aws_eip.a","mode":"managed","type":"aws_eip","values":{"id":["SECRET"]}}]}]}}}`, "aws_eip.a"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load([]string{"-"}, strings.NewReader(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
			if strings.Contains(err.Error(), "SECRET") {
				t.Error("error shows state content")
			}
		})
	}
	if _, err := Load([]string{"does-not-exist.json"}, nil); !os.IsNotExist(unwrap(err)) {
		t.Errorf("missing file: %v", err)
	}
	if _, err := Load([]string{"-", "-"}, strings.NewReader(`{"format_version":"1.0"}`)); err == nil {
		t.Error("stdin twice must fail")
	}
}

func unwrap(err error) error {
	for {
		u, ok := err.(interface{ Unwrap() error })
		if !ok || os.IsNotExist(err) {
			return err
		}
		err = u.Unwrap()
	}
}

func TestSecurityGroupRuleForms(t *testing.T) {
	s := fromJSON(t, `
	{"address":"aws_default_security_group.d","mode":"managed","type":"aws_default_security_group","values":{"id":"sg-1"}},
	{"address":"r1","mode":"managed","type":"aws_security_group_rule","values":{"type":"egress","security_group_id":"sg-1","protocol":"all","from_port":0,"to_port":65535,"ipv6_cidr_blocks":["::/0"]}},
	{"address":"r2","mode":"managed","type":"aws_security_group_rule","values":{"type":"ingress","security_group_id":"sg-1","protocol":"6","from_port":80,"to_port":81,"self":true,"source_security_group_id":"sg-1"}},
	{"address":"r3","mode":"managed","type":"aws_security_group_rule","values":{"type":"ingress","security_group_id":"sg-1","protocol":"icmp","from_port":-1,"to_port":-1,"source_security_group_id":"999988887777/sg-2"}},
	{"address":"r4","mode":"managed","type":"aws_vpc_security_group_ingress_rule","values":{"security_group_id":"sg-1","ip_protocol":"udp","from_port":53,"to_port":53,"prefix_list_id":"pl-1"}}`)
	wantAttrs(t, find(t, s, "aws_default_security_group.d"), map[string]any{
		"ingress": []string{"icmp sg-2", "tcp/80-81 sg-1", "udp/53 pl-1"},
		"egress":  []string{"all ::/0"},
	})
}

func TestBucketSettings(t *testing.T) {
	s := fromJSON(t, `
	{"address":"b1","mode":"managed","type":"aws_s3_bucket","values":{"bucket":"b1","versioning":[{"enabled":true}],
	 "server_side_encryption_configuration":[{"rule":[{"apply_server_side_encryption_by_default":[{"sse_algorithm":"aws:kms","kms_master_key_id":"key-1"}]}]}]}},
	{"address":"b2","mode":"managed","type":"aws_s3_bucket","values":{"id":"b2","bucket":"b2"}},
	{"address":"e2","mode":"managed","type":"aws_s3_bucket_server_side_encryption_configuration","values":{"bucket":"b2","rule":[{"apply_server_side_encryption_by_default":[{"sse_algorithm":"AES256"}]}]}}`)
	wantAttrs(t, find(t, s, "b1"), map[string]any{"versioning": "Enabled", "encryption": "aws:kms key-1"})
	wantAttrs(t, find(t, s, "b2"), map[string]any{"encryption": "AES256"})
}

func TestOtherManagedResources(t *testing.T) {
	s := fromJSON(t, `
	{"address":"spot","mode":"managed","type":"aws_spot_instance_request","values":{"spot_instance_id":"i-spot","root_block_device":[{"volume_id":"vol-spot"}]}},
	{"address":"i","mode":"managed","type":"aws_instance","values":{"id":"i-1","primary_network_interface_id":"eni-1","vpc_security_group_ids":["sg-1"],"availability_zone":"us-west-2-lax-1a"}},
	{"address":"att","mode":"managed","type":"aws_network_interface_sg_attachment","values":{"security_group_id":"sg-2","network_interface_id":"eni-1"}},
	{"address":"lb","mode":"managed","type":"aws_alb","values":{"id":"arn:lb","internal":true,"load_balancer_type":"network"}},
	{"address":"gw","mode":"managed","type":"aws_lb","values":{"id":"arn:gw","internal":false,"load_balancer_type":"gateway"}}`)
	for _, k := range []model.Key{{Type: "aws_instance", ID: "i-spot"}, {Type: "aws_ebs_volume", ID: "vol-spot"}} {
		if !s.Managed[k] {
			t.Errorf("%v must be managed", k)
		}
	}
	inst := find(t, s, "i")
	wantAttrs(t, inst, map[string]any{"security_groups": []string{"sg-1", "sg-2"}})
	if inst.Region != "us-west-2" {
		t.Errorf("region from a local zone = %q", inst.Region)
	}
	if inst.Tags != nil {
		t.Error("absent tags must stay unknown")
	}
	wantAttrs(t, find(t, s, "lb"), map[string]any{"scheme": "internal"})
	wantAttrs(t, find(t, s, "gw"), map[string]any{})
}
