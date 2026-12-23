package compare

import (
	"reflect"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

var all = map[string]bool{"aws_instance": true, "aws_security_group": true, "aws_s3_bucket": true, "aws_ebs_volume": true}

func res(typ, id string, tags map[string]string, attrs map[string]any) model.Resource {
	return model.Resource{Type: typ, ID: id, Region: "r", Tags: tags, Attributes: attrs}
}

func messages(f []model.Finding) []string {
	out := []string{}
	for _, x := range f {
		out = append(out, x.Kind+" "+x.Resource.ID+" "+x.Message)
	}
	return out
}

func TestDrift(t *testing.T) {
	want := []model.Resource{
		res("aws_instance", "same", map[string]string{"a": "1"}, map[string]any{"instance_type": "t3.micro"}),
		res("aws_instance", "gone", nil, nil),
		res("aws_eip", "unchecked", nil, nil),
		res("aws_instance", "type", nil, map[string]any{"instance_type": "t3.micro"}),
		res("aws_security_group", "sg", nil, map[string]any{"ingress": []string{"tcp/443 0.0.0.0/0", "tcp/80 0.0.0.0/0"}}),
		res("aws_instance", "tags", map[string]string{"env": "dev", "old": "x", "aws:x": "1"}, nil),
		res("aws_s3_bucket", "denied", map[string]string{"a": "1"}, map[string]any{"versioning": "Enabled"}),
	}
	live := []model.Resource{
		res("aws_instance", "same", map[string]string{"a": "1", "aws:createdBy": "me"}, map[string]any{"instance_type": "t3.micro", "instance_state": "stopped"}),
		res("aws_instance", "type", nil, map[string]any{"instance_type": "t3.large"}),
		res("aws_security_group", "sg", nil, map[string]any{"ingress": []string{"tcp/22 0.0.0.0/0", "tcp/443 0.0.0.0/0"}}),
		res("aws_instance", "tags", map[string]string{"env": "prod", "new": "y"}, nil),
		res("aws_s3_bucket", "denied", nil, map[string]any{}), // Settings could not be read.
	}
	got := Drift(want, live, all)
	if want := []string{
		"missing gone in Terraform state but not found in AWS",
		"drift type instance_type changed: t3.micro -> t3.large",
		"drift sg ingress changed: added tcp/22 0.0.0.0/0; removed tcp/80 0.0.0.0/0",
		`drift tags tags changed: env: "dev" -> "prod"; added new="y"; removed old`,
	}; !reflect.DeepEqual(messages(got), want) {
		t.Errorf("got  %q\nwant %q", messages(got), want)
	}
	if exp := got[3].Expected; !reflect.DeepEqual(exp, map[string]string{"env": "dev", "old": "x"}) {
		t.Errorf("only changed tags belong in the finding, got %v", exp)
	}
}

func TestDriftEmptyValue(t *testing.T) {
	got := Drift(
		[]model.Resource{res("aws_eip", "e", nil, map[string]any{"instance": "i-1"})},
		[]model.Resource{res("aws_eip", "e", nil, map[string]any{"instance": ""})},
		map[string]bool{"aws_eip": true})
	if len(got) != 1 || got[0].Message != "instance changed: i-1 -> (none)" {
		t.Errorf("got %q", messages(got))
	}
}

func TestUnmanaged(t *testing.T) {
	noRegion := res("aws_s3_bucket", "unknown-region", nil, nil)
	noRegion.Region = ""
	live := []model.Resource{
		res("aws_instance", "managed", nil, nil),
		res("aws_instance", "manual", nil, map[string]any{"root_volume_id": "vol-root"}),
		res("aws_ebs_volume", "vol-root", nil, nil),
		res("aws_ebs_volume", "vol-extra", nil, nil),
		res("aws_security_group", "default", nil, map[string]any{"default_group": true}),
		noRegion,
	}
	managed := map[model.Key]bool{{Type: "aws_instance", ID: "managed"}: true}
	const msg = " exists in AWS but not in the given state"
	want := []string{"unmanaged manual" + msg, "unmanaged vol-extra" + msg}
	if got := messages(Unmanaged(live, managed, false)); !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if got := Unmanaged(live, managed, true); len(got) != 3 {
		t.Errorf("default groups were asked for, got %q", messages(got))
	}
}
