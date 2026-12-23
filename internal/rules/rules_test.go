package rules

import (
	"strings"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

func TestRate(t *testing.T) {
	list := func(s ...string) []string { return s }
	pab := func(s ...string) model.Resource {
		return model.Resource{Attributes: map[string]any{"public_access_block": s}}
	}
	for name, tc := range map[string]struct {
		f       model.Finding
		want    model.Severity
		mention string
	}{
		"ssh to world":      {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("tcp/22 0.0.0.0/0")}, model.High, "SSH open to 0.0.0.0/0"},
		"ssh in range ipv6": {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("tcp/20-30 ::/0")}, model.High, "SSH open to ::/0"},
		"everything":        {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("all 0.0.0.0/0")}, model.High, "all traffic"},
		"ssh to office":     {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("tcp/22 10.0.0.0/8")}, model.Medium, ""},
		"https to world":    {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("tcp/443 0.0.0.0/0")}, model.Medium, ""},
		"udp 22":            {model.Finding{Kind: "drift", Field: "ingress", Expected: list(), Actual: list("udp/22 0.0.0.0/0")}, model.Medium, ""},
		"ssh was declared":  {model.Finding{Kind: "drift", Field: "ingress", Expected: list("tcp/22 0.0.0.0/0", "tcp/80 10.0.0.0/8"), Actual: list("tcp/22 0.0.0.0/0")}, model.Medium, ""},
		"egress":            {model.Finding{Kind: "drift", Field: "egress", Expected: list(), Actual: list("all 0.0.0.0/0")}, model.Medium, ""},
		"public block off":  {model.Finding{Kind: "drift", Field: "public_access_block", Expected: list("block_public_acls"), Actual: list()}, model.High, ""},
		"public block on":   {model.Finding{Kind: "drift", Field: "public_access_block", Expected: list(), Actual: list("block_public_acls")}, model.Medium, ""},
		"instance type":     {model.Finding{Kind: "drift", Field: "instance_type", Expected: "a", Actual: "b"}, model.Medium, ""},
		"tags":              {model.Finding{Kind: "drift", Field: "tags"}, model.Low, ""},
		"missing":           {model.Finding{Kind: "missing"}, model.Medium, ""},
		"waste":             {model.Finding{Kind: "waste"}, model.Low, ""},
		"unmanaged":         {model.Finding{Kind: "unmanaged"}, model.Medium, ""},
		"unmanaged open sg": {model.Finding{Kind: "unmanaged", Resource: model.Resource{Attributes: map[string]any{"ingress": list("tcp/3306 0.0.0.0/0")}}}, model.High, "MySQL"},
		"unmanaged bucket":  {model.Finding{Kind: "unmanaged", Resource: pab("a", "b", "c", "d")}, model.Medium, ""},
		"unmanaged public":  {model.Finding{Kind: "unmanaged", Resource: pab("a")}, model.High, "public access"},
	} {
		t.Run(name, func(t *testing.T) {
			f := []model.Finding{tc.f}
			Rate(f)
			if f[0].Severity != tc.want || !strings.Contains(f[0].Message, tc.mention) {
				t.Errorf("got %s %q, want %s with %q", f[0].Severity, f[0].Message, tc.want, tc.mention)
			}
		})
	}
}

func TestWaste(t *testing.T) {
	r := func(typ, id, key string, v any) model.Resource {
		return model.Resource{Type: typ, ID: id, Attributes: map[string]any{key: v, "size": int64(8)}}
	}
	got := Waste([]model.Resource{
		r("aws_instance", "bad1", "instance_state", "stopped"),
		r("aws_instance", "ok1", "instance_state", "running"),
		r("aws_ebs_volume", "bad2", "attached", false),
		r("aws_ebs_volume", "ok2", "attached", true),
		r("aws_eip", "bad3", "associated", false),
		r("aws_eip", "ok3", "associated", true),
		r("aws_lb", "bad4", "registered_targets", int64(0)),
		r("aws_lb", "ok4", "registered_targets", int64(2)),
		r("aws_lb", "unknown", "scheme", "internal"),
	})
	if len(got) != 4 {
		t.Fatalf("got %d findings, want 4", len(got))
	}
	for _, f := range got {
		if !strings.HasPrefix(f.Resource.ID, "bad") {
			t.Errorf("%s is not waste", f.Resource.ID)
		}
	}
}
