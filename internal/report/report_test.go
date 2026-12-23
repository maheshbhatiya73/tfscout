package report

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

var update = flag.Bool("update", false, "rewrite the saved examples")

func sample() Report {
	r := func(typ, id, addr string) model.Resource {
		return model.Resource{Type: typ, ID: id, Address: addr, Region: "ap-south-1"}
	}
	return New("unmanaged", "ap-south-1", []model.Finding{
		{Kind: "drift", Severity: model.Low, Resource: r("aws_instance", "i-1", "aws_instance.web"), Field: "tags", Expected: map[string]string{}, Actual: map[string]string{"a": "<b>"}, Message: `tags changed: added a="<b>"`},
		{Kind: "drift", Severity: model.High, Resource: r("aws_security_group", "sg-1", "aws_security_group.web"), Field: "ingress", Expected: []string{}, Actual: []string{"tcp/22 0.0.0.0/0"}, Message: "ingress changed: added tcp/22 0.0.0.0/0"},
		{Kind: "unmanaged", Severity: model.Medium, Resource: r("aws_instance", "i-0123456789abcdef0", ""), Message: "exists"},
		{Kind: "unmanaged", Severity: model.Medium, Resource: r("aws_s3_bucket", "my.bucket", ""), Message: "exists"},
		{Kind: "unmanaged", Severity: model.Medium, Resource: r("aws_s3_bucket", "my-bucket", ""), Message: "exists"},
		{Kind: "unmanaged", Severity: model.Medium, Resource: r("aws_lb", "arn:aws:elasticloadbalancing:ap-south-1:111122223333:loadbalancer/app/my-alb/50dc6c495c0c9188", ""), Message: "exists"},
	}, []model.NotChecked{
		{Type: "aws_eip", Message: "permission denied: ec2:DescribeAddresses"},
		{Type: "aws_s3_bucket", ID: "b", Field: "tags", Message: "permission denied: s3:GetBucketTagging"},
	}, []string{"give every state file"})
}

func TestSavedExamples(t *testing.T) {
	for name, tc := range map[string]struct {
		r      Report
		format string
	}{
		"full.txt":   {sample(), Table},
		"full.json":  {sample(), JSON},
		"full.tf":    {sample(), Import},
		"empty.txt":  {New("scan", "ap-south-1", nil, nil, nil), Table},
		"empty.json": {New("scan", "ap-south-1", nil, nil, nil), JSON},
	} {
		t.Run(name, func(t *testing.T) {
			var b bytes.Buffer
			if err := tc.r.Write(&b, tc.format); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", name)
			if *update {
				if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(path) //nolint:gosec // Fixed test path.
			if err != nil {
				t.Fatal(err)
			}
			if b.String() != string(want) {
				t.Errorf("output changed; check it, then run: go test ./internal/report -update\n%s", b.String())
			}
		})
	}
}

func TestFails(t *testing.T) {
	r := sample()
	if !r.Fails(model.High) || !r.Fails(model.Low) {
		t.Error("the high finding must count at every level")
	}
	low := New("waste", "r", []model.Finding{{Severity: model.Low}}, nil, nil)
	if low.Fails(model.Medium) || !low.Fails(model.Low) {
		t.Error("wrong threshold")
	}
	if err := r.Write(&bytes.Buffer{}, "xml"); err == nil {
		t.Error("unknown format must fail")
	}
}

func TestHCLString(t *testing.T) {
	if got, want := hclString("a\"b\\${x}%{y}\n"), `"a\"b\\$${x}%%{y}\n"`; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
