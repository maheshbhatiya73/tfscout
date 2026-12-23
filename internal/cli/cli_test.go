package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/aws"
	"github.com/maheshbhatiya73/tfscout/internal/model"
	"github.com/maheshbhatiya73/tfscout/internal/report"
	"github.com/maheshbhatiya73/tfscout/internal/state"
)

const simple = "../../testdata/simple.json"

type fakeScanner struct {
	typ string
	res []model.Resource
	err error
}

func (f fakeScanner) Type() string { return f.typ }

func (f fakeScanner) Scan(context.Context) ([]model.Resource, error) {
	return f.res, f.err
}

// live returns an AWS account that matches testdata/simple.json exactly.
func live(t *testing.T) map[string]*model.Resource {
	t.Helper()
	s, err := state.Load([]string{simple}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*model.Resource{}
	for i := range s.Resources {
		r := s.Resources[i]
		r.Address, r.Region = "", "ap-south-1"
		out[r.Type] = &r
	}
	return out
}

type result struct {
	code        int
	out, errOut string
}

func run(t *testing.T, account map[string]*model.Resource, errs map[string]error, args ...string) result {
	t.Helper()
	var out, errOut bytes.Buffer
	app := &App{
		Version: "v-test", In: strings.NewReader(`{"format_version":"1.0"}`), Out: &out, Err: &errOut,
		Connect: func(_ context.Context, region, _ string, _ aws.Options) ([]aws.Scanner, string, error) {
			if region == "" {
				return nil, "", errors.New("no AWS region")
			}
			var s []aws.Scanner
			for _, typ := range model.Types() {
				f := fakeScanner{typ: typ, err: errs[typ]}
				if r := account[typ]; r != nil {
					f.res = []model.Resource{*r}
				}
				s = append(s, f)
			}
			return s, region, nil
		},
	}
	code := app.Run(context.Background(), args)
	return result{code, out.String(), errOut.String()}
}

func expect(t *testing.T, r result, code int, out string) {
	t.Helper()
	if r.code != code || !strings.Contains(r.out+r.errOut, out) {
		t.Errorf("exit code %d, want %d with %q\n%s%s", r.code, code, out, r.out, r.errOut)
	}
}

var region = []string{"--region", "ap-south-1"}

func scanArgs(extra ...string) []string {
	return append(append([]string{"scan", "--state", simple}, region...), extra...)
}

func TestUnchangedStackHasNoFindings(t *testing.T) {
	expect(t, run(t, live(t), nil, scanArgs("--fail-on", "low")...), ExitOK, "0 findings in ap-south-1")
}

func openSSH(t *testing.T) map[string]*model.Resource {
	a := live(t)
	sg := a["aws_security_group"]
	sg.Attributes["ingress"] = model.SortedSet(append([]string{"tcp/22 0.0.0.0/0"}, sg.Attributes["ingress"].([]string)...))
	return a
}

func TestExitCodes(t *testing.T) {
	a := openSSH(t)
	expect(t, run(t, a, nil, scanArgs()...), ExitOK, "1 finding in ap-south-1 (1 high")
	expect(t, run(t, a, nil, scanArgs("--fail-on", "high")...), ExitFindings, "SSH open to 0.0.0.0/0")

	tagged := live(t)
	tagged["aws_instance"].Tags = map[string]string{"Name": "other"}
	expect(t, run(t, tagged, nil, scanArgs("--fail-on", "medium")...), ExitOK, "1 low")

	denied := map[string]error{"aws_eip": errors.New("denied")}
	expect(t, run(t, a, denied, scanArgs("--fail-on", "high")...), ExitError, "INCOMPLETE")
	r := run(t, live(t), denied, scanArgs()...)
	expect(t, r, ExitError, "aws_eip: denied")
	if strings.Contains(r.out, "missing") {
		t.Error("denied resources must not be missing")
	}
}

func TestUsageErrors(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.yaml")
	if err := os.WriteFile(bad, []byte("oops: 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	for want, args := range map[string][]string{
		`"state" not set`:             {"scan"},
		"no AWS region":               {"scan", "--state", simple},
		"invalid --output \"import\"": scanArgs("--output", "import"),
		"invalid severity":            scanArgs("--fail-on", "huge"),
		"no such file":                {"scan", "--state", "none.json", "--region", "x"},
		"no such file or":             {"unmanaged", "--state", "none.json", "--region", "x"},
		"field oops not found":        scanArgs("--config", bad),
		"unknown flag: --state":       {"waste", "--state", simple},
		"unknown command":             {"destroy"},
	} {
		expect(t, run(t, nil, nil, args...), ExitError, want)
	}
}

func TestVersion(t *testing.T) {
	expect(t, run(t, nil, nil, "version"), ExitOK, "tfscout v-test")
}

func TestScanWarnings(t *testing.T) {
	expect(t, run(t, nil, nil, scanArgs()...), ExitOK, "every resource in state is missing")
	expect(t, run(t, nil, nil, "scan", "--state", "../../testdata/nested.json", "--region", "ap-south-1"), ExitOK, "1 resource(s) in state belong to another region")
	expect(t, run(t, nil, nil, append([]string{"scan", "--state", "-"}, region...)...), ExitOK, "no resources of a supported type")
}

func TestJSONOutput(t *testing.T) {
	r := run(t, openSSH(t), nil, scanArgs("-o", "json", "--fail-on", "high")...)
	if r.code != ExitFindings {
		t.Fatalf("exit code %d: %s", r.code, r.errOut)
	}
	var rep report.Report
	if err := json.Unmarshal([]byte(r.out), &rep); err != nil {
		t.Fatalf("stdout is not only JSON: %v", err)
	}
	if rep.SchemaVersion != "1.0" || !rep.Complete || rep.Summary.High != 1 || rep.Findings[0].Resource.Address != "aws_security_group.web" {
		t.Errorf("unexpected report: %+v", rep)
	}
}

func TestUnmanaged(t *testing.T) {
	a := live(t)
	a["aws_instance"].ID = "i-manual"
	args := append([]string{"unmanaged", "--state", simple}, region...)
	expect(t, run(t, a, nil, args...), ExitOK, "i-manual")
	expect(t, run(t, a, nil, args...), ExitOK, "only correct if every state file")
	r := run(t, a, nil, append(args, "-o", "import")...)
	expect(t, r, ExitOK, "to = aws_instance.imported_i_manual\n  id = \"i-manual\"")
	if strings.Count(r.out, "import {") != 1 {
		t.Errorf("want one import block:\n%s", r.out)
	}
}

func TestIgnoreAndConfigRegion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	cfg := "region: ap-south-1\nignore:\n  types: [aws_eip]\n  tags: [{key: eks:cluster-name}]\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	a := live(t)
	a["aws_instance"].ID = "i-node"
	a["aws_instance"].Tags = map[string]string{"eks:cluster-name": "c"}
	denied := map[string]error{"aws_eip": errors.New("an ignored type must not be scanned")}
	expect(t, run(t, a, denied, "unmanaged", "--state", simple, "--config", path), ExitOK, "0 findings in ap-south-1")

	// The tag was added in AWS only, and the drift is still ignored.
	b := live(t)
	b["aws_instance"].Tags["eks:cluster-name"] = "c"
	b["aws_instance"].Attributes["instance_type"] = "m5.large"
	expect(t, run(t, b, nil, "scan", "--state", simple, "--config", path), ExitOK, "0 findings")
}

func TestWaste(t *testing.T) {
	a := live(t)
	a["aws_ebs_volume"].Attributes["attached"] = false
	// Buckets have no waste rule, so they must not be read at all.
	denied := map[string]error{"aws_s3_bucket": errors.New("not needed")}
	expect(t, run(t, a, denied, append([]string{"waste", "--fail-on", "low"}, region...)...), ExitFindings, "volume is not attached (20 GiB)")
}

func TestNoSecretInAnyOutput(t *testing.T) {
	changed := openSSH(t)
	for _, r := range changed {
		r.Tags = map[string]string{"changed": "yes"}
	}
	for _, account := range []map[string]*model.Resource{nil, changed} {
		for _, cmd := range []string{"scan", "unmanaged"} {
			for _, format := range []string{"table", "json", "import"} {
				r := run(t, account, nil, append([]string{cmd, "--state", simple, "-o", format}, region...)...)
				if strings.Contains(r.out+r.errOut, "SECRET") {
					t.Errorf("%s -o %s shows a secret from state", cmd, format)
				}
			}
		}
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errOut bytes.Buffer
	app := &App{Out: &out, Err: &errOut, Connect: func(context.Context, string, string, aws.Options) ([]aws.Scanner, string, error) {
		return nil, "r", nil
	}}
	if code := app.Run(ctx, []string{"waste"}); code != ExitError || !strings.Contains(errOut.String(), "cancelled") {
		t.Errorf("exit code %d, %s", code, errOut.String())
	}
}
