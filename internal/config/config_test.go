package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

const sample = `
region: ap-south-1
ignore:
  ids: [i-1]
  types: [aws_eip]
  tags:
    - key: aws:autoscaling:groupName
    - key: tfscout
      value: ignore
`

func TestIgnore(t *testing.T) {
	cfg, err := parse([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Region != "ap-south-1" {
		t.Errorf("region = %q", cfg.Region)
	}
	tag := func(k, v string) model.Resource {
		return model.Resource{Type: "aws_instance", ID: "i-9", Tags: map[string]string{k: v}}
	}
	for name, tc := range map[string]struct {
		r    model.Resource
		want bool
	}{
		"id":              {model.Resource{Type: "aws_instance", ID: "i-1"}, true},
		"type":            {model.Resource{Type: "aws_eip", ID: "x"}, true},
		"any value":       {tag("aws:autoscaling:groupName", "g"), true},
		"value matches":   {tag("tfscout", "ignore"), true},
		"value different": {tag("tfscout", "keep"), false},
		"nothing":         {model.Resource{Type: "aws_instance", ID: "i-9"}, false},
	} {
		if got := cfg.Ignore.Match(tc.r); got != tc.want {
			t.Errorf("%s: got %v", name, got)
		}
	}
}

func TestInvalid(t *testing.T) {
	for name, in := range map[string]string{
		"unknown key":      "regoin: x",
		"unsupported type": "ignore: {types: [aws_vpc]}",
		"tag without key":  "ignore: {tags: [{value: x}]}",
		"bad yaml":         "a: [",
	} {
		if _, err := parse([]byte(in)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestLoad(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none.yaml")
	if _, err := Load(missing, false); err != nil {
		t.Errorf("the default file is optional: %v", err)
	}
	if _, err := Load(missing, true); err == nil {
		t.Error("a named file must exist")
	}
	for body, wantErr := range map[string]bool{"": false, sample: false, "x: 1": true} {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(p, true); (err != nil) != wantErr {
			t.Errorf("Load(%q) error = %v", body, err)
		}
	}
}
