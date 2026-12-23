package model

import (
	"reflect"
	"testing"
)

func TestRuleNormalisation(t *testing.T) {
	for _, tc := range []struct {
		proto    string
		from, to int64
		peer     string
		want     string
	}{
		{"-1", 0, 0, "0.0.0.0/0", "all 0.0.0.0/0"},
		{"ALL", 0, 65535, "0.0.0.0/0", "all 0.0.0.0/0"},
		{"6", 22, 22, "10.0.0.5/8", "tcp/22 10.0.0.0/8"},
		{"tcp", 0, 65535, "2001:DB8:0:0::/32", "tcp/0-65535 2001:db8::/32"},
		{"icmp", 8, 0, "10.0.0.0/8", "icmp/type=8,code=0 10.0.0.0/8"},
		{"58", -1, -1, "::/0", "icmpv6 ::/0"},
		{"50", 0, 0, "111122223333/sg-1", "50 sg-1"},
	} {
		r := NewRule(tc.proto, tc.from, tc.to, tc.peer)
		if got := r.String(); got != tc.want {
			t.Errorf("got %q, want %q", got, tc.want)
		}
		if back, ok := ParseRule(tc.want); !ok || back != r {
			t.Errorf("ParseRule(%q) = %+v, %v; want %+v", tc.want, back, ok, r)
		}
	}
	for _, bad := range []string{"", "tcp/22", "tcp/x 10.0.0.0/8", "tcp/1-y 10.0.0.0/8", "icmp/zz 10.0.0.0/8"} {
		if _, ok := ParseRule(bad); ok {
			t.Errorf("ParseRule(%q) must fail", bad)
		}
	}
}

func TestSeverity(t *testing.T) {
	if s, err := ParseSeverity("HIGH"); err != nil || s != High {
		t.Errorf("ParseSeverity = %q, %v", s, err)
	}
	if _, err := ParseSeverity("urgent"); err == nil {
		t.Error("unknown severity must fail")
	}
	if !High.AtLeast(Medium) || !Low.AtLeast(Low) || Low.AtLeast(Medium) {
		t.Error("wrong severity order")
	}
}

func TestSortFindings(t *testing.T) {
	f := []Finding{
		{Severity: Low, Resource: Resource{Type: "a", ID: "1"}},
		{Severity: High, Resource: Resource{Type: "b", ID: "1"}},
		{Severity: High, Resource: Resource{Type: "a", ID: "2"}, Field: "z"},
		{Severity: High, Resource: Resource{Type: "a", ID: "2"}, Field: "b"},
		{Severity: High, Resource: Resource{Type: "a", ID: "1"}},
	}
	SortFindings(f)
	var got []string
	for _, x := range f {
		got = append(got, string(x.Severity)+x.Resource.Type+x.Resource.ID+x.Field)
	}
	if want := []string{"higha1", "higha2b", "higha2z", "highb1", "lowa1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestSmallHelpers(t *testing.T) {
	if got := SortedSet(nil); got == nil || len(got) != 0 {
		t.Error("SortedSet must return an empty, non-nil slice")
	}
	if got := (Resource{Type: "t", ID: "i"}).Name(); got != "t/i" {
		t.Errorf("Name = %q", got)
	}
	if got := (Resource{Address: "t.x"}).Name(); got != "t.x" {
		t.Errorf("Name = %q", got)
	}
	if len(Types()) != 6 || !Supported(TypeLB) || Supported("aws_vpc") {
		t.Error("wrong supported types")
	}
}
