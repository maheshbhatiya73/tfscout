package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go/middleware"
)

func TestPolicyMatchesCalls(t *testing.T) {
	data, err := os.ReadFile("../../examples/iam-policy.json")
	if err != nil {
		t.Fatal(err)
	}
	var policy struct{ Statement []struct{ Action []string } }
	if err := json.Unmarshal(data, &policy); err != nil {
		t.Fatal(err)
	}
	want := []string{}
	for op, action := range readOnlyActions {
		want = append(want, action)
		_, name, _ := strings.Cut(op, ":")
		if !strings.HasPrefix(name, "Describe") && !strings.HasPrefix(name, "Get") && !strings.HasPrefix(name, "List") {
			t.Errorf("%s is not a read call", op)
		}
	}
	sort.Strings(want)
	got := append([]string{}, policy.Statement[0].Action...)
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("examples/iam-policy.json does not match the calls\n got %v\nwant %v", got, want)
	}
}

type httpFunc func(*http.Request) (*http.Response, error)

func (f httpFunc) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestGuardBlocksWrites(t *testing.T) {
	var sent atomic.Int32
	stop := errors.New("stop here")
	cfg := awssdk.Config{
		Region: "ap-south-1",
		Credentials: awssdk.CredentialsProviderFunc(func(context.Context) (awssdk.Credentials, error) {
			return awssdk.Credentials{AccessKeyID: "test", SecretAccessKey: "test"}, nil
		}),
		HTTPClient: httpFunc(func(*http.Request) (*http.Response, error) { sent.Add(1); return nil, stop }),
		APIOptions: []func(*middleware.Stack) error{readOnlyGuard},
		Retryer:    func() awssdk.Retryer { return awssdk.NopRetryer{} },
	}
	ctx := context.Background()
	_, err := ec2.NewFromConfig(cfg).TerminateInstances(ctx, &ec2.TerminateInstancesInput{InstanceIds: []string{"i-1"}})
	if err == nil || !strings.Contains(err.Error(), "blocked AWS call EC2:TerminateInstances") {
		t.Errorf("TerminateInstances: %v", err)
	}
	_, err = s3.NewFromConfig(cfg).DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: awssdk.String("b")})
	if err == nil || !strings.Contains(err.Error(), "blocked AWS call S3:DeleteBucket") {
		t.Errorf("DeleteBucket: %v", err)
	}
	if sent.Load() != 0 {
		t.Fatal("a write call reached the network")
	}
	// Every real scanner must get past the guard.
	for _, s := range NewScanners(cfg, Options{Targets: true}) {
		if _, err := s.Scan(ctx); !errors.Is(err, stop) {
			t.Errorf("%s: %v", s.Type(), err)
		}
	}
}

func TestLimitedClient(t *testing.T) {
	var now atomic.Int32
	var mu sync.Mutex
	var most int32
	c := newLimitedClient(httpFunc(func(*http.Request) (*http.Response, error) {
		n := now.Add(1)
		defer now.Add(-1)
		mu.Lock()
		most = max(most, n)
		mu.Unlock()
		time.Sleep(time.Millisecond)
		return nil, nil
	}), 3)
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://example.invalid", nil)
	done := make(chan struct{})
	for range 30 {
		go func() { _, _ = c.Do(req); done <- struct{}{} }() //nolint:bodyclose // No body.
	}
	for range 30 {
		<-done
	}
	if most > 3 {
		t.Errorf("%d parallel requests, limit is 3", most)
	}
}

func TestLoadConfig(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", os.DevNull)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", os.DevNull)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_REGION", "")
	t.Setenv("AWS_DEFAULT_REGION", "")
	t.Setenv("AWS_ACCESS_KEY_ID", "")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "")
	ctx := context.Background()
	if _, err := LoadConfig(ctx, "", ""); err == nil || !strings.Contains(err.Error(), "no AWS region") {
		t.Errorf("no region: %v", err)
	}
	if _, err := LoadConfig(ctx, "ap-south-1", "no-such-profile"); err == nil {
		t.Error("unknown profile must fail")
	}
	if _, err := LoadConfig(ctx, "ap-south-1", ""); err == nil || !strings.Contains(err.Error(), "credentials") {
		t.Errorf("no credentials: %v", err)
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	cfg, err := LoadConfig(ctx, "ap-south-1", "")
	if err != nil || cfg.Region != "ap-south-1" {
		t.Errorf("LoadConfig = %q, %v", cfg.Region, err)
	}
}
