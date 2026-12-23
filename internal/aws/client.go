// Package aws reads live resources from one AWS account and region.
package aws

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go/middleware"
)

const (
	maxAttempts    = 6 // The SDK waits longer after each throttled attempt.
	maxConcurrency = 8 // Parallel requests across all scanners.
)

// LoadConfig uses the normal AWS credential chain. An empty region or profile
// falls back to the environment and the shared AWS config file.
func LoadConfig(ctx context.Context, region, profile string) (awssdk.Config, error) {
	opts := []func(*config.LoadOptions) error{config.WithRetryMaxAttempts(maxAttempts)}
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	if profile != "" {
		opts = append(opts, config.WithSharedConfigProfile(profile))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return awssdk.Config{}, fmt.Errorf("load AWS config: %w", err)
	}
	if cfg.Region == "" {
		return awssdk.Config{}, errors.New("no AWS region: use --region, the config file or AWS_REGION")
	}
	// Fail once, clearly, instead of once per service.
	if _, err := cfg.Credentials.Retrieve(ctx); err != nil {
		return awssdk.Config{}, fmt.Errorf("no usable AWS credentials: %w", err)
	}
	// Set after loading, so that the guard covers the scanners but not the
	// SDK's own sign-in calls (STS and SSO).
	cfg.APIOptions = append(cfg.APIOptions, func(s *middleware.Stack) error { return readOnlyGuard(s) })
	cfg.HTTPClient = newLimitedClient(cfg.HTTPClient, maxConcurrency)
	return cfg, nil
}

type limitedClient struct {
	next  awssdk.HTTPClient
	slots chan struct{}
}

func newLimitedClient(next awssdk.HTTPClient, n int) *limitedClient {
	if next == nil {
		next = http.DefaultClient
	}
	return &limitedClient{next: next, slots: make(chan struct{}, n)}
}

func (c *limitedClient) Do(r *http.Request) (*http.Response, error) {
	select {
	case c.slots <- struct{}{}:
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
	defer func() { <-c.slots }()
	return c.next.Do(r)
}

// Options selects optional work.
type Options struct {
	// Targets counts the registered targets of each load balancer. Only the
	// waste rules need it, and it costs several calls per load balancer.
	Targets bool
}

// NewScanners returns one scanner for every supported type.
func NewScanners(cfg awssdk.Config, opts Options) []Scanner {
	ec2Client := ec2.NewFromConfig(cfg)
	return []Scanner{
		&instanceScanner{ec2Client, cfg.Region},
		&securityGroupScanner{ec2Client, cfg.Region},
		&volumeScanner{ec2Client, cfg.Region},
		&addressScanner{ec2Client, cfg.Region},
		&bucketScanner{s3.NewFromConfig(cfg), cfg.Region},
		&loadBalancerScanner{elb.NewFromConfig(cfg), cfg.Region, opts.Targets},
	}
}
