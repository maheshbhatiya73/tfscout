package aws

import (
	"context"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	elb "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

const maxTagARNs = 20 // AWS limit for one DescribeTags call.

type loadBalancerAPI interface {
	elb.DescribeLoadBalancersAPIClient
	elb.DescribeTargetGroupsAPIClient
	DescribeTargetHealth(context.Context, *elb.DescribeTargetHealthInput, ...func(*elb.Options)) (*elb.DescribeTargetHealthOutput, error)
	DescribeTags(context.Context, *elb.DescribeTagsInput, ...func(*elb.Options)) (*elb.DescribeTagsOutput, error)
}

type loadBalancerScanner struct {
	api     loadBalancerAPI
	region  string
	targets bool
}

func (s *loadBalancerScanner) Type() string { return model.TypeLB }

func (s *loadBalancerScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	var out []model.Resource
	pages := elb.NewDescribeLoadBalancersPaginator(s.api, &elb.DescribeLoadBalancersInput{})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, lb := range page.LoadBalancers {
			attrs := map[string]any{model.AttrSecurityGroups: model.SortedSet(lb.SecurityGroups)}
			if lb.Type != types.LoadBalancerTypeEnumGateway {
				attrs[model.AttrScheme] = string(lb.Scheme)
			}
			out = append(out, model.Resource{
				Type: s.Type(), ID: awssdk.ToString(lb.LoadBalancerArn), Region: s.region, Attributes: attrs,
			})
		}
	}

	failed := s.tags(ctx, out)
	if s.targets {
		failed = append(failed, s.countTargets(ctx, out)...)
	}
	if len(failed) > 0 {
		return out, &IncompleteError{failed}
	}
	return out, nil
}

func (s *loadBalancerScanner) tags(ctx context.Context, lbs []model.Resource) []model.NotChecked {
	index := make(map[string]int, len(lbs))
	arns := make([]string, len(lbs))
	for i, lb := range lbs {
		index[lb.ID], arns[i] = i, lb.ID
	}
	var failed []model.NotChecked
	for start := 0; start < len(arns); start += maxTagARNs {
		batch := arns[start:min(start+maxTagARNs, len(arns))]
		out, err := s.api.DescribeTags(ctx, &elb.DescribeTagsInput{ResourceArns: batch})
		if err != nil {
			for _, arn := range batch {
				failed = append(failed, model.NotChecked{Type: s.Type(), ID: arn, Field: "tags", Message: describe(err)})
			}
			continue
		}
		for _, d := range out.TagDescriptions {
			i, ok := index[awssdk.ToString(d.ResourceArn)]
			if !ok {
				continue
			}
			tags := make(map[string]string, len(d.Tags))
			for _, t := range d.Tags {
				tags[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
			}
			lbs[i].Tags = tags
		}
	}
	return failed
}

func (s *loadBalancerScanner) countTargets(ctx context.Context, lbs []model.Resource) []model.NotChecked {
	errs := make([]error, len(lbs))
	forEach(len(lbs), func(i int) {
		var n int64
		if n, errs[i] = s.targetCount(ctx, lbs[i].ID); errs[i] == nil {
			lbs[i].Attributes[model.AttrRegisteredTargets] = n
		}
	})
	var failed []model.NotChecked
	for i, err := range errs {
		if err != nil {
			failed = append(failed, model.NotChecked{
				Type: s.Type(), ID: lbs[i].ID, Field: model.AttrRegisteredTargets, Message: describe(err),
			})
		}
	}
	return failed
}

func (s *loadBalancerScanner) targetCount(ctx context.Context, arn string) (int64, error) {
	var n int64
	pages := elb.NewDescribeTargetGroupsPaginator(s.api, &elb.DescribeTargetGroupsInput{LoadBalancerArn: &arn})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if errorCode(err) == "TargetGroupNotFound" {
			return n, nil // The load balancer has no target groups.
		}
		if err != nil {
			return 0, err
		}
		for _, tg := range page.TargetGroups {
			health, err := s.api.DescribeTargetHealth(ctx, &elb.DescribeTargetHealthInput{TargetGroupArn: tg.TargetGroupArn})
			if err != nil {
				return 0, err
			}
			n += int64(len(health.TargetHealthDescriptions))
		}
	}
	return n, nil
}
