package aws

import (
	"context"
	"fmt"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/smithy-go/middleware"
)

// readOnlyActions lists every AWS call tfscout may make, with the IAM action
// that allows it. examples/iam-policy.json must match; a test checks this.
var readOnlyActions = map[string]string{
	"EC2:DescribeInstances":      "ec2:DescribeInstances",
	"EC2:DescribeSecurityGroups": "ec2:DescribeSecurityGroups",
	"EC2:DescribeVolumes":        "ec2:DescribeVolumes",
	"EC2:DescribeAddresses":      "ec2:DescribeAddresses",

	"Elastic Load Balancing v2:DescribeLoadBalancers": "elasticloadbalancing:DescribeLoadBalancers",
	"Elastic Load Balancing v2:DescribeTargetGroups":  "elasticloadbalancing:DescribeTargetGroups",
	"Elastic Load Balancing v2:DescribeTargetHealth":  "elasticloadbalancing:DescribeTargetHealth",
	"Elastic Load Balancing v2:DescribeTags":          "elasticloadbalancing:DescribeTags",

	"S3:ListBuckets":          "s3:ListAllMyBuckets",
	"S3:GetBucketLocation":    "s3:GetBucketLocation",
	"S3:GetBucketTagging":     "s3:GetBucketTagging",
	"S3:GetBucketVersioning":  "s3:GetBucketVersioning",
	"S3:GetPublicAccessBlock": "s3:GetBucketPublicAccessBlock",
	"S3:GetBucketEncryption":  "s3:GetEncryptionConfiguration",
}

// readOnlyGuard stops any call that is not in readOnlyActions before it is
// sent. It protects the user if a future change adds a write call by mistake.
func readOnlyGuard(stack *middleware.Stack) error {
	return stack.Initialize.Add(middleware.InitializeMiddlewareFunc("TfscoutReadOnly",
		func(ctx context.Context, in middleware.InitializeInput, next middleware.InitializeHandler) (
			middleware.InitializeOutput, middleware.Metadata, error,
		) {
			op := awsmiddleware.GetServiceID(ctx) + ":" + awsmiddleware.GetOperationName(ctx)
			if _, ok := readOnlyActions[op]; !ok {
				return middleware.InitializeOutput{}, middleware.Metadata{},
					fmt.Errorf("blocked AWS call %s: tfscout only makes read-only calls", op)
			}
			return next.HandleInitialize(ctx, in)
		}), middleware.After)
}
