package aws

import (
	"context"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

type bucketAPI interface {
	s3.ListBucketsAPIClient
	GetBucketLocation(context.Context, *s3.GetBucketLocationInput, ...func(*s3.Options)) (*s3.GetBucketLocationOutput, error)
	GetBucketTagging(context.Context, *s3.GetBucketTaggingInput, ...func(*s3.Options)) (*s3.GetBucketTaggingOutput, error)
	GetBucketVersioning(context.Context, *s3.GetBucketVersioningInput, ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetPublicAccessBlock(context.Context, *s3.GetPublicAccessBlockInput, ...func(*s3.Options)) (*s3.GetPublicAccessBlockOutput, error)
	GetBucketEncryption(context.Context, *s3.GetBucketEncryptionInput, ...func(*s3.Options)) (*s3.GetBucketEncryptionOutput, error)
}

type bucketScanner struct {
	api    bucketAPI
	region string
}

func (s *bucketScanner) Type() string { return model.TypeS3Bucket }

func (s *bucketScanner) Scan(ctx context.Context) ([]model.Resource, error) {
	type item struct {
		name, region string
		resource     *model.Resource
		notChecked   []model.NotChecked
	}
	var items []item
	pages := s3.NewListBucketsPaginator(s.api, &s3.ListBucketsInput{
		BucketRegion: awssdk.String(s.region),
		MaxBuckets:   awssdk.Int32(1000),
	})
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, b := range page.Buckets {
			items = append(items, item{name: awssdk.ToString(b.Name), region: awssdk.ToString(b.BucketRegion)})
		}
	}

	forEach(len(items), func(i int) {
		it := &items[i]
		if it.region == "" {
			var err error
			if it.region, err = s.location(ctx, it.name); err != nil {
				it.notChecked = append(it.notChecked, model.NotChecked{
					Type: s.Type(), ID: it.name, Field: "region", Message: describe(err),
				})
				// Keep the bucket, so that it is not reported as missing.
				it.resource = &model.Resource{Type: s.Type(), ID: it.name}
				return
			}
		}
		if it.region == s.region {
			it.resource, it.notChecked = s.settings(ctx, it.name)
		}
	})

	var out []model.Resource
	var failed []model.NotChecked
	for _, it := range items {
		if it.resource != nil {
			out = append(out, *it.resource)
		}
		failed = append(failed, it.notChecked...)
	}
	if len(failed) > 0 {
		return out, &IncompleteError{failed}
	}
	return out, nil
}

func (s *bucketScanner) location(ctx context.Context, bucket string) (string, error) {
	out, err := s.api.GetBucketLocation(ctx, &s3.GetBucketLocationInput{Bucket: &bucket})
	if err != nil {
		return "", err
	}
	switch loc := string(out.LocationConstraint); loc {
	case "": // S3 returns nothing for its oldest region.
		return "us-east-1", nil
	case "EU":
		return "eu-west-1", nil
	default:
		return loc, nil
	}
}

// settings reads each setting on its own, so that one denied call does not
// hide the others. It returns nil if the bucket was deleted during the scan.
func (s *bucketScanner) settings(ctx context.Context, bucket string) (*model.Resource, []model.NotChecked) {
	r := &model.Resource{Type: s.Type(), ID: bucket, Region: s.region, Attributes: map[string]any{}}
	var failed []model.NotChecked
	deleted := false

	// read stores a setting. absentCode is the error S3 uses for "not configured".
	read := func(field, absentCode string, absent func(), get func() error) {
		err := get()
		switch code := errorCode(err); {
		case err == nil:
		case absentCode != "" && code == absentCode:
			absent()
		case code == "NoSuchBucket":
			deleted = true
		default:
			failed = append(failed, model.NotChecked{Type: s.Type(), ID: bucket, Field: field, Message: describe(err)})
		}
	}

	read("tags", "NoSuchTagSet", func() { r.Tags = map[string]string{} }, func() error {
		out, err := s.api.GetBucketTagging(ctx, &s3.GetBucketTaggingInput{Bucket: &bucket})
		if err != nil {
			return err
		}
		r.Tags = make(map[string]string, len(out.TagSet))
		for _, t := range out.TagSet {
			r.Tags[awssdk.ToString(t.Key)] = awssdk.ToString(t.Value)
		}
		return nil
	})
	read(model.AttrVersioning, "", nil, func() error {
		out, err := s.api.GetBucketVersioning(ctx, &s3.GetBucketVersioningInput{Bucket: &bucket})
		if err != nil {
			return err
		}
		status := string(out.Status)
		if status == "" {
			status = "Disabled" // Never enabled; same word as Terraform.
		}
		r.Attributes[model.AttrVersioning] = status
		return nil
	})
	read(model.AttrPublicAccess, "NoSuchPublicAccessBlockConfiguration",
		func() { r.Attributes[model.AttrPublicAccess] = []string{} }, func() error {
			out, err := s.api.GetPublicAccessBlock(ctx, &s3.GetPublicAccessBlockInput{Bucket: &bucket})
			if err != nil {
				return err
			}
			var p model.PublicAccessBlock
			if c := out.PublicAccessBlockConfiguration; c != nil {
				p = model.PublicAccessBlock{
					BlockPublicACLs:       awssdk.ToBool(c.BlockPublicAcls),
					BlockPublicPolicy:     awssdk.ToBool(c.BlockPublicPolicy),
					IgnorePublicACLs:      awssdk.ToBool(c.IgnorePublicAcls),
					RestrictPublicBuckets: awssdk.ToBool(c.RestrictPublicBuckets),
				}
			}
			r.Attributes[model.AttrPublicAccess] = p.Enabled()
			return nil
		})
	read(model.AttrEncryption, "ServerSideEncryptionConfigurationNotFoundError",
		func() { r.Attributes[model.AttrEncryption] = "none" }, func() error {
			out, err := s.api.GetBucketEncryption(ctx, &s3.GetBucketEncryptionInput{Bucket: &bucket})
			if err != nil {
				return err
			}
			r.Attributes[model.AttrEncryption] = "none"
			if c := out.ServerSideEncryptionConfiguration; c != nil {
				for _, rule := range c.Rules {
					if d := rule.ApplyServerSideEncryptionByDefault; d != nil {
						r.Attributes[model.AttrEncryption] = model.Encryption(
							string(d.SSEAlgorithm), awssdk.ToString(d.KMSMasterKeyID))
						break
					}
				}
			}
			return nil
		})

	if deleted {
		return nil, nil
	}
	return r, failed
}
