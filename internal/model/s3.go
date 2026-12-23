package model

// EncryptionAES256 is the encryption AWS applies to every bucket by default.
const EncryptionAES256 = "AES256"

// PublicAccessBlock holds the four S3 public access settings.
type PublicAccessBlock struct {
	BlockPublicACLs       bool `json:"block_public_acls"`
	BlockPublicPolicy     bool `json:"block_public_policy"`
	IgnorePublicACLs      bool `json:"ignore_public_acls"`
	RestrictPublicBuckets bool `json:"restrict_public_buckets"`
}

// PublicAccessSettings is the number of settings in PublicAccessBlock.
const PublicAccessSettings = 4

// Enabled returns the names of the settings that are on.
func (p PublicAccessBlock) Enabled() []string {
	out := []string{}
	for _, s := range []struct {
		name string
		on   bool
	}{
		{"block_public_acls", p.BlockPublicACLs},
		{"block_public_policy", p.BlockPublicPolicy},
		{"ignore_public_acls", p.IgnorePublicACLs},
		{"restrict_public_buckets", p.RestrictPublicBuckets},
	} {
		if s.on {
			out = append(out, s.name)
		}
	}
	return out
}

// Encryption formats a bucket's default encryption.
func Encryption(algorithm, kmsKey string) string {
	if kmsKey == "" {
		return algorithm
	}
	return algorithm + " " + kmsKey
}
