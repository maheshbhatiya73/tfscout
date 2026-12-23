// Package state reads the output of "terraform show -json".
//
// State can contain secrets in plain text. Only the fields declared in the
// structs of this package are ever decoded, and no error includes state content.
package state

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// State is the merged content of one or more state files.
type State struct {
	Resources []model.Resource
	// Managed holds every resource that Terraform controls, including some,
	// such as root volumes, that have no Terraform resource of their own.
	Managed map[model.Key]bool
}

type document struct {
	FormatVersion string          `json:"format_version"`
	Values        *values         `json:"values"`
	PlannedValues json.RawMessage `json:"planned_values"`
	Serial        *int64          `json:"serial"` // only in raw .tfstate files
}

type values struct {
	RootModule module `json:"root_module"`
}

type module struct {
	Resources    []resource `json:"resources"`
	ChildModules []module   `json:"child_modules"`
}

type resource struct {
	Address string          `json:"address"`
	Mode    string          `json:"mode"`
	Type    string          `json:"type"`
	Values  json.RawMessage `json:"values"`
}

// Load reads and merges state files. The path "-" reads standard input.
func Load(paths []string, stdin io.Reader) (*State, error) {
	b := newBuilder()
	usedStdin := false
	for _, p := range paths {
		var data []byte
		var err error
		if p == "-" {
			if usedStdin {
				return nil, errors.New(`state "-" can only be given once`)
			}
			usedStdin = true
			data, err = io.ReadAll(stdin)
		} else {
			data, err = os.ReadFile(p) //nolint:gosec // The user chooses the path.
		}
		if err != nil {
			return nil, fmt.Errorf("read state: %w", err)
		}
		if err := b.addFile(data); err != nil {
			return nil, fmt.Errorf("state %s: %w", p, err)
		}
	}
	return b.build(), nil
}

func (b *builder) addFile(data []byte) error {
	var doc document
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("not valid JSON from \"terraform show -json\": %w", err)
	}
	switch {
	case doc.FormatVersion == "" && doc.Serial != nil:
		return errors.New("this is a raw .tfstate file; create the input with \"terraform show -json > state.json\"")
	case doc.FormatVersion == "":
		return errors.New("format_version is missing; create the input with \"terraform show -json > state.json\"")
	case doc.PlannedValues != nil:
		return errors.New("this is a plan, not state; run \"terraform show -json\" without a plan file")
	}
	if major, _, _ := strings.Cut(doc.FormatVersion, "."); major != "0" && major != "1" {
		return fmt.Errorf("unsupported format_version %q", doc.FormatVersion)
	}
	if doc.Values == nil {
		return nil // An empty state has no values.
	}
	return b.addModule(doc.Values.RootModule)
}

func (b *builder) addModule(m module) error {
	for _, r := range m.Resources {
		if r.Mode != "managed" {
			continue // Data sources are read, not managed.
		}
		add, ok := decoders[r.Type]
		if !ok {
			continue
		}
		if err := add(b, r); err != nil {
			return fmt.Errorf("%s: %w", r.Address, err)
		}
	}
	for _, c := range m.ChildModules {
		if err := b.addModule(c); err != nil {
			return err
		}
	}
	return nil
}

// InRegion returns the resources in a region and the number left out. A
// resource whose region is unknown is kept.
func (s *State) InRegion(region string) (in []model.Resource, skipped int) {
	for _, r := range s.Resources {
		if r.Region != "" && r.Region != region {
			skipped++
			continue
		}
		in = append(in, r)
	}
	return in, skipped
}

var zoneRegion = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+`)

// common holds the fields shared by most AWS resources.
type common struct {
	ID               string            `json:"id"`
	ARN              string            `json:"arn"`
	Region           string            `json:"region"`
	AvailabilityZone string            `json:"availability_zone"`
	Tags             map[string]string `json:"tags"`
	TagsAll          map[string]string `json:"tags_all"`
}

func (c common) region() string {
	if c.Region != "" {
		return c.Region
	}
	// arn:partition:service:region:account:resource
	if p := strings.SplitN(c.ARN, ":", 6); len(p) == 6 && p[3] != "" {
		return p[3]
	}
	return zoneRegion.FindString(c.AvailabilityZone)
}

func (c common) resource(resourceType, address string) model.Resource {
	tags := c.TagsAll // Includes provider default_tags.
	if tags == nil {
		tags = c.Tags
	}
	return model.Resource{
		Type: resourceType, ID: c.ID, Address: address, Region: c.region(),
		Tags: tags, Attributes: map[string]any{},
	}
}
