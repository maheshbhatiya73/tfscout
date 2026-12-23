// Package cli defines the tfscout commands, flags and exit codes.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/maheshbhatiya73/tfscout/internal/aws"
	"github.com/maheshbhatiya73/tfscout/internal/compare"
	"github.com/maheshbhatiya73/tfscout/internal/config"
	"github.com/maheshbhatiya73/tfscout/internal/model"
	"github.com/maheshbhatiya73/tfscout/internal/report"
	"github.com/maheshbhatiya73/tfscout/internal/rules"
	"github.com/maheshbhatiya73/tfscout/internal/state"
)

// Exit codes. They are part of the public interface.
const (
	ExitOK       = 0 // Scan completed, nothing at or above --fail-on.
	ExitFindings = 1 // Scan completed, findings at or above --fail-on.
	ExitError    = 2 // Error or incomplete scan.
)

const defaultTimeout = 5 * time.Minute

// App holds everything the commands need from outside, so tests can replace it.
type App struct {
	Version string
	In      io.Reader
	Out     io.Writer
	Err     io.Writer
	// Connect returns the scanners and the region that will be scanned.
	Connect func(ctx context.Context, region, profile string, opts aws.Options) ([]aws.Scanner, string, error)
}

// ConnectAWS is the real implementation of App.Connect.
func ConnectAWS(ctx context.Context, region, profile string, opts aws.Options) ([]aws.Scanner, string, error) {
	cfg, err := aws.LoadConfig(ctx, region, profile)
	if err != nil {
		return nil, "", err
	}
	return aws.NewScanners(cfg, opts), cfg.Region, nil
}

type options struct {
	states  []string
	region  string
	profile string
	output  string
	failOn  string
	config  string
	timeout time.Duration
}

// Run executes the command line and returns the exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	code := ExitOK
	root := a.root(&code)
	root.SetArgs(args)
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	if err := root.ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintln(a.Err, "Error:", err)
		return ExitError
	}
	return code
}

func (a *App) root(code *int) *cobra.Command {
	root := &cobra.Command{
		Use:   "tfscout",
		Short: "Compare Terraform state with a real AWS account",
		Long: `tfscout finds drift, resources missing from Terraform, and unused resources.
It is read-only: it never changes anything in AWS.

Exit codes:
  0  scan completed, nothing at or above --fail-on
  1  scan completed, findings at or above --fail-on
  2  error or incomplete scan`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(
		a.command(code, "scan", "Find drift between Terraform state and AWS",
			`  terraform show -json > state.json
  tfscout scan --state state.json --region ap-south-1

  # Without writing the state to disk
  terraform show -json | tfscout scan --state -`, true, a.scan),
		a.command(code, "unmanaged", "Find AWS resources that are not in Terraform",
			`  tfscout unmanaged --state network.json --state app.json
  tfscout unmanaged --state state.json --output import > imports.tf`, true, a.unmanaged),
		a.command(code, "waste", "Find unused AWS resources (no state needed)",
			`  tfscout waste --region ap-south-1`, false, a.waste),
		&cobra.Command{
			Use: "version", Short: "Print the version", Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "tfscout", a.Version)
				return err
			},
		},
	)
	return root
}

type runFunc func(ctx context.Context, o options, cfg config.Config) (report.Report, error)

func (a *App) command(code *int, name, short, example string, needsState bool, run runFunc) *cobra.Command {
	var o options
	formats := []string{report.Table, report.JSON}
	if name == "unmanaged" {
		formats = append(formats, report.Import)
	}
	cmd := &cobra.Command{
		Use: name, Short: short, Example: example, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !contains(formats, o.output) {
				return fmt.Errorf("invalid --output %q for %s: use %s", o.output, name, strings.Join(formats, " or "))
			}
			var failOn model.Severity
			if o.failOn != "" {
				var err error
				if failOn, err = model.ParseSeverity(o.failOn); err != nil {
					return fmt.Errorf("--fail-on: %w", err)
				}
			}
			cfg, err := config.Load(o.config, cmd.Flags().Changed("config"))
			if err != nil {
				return err
			}
			if o.region == "" {
				o.region = cfg.Region
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), o.timeout)
			defer cancel()
			rep, err := run(ctx, o, cfg)
			if err != nil {
				return err
			}
			if err := rep.Write(cmd.OutOrStdout(), o.output); err != nil {
				return fmt.Errorf("write report: %w", err)
			}
			switch {
			case !rep.Complete:
				// A partial result must not look like a pass or a normal failure.
				*code = ExitError
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Error: incomplete scan, %d item(s) not checked\n", len(rep.NotChecked))
			case failOn != "" && rep.Fails(failOn):
				*code = ExitFindings
			}
			return nil
		},
	}
	f := cmd.Flags()
	if needsState {
		f.StringArrayVar(&o.states, "state", nil, `state file from "terraform show -json"; can be repeated; "-" reads stdin`)
		_ = cmd.MarkFlagRequired("state")
	}
	f.StringVar(&o.region, "region", "", "AWS region (default: config file, then AWS settings)")
	f.StringVar(&o.profile, "profile", "", "AWS profile")
	f.StringVarP(&o.output, "output", "o", report.Table, "output format: "+strings.Join(formats, ", "))
	f.StringVar(&o.failOn, "fail-on", "", "exit with code 1 for findings at or above: low, medium, high")
	f.StringVar(&o.config, "config", config.DefaultPath, "config file")
	f.DurationVar(&o.timeout, "timeout", defaultTimeout, "time limit for the whole scan")
	return cmd
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// collect runs the scanners whose type is wanted and not ignored.
func (a *App) collect(ctx context.Context, o options, cfg config.Config, opts aws.Options, wanted func(string) bool) (aws.Result, string, error) {
	scanners, region, err := a.Connect(ctx, o.region, o.profile, opts)
	if err != nil {
		return aws.Result{}, "", err
	}
	var use []aws.Scanner
	for _, s := range scanners {
		if wanted(s.Type()) && !cfg.Ignore.MatchType(s.Type()) {
			use = append(use, s)
		}
	}
	res := aws.ScanAll(ctx, use)
	if errors.Is(ctx.Err(), context.Canceled) {
		return aws.Result{}, "", errors.New("cancelled")
	}
	return res, region, nil
}

func (a *App) scan(ctx context.Context, o options, cfg config.Config) (report.Report, error) {
	st, err := state.Load(o.states, a.In)
	if err != nil {
		return report.Report{}, err
	}
	types := map[string]bool{}
	for _, r := range st.Resources {
		types[r.Type] = true
	}
	res, region, err := a.collect(ctx, o, cfg, aws.Options{}, func(t string) bool { return types[t] })
	if err != nil {
		return report.Report{}, err
	}
	expected, skipped := st.InRegion(region)
	expected, live := dropIgnored(cfg.Ignore, expected, res.Resources)
	findings := compare.Drift(expected, live, res.Checked)
	rules.Rate(findings)

	var warnings []string
	if len(st.Resources) == 0 {
		warnings = append(warnings, "the state has no resources of a supported type")
	}
	if skipped > 0 {
		warnings = append(warnings, fmt.Sprintf("%d resource(s) in state belong to another region and were skipped", skipped))
	}
	missing := 0
	for _, f := range findings {
		if f.Kind == model.KindMissing {
			missing++
		}
	}
	if missing > 1 && missing == len(expected) {
		warnings = append(warnings, "every resource in state is missing from AWS; check that --profile and --region match the state")
	}
	return report.New("scan", region, findings, res.NotChecked, warnings), nil
}

func (a *App) unmanaged(ctx context.Context, o options, cfg config.Config) (report.Report, error) {
	st, err := state.Load(o.states, a.In)
	if err != nil {
		return report.Report{}, err
	}
	res, region, err := a.collect(ctx, o, cfg, aws.Options{}, model.Supported)
	if err != nil {
		return report.Report{}, err
	}
	var findings []model.Finding
	for _, f := range compare.Unmanaged(res.Resources, st.Managed, cfg.IncludeDefaultSecurityGroups) {
		if !cfg.Ignore.Match(f.Resource) {
			findings = append(findings, f)
		}
	}
	rules.Rate(findings)
	return report.New("unmanaged", region, findings, res.NotChecked, []string{
		"this list is only correct if every state file for the account was given with --state",
	}), nil
}

func (a *App) waste(ctx context.Context, o options, cfg config.Config) (report.Report, error) {
	hasRule := map[string]bool{
		model.TypeInstance: true, model.TypeEBSVolume: true, model.TypeEIP: true, model.TypeLB: true,
	}
	res, region, err := a.collect(ctx, o, cfg, aws.Options{Targets: true}, func(t string) bool { return hasRule[t] })
	if err != nil {
		return report.Report{}, err
	}
	_, live := dropIgnored(cfg.Ignore, nil, res.Resources)
	findings := rules.Waste(live)
	rules.Rate(findings)
	return report.New("waste", region, findings, res.NotChecked, nil), nil
}

// dropIgnored removes a resource from both lists if either copy is ignored,
// because an ignore tag may exist only in state or only in AWS.
func dropIgnored(ig config.Ignore, expected, live []model.Resource) (e, l []model.Resource) {
	ignored := map[model.Key]bool{}
	for _, list := range [][]model.Resource{expected, live} {
		for _, r := range list {
			if ig.Match(r) {
				ignored[r.Key()] = true
			}
		}
	}
	keep := func(in []model.Resource) []model.Resource {
		var out []model.Resource
		for _, r := range in {
			if !ignored[r.Key()] {
				out = append(out, r)
			}
		}
		return out
	}
	return keep(expected), keep(live)
}
