package aws

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/aws/smithy-go"

	"github.com/maheshbhatiya73/tfscout/internal/model"
)

// Scanner reads every resource of one Terraform type.
//
// Scan may return resources together with an *IncompleteError. The resources
// are then valid, but some of their fields could not be read.
type Scanner interface {
	Type() string
	Scan(ctx context.Context) ([]model.Resource, error)
}

// IncompleteError lists the parts of a scan that failed.
type IncompleteError struct{ Items []model.NotChecked }

func (e *IncompleteError) Error() string {
	return fmt.Sprintf("%d item(s) could not be checked", len(e.Items))
}

// Result is the combined output of several scanners.
type Result struct {
	Resources  []model.Resource
	Checked    map[string]bool // types that were listed successfully
	NotChecked []model.NotChecked
}

// ScanAll runs the scanners in parallel. One failing scanner does not stop the
// others: its type is recorded as not checked.
func ScanAll(ctx context.Context, scanners []Scanner) Result {
	type output struct {
		resources []model.Resource
		err       error
	}
	outputs := make([]output, len(scanners))
	forEach(len(scanners), func(i int) {
		r, err := scanners[i].Scan(ctx)
		outputs[i] = output{r, err}
	})

	res := Result{Checked: map[string]bool{}}
	for i, out := range outputs {
		var partial *IncompleteError
		switch {
		case out.err == nil:
		case errors.As(out.err, &partial):
			res.NotChecked = append(res.NotChecked, partial.Items...)
		default:
			res.NotChecked = append(res.NotChecked, model.NotChecked{
				Type: scanners[i].Type(), Message: describe(out.err),
			})
			continue // A half-read list would make resources look missing.
		}
		res.Checked[scanners[i].Type()] = true
		res.Resources = append(res.Resources, out.resources...)
	}
	return res
}

// forEach calls fn for 0..n-1 with a limited number of goroutines.
func forEach(n int, fn func(i int)) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(n, maxConcurrency) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				fn(i)
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func errorCode(err error) string {
	var api smithy.APIError
	if errors.As(err, &api) {
		return api.ErrorCode()
	}
	return ""
}

// describe turns an SDK error into one short line.
func describe(err error) string {
	action := ""
	var op *smithy.OperationError
	if errors.As(err, &op) {
		action = op.Service() + ":" + op.Operation()
		if a, ok := readOnlyActions[action]; ok {
			action = a
		}
	}
	switch code := errorCode(err); code {
	case "":
		return err.Error()
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError":
		return "permission denied: " + action
	case "Throttling", "ThrottlingException", "RequestLimitExceeded", "SlowDown", "TooManyRequestsException":
		return "AWS rate limit reached: " + action
	default:
		var api smithy.APIError
		errors.As(err, &api)
		return fmt.Sprintf("%s failed: %s: %s", action, code, api.ErrorMessage())
	}
}
