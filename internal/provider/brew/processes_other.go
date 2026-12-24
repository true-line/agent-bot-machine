//go:build !darwin

package brew

func runningExecutables() ([]string, error) { return nil, ErrUnsupported }
