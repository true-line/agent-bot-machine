//go:build !darwin

package purge

import "errors"

var errDarwin = errors.New("complete removal is supported on macOS")

// Inspect is macOS only.
func Inspect(string) (Inventory, error) { return Inventory{}, errDarwin }

// Elevate is macOS only.
func Elevate(string) error { return errDarwin }

// Root is macOS only.
func Root(string, string) error { return errDarwin }

// User is macOS only.
func User(string, string) error { return errDarwin }

// HQFormula is macOS only.
func HQFormula(string, []string) error { return errDarwin }

// Finish is macOS only.
func Finish(string, string, []string) error { return errDarwin }
