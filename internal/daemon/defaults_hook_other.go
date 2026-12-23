//go:build !darwin

package daemon

// defaultsHook is nil off macOS, so the verb is refused as unimplemented.
func defaultsHook() func(Request) Response { return nil }

func relaunchHook() func(Request) Response { return nil }
