package daemon

import "github.com/qwts/managed-machine/internal/macdefaults"

func defaultsHook() func(Request) Response {
	return func(req Request) Response { return handleDefaults(req, macdefaults.Run) }
}

func relaunchHook() func(Request) Response {
	return func(req Request) Response { return handleRelaunch(req, macdefaults.Quit) }
}
