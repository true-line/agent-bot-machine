package daemon

func defaultsHook() func(Request) Response {
	return func(req Request) Response { return handleDefaults(req, runDefaults) }
}
