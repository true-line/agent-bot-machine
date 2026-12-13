package daemon

import (
	"sync"
	"time"
)

// installTimeout bounds one apply or update, including the package
// manager's downloads.
const installTimeout = 30 * time.Minute

var installMu sync.Mutex

func installVerb(verb string) bool {
	return verb == "apply" || verb == "update"
}
