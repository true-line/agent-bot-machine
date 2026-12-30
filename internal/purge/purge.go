// Package purge removes everything Machine and the pilot HQ leave on a Mac
// outside their Homebrew kegs: launchd jobs, the HQ service account, keys,
// secrets, receipts and state. "managed-machine uninstall --all" is its only
// caller. Software Machine installed on request is never touched.
package purge

import (
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Names the pilot HQ (agent-bot-hq core/service.mjs) installs under.
const (
	hqLabel = "ai.true-line.agent-bot-hq-core"
	hqPlist = "/Library/LaunchDaemons/" + hqLabel + ".plist"
	hqCode  = "/Library/Application Support/agent-bot-hq"
	// HQ's login helper, which launchd runs in every desktop login, and the
	// folder with the socket it uses to reach HQ.
	hqSessionLabel = "ai.true-line.agent-bot-hq-session"
	hqSessionPlist = "/Library/LaunchAgents/" + hqSessionLabel + ".plist"
	hqSessionDir   = "/var/agent-bot-hq-session"
	hqAccount      = "_agent-bot-hq"
	hqHome         = "/var/agent-bot-hq"
	hqRole         = "Agent Bot HQ"
	hqFormula      = "agent-bot-hq"
	// appDir holds root's copy of the app macOS names Machine's service after.
	appDir = "/Library/Application Support/agent-bot-machine"
	// receiptStore holds root's record of applied account plans.
	receiptStore = "/private/var/db/managed-machine"
	// keydService prefixes every login keychain item agent-bot-keyd makes.
	keydService = "agent-bot.keyd"
)

// Inventory names what a purge destroys that cannot be made again.
type Inventory struct {
	Secrets  []string
	KeydKeys []string
	Kept     []string
}

// Warning is what the person reads before confirming.
func (i Inventory) Warning() string {
	var b strings.Builder
	b.WriteString("This removes Agent-Bot Machine and Agent-Bot HQ completely: both services, the " +
		hqAccount + " account, pairing, keys, receipts and state.\n")
	if len(i.Secrets) > 0 {
		b.WriteString("\nThese stored secrets will be destroyed and cannot be recovered:\n")
		for _, s := range i.Secrets {
			b.WriteString("  " + s + "\n")
		}
	} else {
		b.WriteString("\nMachine holds no stored secrets.\n")
	}
	if len(i.KeydKeys) > 0 {
		b.WriteString("\nThese keys agent-bot-keyd holds in the login keychain will be destroyed:\n")
		for _, k := range i.KeydKeys {
			b.WriteString("  " + k + "\n")
		}
	}
	b.WriteString("\nPackages Machine installed for you stay installed.\n")
	if len(i.Kept) > 0 {
		b.WriteString("These also stay, because Machine's fleet setup shares them with your shell and accounts:\n")
		for _, k := range i.Kept {
			b.WriteString("  " + k + "\n")
		}
	}
	return b.String()
}

// personUIDs reads `dscl . -list /Users UniqueID` for the accounts people
// sign in with; macOS keeps service accounts below 500.
func personUIDs(list string) []string {
	var uids []string
	for _, line := range strings.Split(list, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			if uid, err := strconv.Atoi(f[1]); err == nil && uid >= 500 {
				uids = append(uids, f[1])
			}
		}
	}
	return uids
}

type keychainItem struct{ service, account string }

var keychainAttr = regexp.MustCompile(`^\s+"(svce|acct)"<blob>="(.*)"$`)

// keychainItems reads the generic passwords in `security dump-keychain`
// output, which carries attributes only, never secret values.
func keychainItems(dump string) []keychainItem {
	var items []keychainItem
	var item keychainItem
	generic := false
	flush := func() {
		if generic && item.service != "" {
			items = append(items, item)
		}
		item, generic = keychainItem{}, false
	}
	for _, line := range strings.Split(dump, "\n") {
		if strings.HasPrefix(line, "keychain: ") {
			flush()
			continue
		}
		if strings.HasPrefix(line, "class: ") {
			generic = strings.TrimPrefix(line, "class: ") == `"genp"`
			continue
		}
		if m := keychainAttr.FindStringSubmatch(line); m != nil {
			if m[1] == "svce" {
				item.service = m[2]
			} else {
				item.account = m[2]
			}
		}
	}
	flush()
	return items
}

func keydItems(items []keychainItem) []keychainItem {
	var out []keychainItem
	for _, i := range items {
		if i.service == keydService || strings.HasPrefix(i.service, keydService+".") {
			out = append(out, i)
		}
	}
	return out
}

// userPaths are Machine's own directories in the administrator's account.
func userPaths(home, prefix string) []string {
	return []string{
		filepath.Join(home, ".config", "agent-machine"),
		filepath.Join(home, ".local", "state", "agent-bot", "keyd"),
		filepath.Join(home, "Library", "Application Support", "managed-machine"),
		filepath.Join(prefix, "var", "agent-machine"),
		// Where people were told to move it when its key had no private key.
		filepath.Join(prefix, "var", "agent-machine.old"),
	}
}

// fleetPaths belong to the optional fleet setup scripts. Commands on the
// person's PATH and their shell files link into them.
func fleetPaths(home string) []string {
	return []string{
		filepath.Join(home, ".config", "managed-machine"),
		filepath.Join(home, ".local", "share", "managed-machine"),
		"/Library/Application Support/managed-machine",
	}
}

// crashReports are glob patterns for what macOS files in the account when
// one of Machine's programs crashes.
func crashReports(home string) []string {
	var out []string
	for _, name := range []string{"managed-machine", "agent-bot-keyd"} {
		out = append(out,
			filepath.Join(home, "Library", "Logs", "DiagnosticReports", name+"-*.ips"),
			filepath.Join(home, "Library", "Application Support", "CrashReporter", name+"_*.plist"))
	}
	return out
}

// homebrewTraces are glob patterns for what brew uninstall leaves behind.
func homebrewTraces(home, prefix string) []string {
	cache := filepath.Join(home, "Library", "Caches", "Homebrew")
	var out []string
	for _, name := range []string{"managed-machine", "agent-bot-machine", hqFormula} {
		out = append(out,
			filepath.Join(cache, name+"--*"),
			// One of + , - . _ next: a class may not start with "-".
			filepath.Join(cache, "downloads", "*--"+name+"[+-._]*"),
			filepath.Join(home, "Library", "Logs", "Homebrew", name),
			filepath.Join(prefix, "var", "homebrew", "locks", name+"*.lock"))
	}
	return out
}
