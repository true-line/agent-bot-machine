//go:build !windows

package members

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// macOS keeps accounts in Directory Services. This file reads and creates
// them through dscl, and reads the environment of the processes above an
// apply through ps, because there is no /proc. The parsing is plain Go and
// is tested on every platform; the programs run only on macOS.
const (
	dsclPath = "/usr/bin/dscl"
	psPath   = "/bin/ps"
	// Role accounts on macOS have ids below 500. This tool takes the first
	// id from 300 to 399 that no account and no group uses.
	darwinIDFirst = 300
	darwinIDLast  = 399
)

// runOutput runs a program with the fixed root environment and returns what
// it printed. Tests replace it.
var runOutput = func(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = rootEnv
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

// parseDsclAttr reads the output of `dscl . -read <record> <attr>`. dscl
// prints "Attr: value", or "Attr:" and the value on the next line when the
// value has a space, or "No such key: Attr".
func parseDsclAttr(out, attr string) (string, bool) {
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	for i, line := range lines {
		rest, ok := strings.CutPrefix(strings.TrimPrefix(line, "dsAttrTypeNative:"), attr+":")
		if !ok {
			continue
		}
		if v := strings.TrimSpace(rest); v != "" {
			return v, true
		}
		var more []string
		for _, l := range lines[i+1:] {
			if !strings.HasPrefix(l, " ") {
				break
			}
			more = append(more, strings.TrimSpace(l))
		}
		return strings.Join(more, " "), true
	}
	return "", false
}

// dsclAttr returns one attribute of one record. found is false when the
// record or the attribute does not exist.
func dsclAttr(record, attr string) (value string, found bool, err error) {
	out, err := runOutput(dsclPath, ".", "-read", record, attr)
	if err != nil {
		if strings.Contains(out, "eDSRecordNotFound") {
			return "", false, nil
		}
		return "", false, fmt.Errorf("dscl -read %s %s: %v: %s", record, attr, err, strings.TrimSpace(out))
	}
	value, found = parseDsclAttr(out, attr)
	return value, found, nil
}

// parseDsclList reads `dscl . -list <path> <attr>`: one record per line,
// the name and then the value. A record without the attribute has no value
// and still reserves its name.
func parseDsclList(out string) map[string]string {
	records := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 1 {
			records[f[0]] = ""
		} else if len(f) >= 2 {
			records[f[0]] = f[len(f)-1]
		}
	}
	return records
}

func dsclList(path, attr string) (map[string]string, error) {
	out, err := runOutput(dsclPath, ".", "-list", path, attr)
	if err != nil {
		return nil, fmt.Errorf("dscl -list %s %s: %v: %s", path, attr, err, strings.TrimSpace(out))
	}
	return parseDsclList(out), nil
}

// darwinAutomaticGroup reports a group macOS puts every local account in.
// Being in one says nothing about who an account shares with.
func darwinAutomaticGroup(name string) bool {
	switch name {
	case "everyone", "localaccounts", "netaccounts", "_lpoperator":
		// _lpoperator nests localaccounts and netaccounts.
		return true
	}
	return strings.HasPrefix(name, "com.apple.")
}

// Keep administrative and HQ memberships visible to the account privacy check,
// even on hosts with customized directory-service group inheritance.
func darwinReportGroup(name string, harnessHome, sharedWithNobody bool) bool {
	return darwinProtectedGroup(name) || (!sharedWithNobody && (harnessHome || !darwinAutomaticGroup(name)))
}

// darwinSharing fills in who shares an account's primary group, which
// other groups it is in, and its shell.
func darwinSharing(a *Account) error {
	// Use the host's nobody account as a baseline for inherited memberships.
	nobodyGroups := map[string]bool{}
	if nobody, err := user.Lookup("nobody"); err == nil {
		if ids, err := nobody.GroupIds(); err == nil {
			for _, id := range ids {
				if g, err := user.LookupGroupId(id); err == nil {
					nobodyGroups[g.Name] = true
				}
			}
		}
	}
	harnessHome := a.Home == darwinHarnessHome(a.Name)
	soulRunnerHome := a.Home == darwinSoulRunnerHome(a.Name)
	soulBridgeHome := a.Home == darwinSoulBridgeHome(a.Name)
	var groups []string
	for _, g := range a.Groups {
		if darwinReportGroup(g, harnessHome || soulRunnerHome || soulBridgeHome, nobodyGroups[g]) {
			groups = append(groups, g)
		}
	}
	sort.Strings(groups)
	a.Groups = groups
	primary, err := dsclList("/Users", "PrimaryGroupID")
	if err != nil {
		return err
	}
	gid := strconv.Itoa(a.GID)
	for name, id := range primary {
		if id == gid {
			a.PrimaryUsers = append(a.PrimaryUsers, name)
		}
	}
	sort.Strings(a.PrimaryUsers)
	members, ok, err := dsclAttr("/Groups/"+a.Group, "GroupMembership")
	if err != nil {
		return err
	}
	if ok {
		a.GroupMembers = strings.Fields(members)
	}
	shell, _, err := dsclAttr("/Users/"+a.Name, "UserShell")
	if err != nil {
		return err
	}
	a.Shell = shell
	if (!harnessHome && !soulRunnerHome && !soulBridgeHome && a.Home != HQHome(PlatformDarwin, a.Name)) || a.UID < darwinIDFirst || a.UID > darwinIDLast || a.UID != a.GID {
		return nil
	}
	label, _, err := dsclAttr("/Users/"+a.Name, "RealName")
	if err != nil {
		return err
	}
	hidden, _, err := dsclAttr("/Users/"+a.Name, "IsHidden")
	if err != nil {
		return err
	}
	if hidden != "1" {
		return nil
	}
	if !harnessHome && label == darwinHQRoleName {
		a.DarwinRole = label
		return nil
	}
	if !harnessHome && !soulRunnerHome && !soulBridgeHome {
		return nil
	}
	if harnessHome && label != darwinHarnessRoleName || soulRunnerHome && label != darwinSoulRunnerRoleName || soulBridgeHome && label != darwinSoulBridgeRoleName {
		return nil
	}
	private, err := privateDarwinRoleGroup(a.Name, a.Group, a.GID)
	if err == nil && private {
		a.DarwinRole = label
	}
	return err
}

func (OSHost) PrivateDarwinRoleGroup(account string, id int) (bool, error) {
	return privateDarwinRoleGroup(account, account, id)
}

func privateDarwinRoleGroup(account, group string, id int) (bool, error) {
	gid := strconv.Itoa(id)
	// A private group we create contains only the implicit primary member.
	for _, attr := range []string{"NestedGroups", "GroupMembers"} {
		members, _, err := dsclAttr("/Groups/"+group, attr)
		if err != nil {
			return false, err
		}
		if members != "" {
			return false, nil
		}
	}
	for _, pair := range [][2]string{{"/Users", "UniqueID"}, {"/Groups", "PrimaryGroupID"}} {
		records, err := dsclList(pair[0], pair[1])
		if err != nil {
			return false, err
		}
		for name, id := range records {
			if id == gid && name != account {
				return false, nil
			}
		}
	}
	// The local node is not the whole login namespace. A directory-backed
	// account with this UID is the same kernel principal even when it has a
	// different primary group. A remote group or primary-group user similarly
	// defeats the dedicated role's group boundary. Search the effective node
	// and require exactly the one reviewed record for every numeric identity.
	for _, item := range []struct{ kind, attr, want string }{
		{"/Users", "UniqueID", account},
		{"/Groups", "PrimaryGroupID", group},
		{"/Users", "PrimaryGroupID", account},
	} {
		owners, err := darwinSearchIDOwners(item.kind, item.attr, gid)
		if err != nil {
			return false, err
		}
		if len(owners) != 1 || owners[0] != item.want {
			return false, nil
		}
	}
	return true, nil
}

func darwinSearchIDOwners(kind, attr, id string) ([]string, error) {
	out, err := runOutput(dsclPath, "/Search", "-search", kind, attr, id)
	if err != nil {
		return nil, fmt.Errorf("Directory Services search for %s %s: %w", attr, id, err)
	}
	var names []string
	for _, line := range strings.Split(out, "\n") {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || line == ")" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 || fields[1] != attr || fields[2] != "=" || fields[3] != "(" {
			return nil, errors.New("unexpected Directory Services search record")
		}
		names = append(names, fields[0])
	}
	return names, nil
}

// darwinPasswordField returns "*" for an account nobody can log in to: its
// Password attribute is "*" and it has no AuthenticationAuthority, which is
// where macOS keeps a real password. Anything else is reported as set.
func darwinPasswordField(account string) (string, bool, error) {
	record := "/Users/" + account
	password, ok, err := dsclAttr(record, "Password")
	if err != nil {
		return "", false, err
	}
	if !ok {
		if _, exists, err := dsclAttr(record, "UniqueID"); err != nil || !exists {
			return "", false, err
		}
		return "", true, nil
	}
	_, hasAuthority, err := dsclAttr(record, "AuthenticationAuthority")
	if err != nil {
		return "", false, err
	}
	if password == "*" && !hasAuthority {
		return "*", true, nil
	}
	return "set", true, nil
}

// Directory Services resolves aliases and configured directory nodes through
// /Search. Enumeration of the local node only returns primary record names.
func refuseVisibleDarwinName(name string) error {
	for _, kind := range []string{"/Users/", "/Groups/"} {
		record := kind + name
		out, err := runOutput(dsclPath, "/Search", "-read", record, "RecordName")
		if err == nil {
			return fmt.Errorf("Directory Services already resolves %s", record)
		}
		if !strings.Contains(out, "eDSRecordNotFound") {
			return fmt.Errorf("cannot confirm %s is available: %w: %s", record, err, strings.TrimSpace(out))
		}
	}
	return nil
}

func darwinDirectoryIDUsed(id string) (bool, error) { return darwinIDReserved(id, false) }
func protectedDarwinIDUsed(id string) (bool, error) { return darwinIDReserved(id, true) }
func darwinIDReserved(id string, checkPrimaryUsers bool) (bool, error) {
	// Search by number too. A directory-backed user or group can reserve an
	// ID without appearing in the local Directory Services node.
	fields := [][2]string{{"/Users", "UniqueID"}, {"/Groups", "PrimaryGroupID"}}
	if checkPrimaryUsers {
		fields = append(fields, [2]string{"/Users", "PrimaryGroupID"})
	}
	for _, field := range fields {
		out, err := runOutput(dsclPath, "/Search", "-search", field[0], field[1], id)
		if err != nil {
			return false, fmt.Errorf("Directory Services search for %s %s: %w: %s", field[1], id, err, strings.TrimSpace(out))
		}
		if strings.TrimSpace(out) != "" {
			return true, nil
		}
	}
	return false, nil
}

// freeDarwinID returns the first id in the role range that neither an
// account nor a group uses.
func freeDarwinID(users, groups map[string]string, directoryUsed func(string) (bool, error)) (int, error) {
	used := map[string]bool{}
	for _, id := range users {
		used[id] = true
	}
	for _, id := range groups {
		used[id] = true
	}
	for id := darwinIDFirst; id <= darwinIDLast; id++ {
		num := strconv.Itoa(id)
		if used[num] {
			continue
		}
		reserved, err := directoryUsed(num)
		if err != nil {
			return 0, err
		}
		if !reserved {
			return id, nil
		}
	}
	return 0, fmt.Errorf("no free account id from %d to %d", darwinIDFirst, darwinIDLast)
}

// Serialize Directory Services changes made by approved plans. The lock
// is private to root, inside the receipt directory created at claim time.
func darwinCreateRoleAccount(name, home, label string, expectedID int) error {
	return darwinCreateRoleAccountUsing(name, home, label, expectedID, freeDarwinID)
}

// leftoverAdvice says how to clear what an earlier HQ left without its
// account. It can hold that HQ's keys, so an apply never removes it.
func leftoverAdvice(label string) string {
	if label != darwinHQRoleName {
		return ""
	}
	return " without its account, left by an earlier HQ; 'agent-bot-hq setup' offers to clear it, or run 'sudo agent-bot-hq service purge'"
}

func darwinCreateRoleAccountUsing(name, home, label string, expectedID int,
	selectID func(map[string]string, map[string]string, func(string) (bool, error)) (int, error)) (result error) {
	lock, err := os.OpenFile(filepath.Join(receiptsDir(), ".role-account.lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, lock.Close()) }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	users, err := dsclList("/Users", "UniqueID")
	if err != nil {
		return err
	}
	groups, err := dsclList("/Groups", "PrimaryGroupID")
	if err != nil {
		return err
	}
	if _, ok := users[name]; ok {
		return fmt.Errorf("an account named %s already exists", name)
	}
	if _, ok := groups[name]; ok {
		return fmt.Errorf("a group named %s already exists%s", name, leftoverAdvice(label))
	}
	if err := refuseVisibleDarwinName(name); err != nil {
		return err
	}
	checkID := darwinDirectoryIDUsed
	if expectedID != 0 {
		checkID = protectedDarwinIDUsed
	}
	id, err := selectID(users, groups, checkID)
	if err != nil {
		return err
	}
	if expectedID != 0 && id != expectedID {
		return errors.New("reviewed role ID is no longer the next available ID")
	}
	num := strconv.Itoa(id)
	if err := os.Mkdir(home, 0o700); errors.Is(err, os.ErrExist) {
		return fmt.Errorf("the home %s already exists%s", home, leftoverAdvice(label))
	} else if err != nil {
		return err
	}
	var created []string
	defer func() {
		if result == nil {
			return
		}
		for i := len(created) - 1; i >= 0; i-- {
			if err := runProgram(dsclPath, ".", "-delete", created[i]); err != nil {
				result = errors.Join(result, err)
			}
		}
		if err := os.Remove(home); err != nil {
			result = errors.Join(result, err)
		}
	}()
	group, account := "/Groups/"+name, "/Users/"+name
	for _, args := range [][]string{
		{group},
		{group, "PrimaryGroupID", num},
		{group, "Password", "*"},
		{group, "RealName", label},
		{account},
		{account, "UniqueID", num},
		{account, "PrimaryGroupID", num},
		{account, "UserShell", DarwinNoLoginShell},
		{account, "NFSHomeDirectory", home},
		{account, "RealName", label},
		{account, "Password", "*"},
		{account, "IsHidden", "1"},
	} {
		if err := runProgram(dsclPath, append([]string{".", "-create"}, args...)...); err != nil {
			return err
		}
		if len(args) == 1 {
			created = append(created, args[0])
		}
	}
	if err := os.Lchown(home, id, id); err != nil {
		return err
	}
	return os.Chmod(home, 0o700)
}

var envToken = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// parsePsEnv reads the output of `ps -E -ww -o command=`: the command line
// and then the environment, separated by spaces. Every word of the form
// NAME=value is taken as a variable; the first one of a name wins. A value
// with a space is cut short, which does not matter here: the markers of an
// agent session are looked up by name and by short values.
func parsePsEnv(out string) map[string]string {
	env := map[string]string{}
	for _, word := range strings.Fields(out) {
		if !envToken.MatchString(word) {
			continue
		}
		k, v, _ := strings.Cut(word, "=")
		if _, ok := env[k]; !ok {
			env[k] = v
		}
	}
	return env
}

// darwinAncestorEnvs is AncestorEnvs on macOS, as far as ps shows them.
func darwinAncestorEnvs() []map[string]string {
	var out []map[string]string
	pid := os.Getppid()
	for hops := 0; pid > 1 && hops < 64; hops++ {
		p := strconv.Itoa(pid)
		if raw, err := runOutput(psPath, "-E", "-ww", "-o", "command=", "-p", p); err == nil {
			out = append(out, parsePsEnv(raw))
		}
		raw, err := runOutput(psPath, "-o", "ppid=", "-p", p)
		if err != nil {
			break
		}
		next, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil || next == pid {
			break
		}
		pid = next
	}
	return out
}

// PlanHarnessIDs reserves names and IDs only within this read-only snapshot.
func (OSHost) PlanHarnessIDs(names []string) (map[string]int, error) {
	users, err := dsclList("/Users", "UniqueID")
	if err != nil {
		return nil, err
	}
	groups, err := dsclList("/Groups", "PrimaryGroupID")
	if err != nil {
		return nil, err
	}
	result := make(map[string]int, len(names))
	for _, name := range names {
		if err := refuseVisibleDarwinName(name); err != nil {
			return nil, err
		}
		if _, ok := users[name]; ok {
			return nil, fmt.Errorf("local account %s already exists", name)
		}
		if _, ok := groups[name]; ok {
			return nil, fmt.Errorf("local group %s already exists", name)
		}
		id, err := freeDarwinID(users, groups, protectedDarwinIDUsed)
		if err != nil {
			return nil, err
		}
		result[name] = id
		users[name] = strconv.Itoa(id)
	}
	return result, nil
}

func (OSRoot) CreateReviewedHarness(name string, id int) error {
	if id < darwinIDFirst || id > darwinIDLast {
		return errors.New("unexpected reviewed Darwin role ID")
	}
	return darwinCreateRoleAccount(name, darwinHarnessHome(name), darwinHarnessRoleName, id)
}

func (OSRoot) CreateReviewedSoulRunner(name string, id int) error {
	if id < darwinIDFirst || id > darwinIDLast {
		return errors.New("unexpected reviewed Soul runner ID")
	}
	return darwinCreateRoleAccount(name, darwinSoulRunnerHome(name), darwinSoulRunnerRoleName, id)
}

func (OSRoot) CreateReviewedSoulBridge(name string, id int) error {
	if id < darwinIDFirst || id > darwinIDLast {
		return errors.New("unexpected reviewed Soul bridge ID")
	}
	return darwinCreateRoleAccount(name, darwinSoulBridgeHome(name), darwinSoulBridgeRoleName, id)
}

func (OSRoot) RepairReviewedSoulBridgeHome(name string, id int, before uint32) error {
	f, err := os.OpenFile(darwinSoulBridgeHome(name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != uint32(id) || sys.Gid != uint32(id) || uint32(sys.Mode)&07777 != before {
		return errors.New("reviewed Soul bridge home identity or permissions changed")
	}
	return f.Chmod(0700)
}

func (OSRoot) RepairReviewedSoulRunnerHome(name string, id int, before uint32) error {
	f, err := os.OpenFile(darwinSoulRunnerHome(name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != uint32(id) || sys.Gid != uint32(id) || uint32(sys.Mode)&07777 != before {
		return errors.New("reviewed Soul runner home identity or permissions changed")
	}
	return f.Chmod(0700)
}

func (OSRoot) RepairReviewedHarnessHome(name string, id int, before uint32) error {
	f, err := os.OpenFile(darwinHarnessHome(name), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != uint32(id) || sys.Gid != uint32(id) || uint32(sys.Mode)&07777 != before {
		return errors.New("reviewed harness home identity or permissions changed")
	}
	return f.Chmod(0700)
}
