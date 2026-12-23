package daemon

import (
	"context"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/qwts/managed-machine/internal/diag"
)

// defaultsVerb reads or writes one macOS user default for the account
// Machine runs as (the Homebrew prefix owner). It backs the settings page
// of HQ's local UI: Agent-Bot settings, macOS settings and other apps'
// settings that `defaults` reaches, without a plugin per app.
//
// The request names the domain in name and the key in option. target is
// empty to read, or "<type>:<value>" to write, with type bool, int, float
// or string. Only those scalar types are written. Every field is part of
// the signed request.
const defaultsVerb = "defaults"

var (
	defaultsDomain = regexp.MustCompile(`^(NSGlobalDomain|-g|[A-Za-z0-9][A-Za-z0-9_-]*(\.[A-Za-z0-9_-]+)+)$`)
	defaultsKey    = regexp.MustCompile(`^[A-Za-z0-9_.:-][A-Za-z0-9 _.:-]{0,127}$`)
)

// DefaultsValue is the reply body of a defaults request.
type DefaultsValue struct {
	Domain string `json:"domain"`
	Key    string `json:"key"`
	Exists bool   `json:"exists"`
	Type   string `json:"type,omitempty"`
	Value  string `json:"value"`
}

// defaultsWrite parses a write target. ok is false for a read.
func defaultsWrite(target string) (kind, value string, ok bool, err string) {
	if target == "" {
		return "", "", false, ""
	}
	kind, value, found := strings.Cut(target, ":")
	if !found {
		return "", "", false, "defaults target is <type>:<value>"
	}
	if strings.ContainsAny(value, "\n\r\x00") || len(value) > 1024 {
		return "", "", false, "defaults value must be one line of at most 1024 bytes"
	}
	switch kind {
	case "bool":
		if value != "true" && value != "false" {
			return "", "", false, "a bool default is true or false"
		}
	case "int":
		if _, e := strconv.ParseInt(value, 10, 64); e != nil {
			return "", "", false, "an int default is a base-10 integer"
		}
	case "float":
		if _, e := strconv.ParseFloat(value, 64); e != nil {
			return "", "", false, "a float default is a decimal number"
		}
	case "string":
	default:
		return "", "", false, "defaults type is bool, int, float or string"
	}
	return kind, value, true, ""
}

// checkDefaults refuses a malformed defaults request before it runs.
func checkDefaults(req Request) (string, string) {
	if req.PlanID != "" || req.Soul != "" || req.Harness != "" || req.SessionID != "" {
		return diag.DaemonUndeclared, "defaults takes a domain, a key and an optional typed value only"
	}
	if !defaultsDomain.MatchString(req.Name) {
		return diag.DaemonUndeclared, "defaults domain is NSGlobalDomain or a reverse-DNS name"
	}
	if !defaultsKey.MatchString(req.Option) {
		return diag.DaemonUndeclared, "defaults key is one line of letters, digits, spaces and _.:-"
	}
	if _, _, _, msg := defaultsWrite(req.Target); msg != "" {
		return diag.DaemonUndeclared, msg
	}
	return "", ""
}

type defaultsRunner func(ctx context.Context, args ...string) (string, error)

// handleDefaults reads, or writes and then reads back, one default.
func handleDefaults(req Request, run defaultsRunner) Response {
	if id, msg := checkDefaults(req); id != "" {
		return refused(id, msg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	state := "read"
	if kind, value, write, _ := defaultsWrite(req.Target); write {
		if _, err := run(ctx, "write", req.Name, req.Option, "-"+kind, value); err != nil {
			return refused(diag.DaemonPlanFailed, "defaults write failed")
		}
		state = "written"
	}
	got := DefaultsValue{Domain: req.Name, Key: req.Option}
	out, err := run(ctx, "read-type", req.Name, req.Option)
	if err == nil {
		got.Exists = true
		got.Type = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "Type is "))
		var v string
		if v, err = run(ctx, "read", req.Name, req.Option); err == nil {
			got.Value = strings.TrimRight(v, "\n")
		}
	}
	// Only defaults' own "does not exist" means the default is not set. Any
	// other failed read is refused, so HQ never shows a guess.
	missing := err != nil && !got.Exists && strings.Contains(err.Error(), "does not exist")
	if err != nil && (state == "written" || !missing) {
		if state == "written" {
			// The write ran but its value could not be read back: never a
			// confirmed save, and not a failure the caller may blindly retry.
			got = DefaultsValue{Domain: req.Name, Key: req.Option}
			state = "unconfirmed"
		} else {
			return refused(diag.DaemonPlanFailed, "defaults read failed")
		}
	}
	body, err := json.Marshal(got)
	if err != nil {
		return refused(diag.DaemonPlanFailed, "defaults reply could not be encoded")
	}
	return Response{OK: true, State: state, Body: body}
}
