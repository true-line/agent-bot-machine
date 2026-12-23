package daemon

import (
	"context"
	"errors"
	"testing"

	"github.com/qwts/managed-machine/internal/diag"
)

func TestRelaunch(t *testing.T) {
	if !knownVerb(relaunchVerb) {
		t.Fatal("relaunch is not a known verb")
	}
	for _, c := range []struct {
		out   string
		err   error
		ok    bool
		state string
	}{
		{"", nil, true, "relaunched"},
		{"No matching processes belonging to you were found\n", errors.New("exit status 1"), true, "not-running"},
		{"killall: kill -TERM 1: Operation not permitted\n", errors.New("exit status 1"), false, ""},
	} {
		var ran []string
		res := handleRelaunch(Request{Verb: relaunchVerb, Name: "Dock"}, func(_ context.Context, app string) (string, error) {
			ran = append(ran, app)
			return c.out, c.err
		})
		if res.OK != c.ok || res.State != c.state || len(ran) != 1 || ran[0] != "Dock" {
			t.Fatalf("%q: %#v ran %q", c.out, res, ran)
		}
	}
}

func TestRelaunchRefusesOtherRequests(t *testing.T) {
	for _, req := range []Request{
		{},
		{Name: "dock"},
		{Name: "loginwindow"},
		{Name: "-KILL"},
		{Name: "Finder", Option: "now"},
		{Name: "Finder", Target: "x"},
		{Name: "Finder", PlanID: "x"},
	} {
		res := handleRelaunch(req, func(context.Context, string) (string, error) {
			t.Fatalf("ran for %#v", req)
			return "", nil
		})
		if res.OK || res.Diagnostic != diag.DaemonUndeclared {
			t.Fatalf("%#v: %#v", req, res)
		}
	}
}
