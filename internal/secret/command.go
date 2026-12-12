package secret

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/qwts/managed-machine/internal/cli"
	"github.com/qwts/managed-machine/internal/command"
	"github.com/qwts/managed-machine/internal/daemon"
	"github.com/qwts/managed-machine/internal/diag"
	"github.com/qwts/managed-machine/internal/output"
)

// Deps is the testable surface of `managed-machine secret`.
type Deps struct {
	Caller func() (daemon.Caller, error)
	Home   func() (string, error)
	Stdin  io.Reader
	Stdout io.Writer
	// Open defaults to the package Open.
	Open func(kind, home string) (Store, error)
}

const usage = `managed-machine secret put NAME [--store file|keychain|enclave]
managed-machine secret get NAME [--store file|keychain|enclave]
managed-machine secret delete NAME [--store file|keychain|enclave]
managed-machine secret list [--store file|enclave]

put reads the value from stdin to EOF, byte for byte (use printf, not echo,
to avoid a trailing newline). get writes the value to stdout and nothing else.
The default store is file.

  file      a 0600 file in ~/.config/agent-machine/secrets (0700). Any process
            running as this account can read it.
  keychain  an item in Machine's own keychain (secrets.keychain-db) whose
            access list trusts only the signed Machine executable.
  enclave   the value is sealed with a new Secure Enclave key by the bundled
            keyd and only the sealed blob is stored (0600). It opens only on
            this Mac. Requires Apple silicon or a T2 Mac, not a VM.

Secrets are 1 to 65536 bytes. Names are 1 to 128 letters, digits, '.', '_'
or '-'. Agent accounts and agent sessions are refused.`

// Command is `managed-machine secret`.
func Command(deps Deps) cli.Command {
	return cli.Command{
		Name:    "secret",
		Summary: "store, read and delete Machine secrets (file, keychain, Secure Enclave)",
		Usage:   usage,
		Run: func(ctx cli.Context, args []string) cli.Result {
			return run(deps, args)
		},
	}
}

func failed(err error) cli.Result {
	id := diag.SecretFailed
	if errors.Is(err, ErrNotFound) {
		id = diag.SecretNotFound
	}
	d := diag.New(id, err.Error())
	return cli.Result{Diagnostic: &d}
}

func run(deps Deps, args []string) cli.Result {
	if len(args) == 0 {
		return cli.Result{Diagnostic: command.UsageErr("secret needs a verb: put, get, delete or list")}
	}
	verb := args[0]
	var name string
	kind := "file"
	kindSet := false
	rest := args[1:]
	for i := 0; i < len(rest); i++ {
		arg := rest[i]
		switch {
		case arg == "--store":
			if i+1 >= len(rest) || kindSet {
				return cli.Result{Diagnostic: command.UsageErr("--store takes one of file, keychain or enclave, once")}
			}
			kind, kindSet = rest[i+1], true
			i++
		case len(arg) > len("--store=") && arg[:len("--store=")] == "--store=":
			if kindSet {
				return cli.Result{Diagnostic: command.UsageErr("--store may be given once")}
			}
			kind, kindSet = arg[len("--store="):], true
		case len(arg) > 0 && arg[0] == '-':
			return cli.Result{Diagnostic: command.UsageErr("unknown secret option %q", arg)}
		case name == "":
			name = arg
		default:
			return cli.Result{Diagnostic: command.UsageErr("secret takes one name")}
		}
	}
	if !slices.Contains(Kinds, kind) {
		return cli.Result{Diagnostic: command.UsageErr("unknown secret store %q (use file, keychain or enclave)", kind)}
	}
	switch verb {
	case "put", "get", "delete":
		if name == "" {
			return cli.Result{Diagnostic: command.UsageErr("secret %s needs a NAME", verb)}
		}
		if err := checkName(name); err != nil {
			return cli.Result{Diagnostic: command.UsageErr("%v", err)}
		}
	case "list":
		if name != "" {
			return cli.Result{Diagnostic: command.UsageErr("secret list takes no NAME")}
		}
	default:
		return cli.Result{Diagnostic: command.UsageErr("secret verb must be put, get, delete or list")}
	}
	if deps.Caller == nil || deps.Home == nil {
		return failed(errors.New("secret command is not configured"))
	}
	caller, err := deps.Caller()
	if err != nil {
		d := diag.New(diag.DaemonCallerRefused, err.Error())
		return cli.Result{Diagnostic: &d}
	}
	if msg := caller.RefuseClient(); msg != "" {
		d := diag.New(diag.DaemonCallerRefused, "Machine secrets: "+msg)
		return cli.Result{Diagnostic: &d}
	}
	home, err := deps.Home()
	if err != nil {
		return failed(err)
	}
	open := deps.Open
	if open == nil {
		open = Open
	}
	store, err := open(kind, home)
	if err != nil {
		return failed(err)
	}
	rec := output.New().Set("store", kind)
	switch verb {
	case "put":
		if deps.Stdin == nil {
			return failed(errors.New("no stdin to read the secret from"))
		}
		value, err := io.ReadAll(io.LimitReader(deps.Stdin, Limit+1))
		if err != nil {
			return failed(err)
		}
		defer clear(value)
		if err := store.Put(name, value); err != nil {
			return failed(err)
		}
		rec.Set("name", name).Set("state", "stored").Set("bytes", fmt.Sprint(len(value)))
	case "get":
		value, err := store.Get(name)
		if err != nil {
			return failed(err)
		}
		defer clear(value)
		if deps.Stdout == nil {
			return failed(errors.New("no stdout to write the secret to"))
		}
		if _, err := io.Copy(deps.Stdout, bytes.NewReader(value)); err != nil {
			return failed(err)
		}
		return cli.Result{}
	case "delete":
		if err := store.Delete(name); err != nil {
			return failed(err)
		}
		rec.Set("name", name).Set("state", "deleted")
	case "list":
		names, err := store.List()
		if err != nil {
			return failed(err)
		}
		records := make([]*output.Record, 0, len(names))
		for _, n := range names {
			records = append(records, output.New().Set("store", kind).Set("name", n))
		}
		return cli.Result{Records: records}
	}
	return cli.Result{Records: []*output.Record{rec}}
}
