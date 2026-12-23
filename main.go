// Command age-plugin-1password is an age plugin that keeps age secret keys in
// 1Password, and accesses them through the 1Password CLI.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"
	"unicode"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

const (
	pluginName = "1password"
	tagEnv     = "AGE_PLUGIN_1PASSWORD_TAG"
)

const usage = `Usage:
    age-plugin-1password keygen [--tag TAG] [--vault VAULT] [--title TITLE] [--pq=false]
    age-plugin-1password list [--tag TAG]
    age-plugin-1password identity [--tag TAG]
    age-plugin-1password --version

Commands:
    keygen      Generate a key, save it to 1Password, and print an identity file.
    list        Print the recipients of the tagged keys, as a recipients file.
    identity    Print the plugin identity to pass to age -i.

Options:
    --tag TAG        Use 1Password items with this tag. If specified, it is also
                     recorded in the printed identity.
                     Default: $AGE_PLUGIN_1PASSWORD_TAG, or "age-key".
    --vault VAULT    Save the key in this vault. Default: chosen by 1Password.
    --title TITLE    Title of the new item. Default: "age encryption key DD/MM/YY".
    --pq=false       Generate a classic X25519 key, instead of a post-quantum one.

Examples:
    $ age-plugin-1password keygen > identity.txt
    $ age-plugin-1password list > recipients.txt
    $ age -R recipients.txt -o secret.age secret.txt
    $ age -d -i identity.txt secret.age
    $ age -d -j 1password secret.age
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch cmd := args[0]; {
	case strings.HasPrefix(strings.TrimLeft(cmd, "-"), "age-plugin"):
		return runPlugin(args, stderr)
	case cmd == "keygen":
		err = keygen(args[1:], stdout, stderr)
	case cmd == "list":
		err = list(args[1:], stdout, stderr)
	case cmd == "identity":
		err = identity(args[1:], stdout)
	case cmd == "-version" || cmd == "--version":
		fmt.Fprintln(stdout, version())
	case cmd == "help" || cmd == "-h" || cmd == "-help" || cmd == "--help":
		err = flag.ErrHelp
	default:
		err = usageError{fmt.Errorf("unknown command %q", cmd)}
	}
	switch {
	case err == nil:
		return 0
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "age-plugin-1password: error: %v\n", err)
	if errors.As(err, new(usageError)) {
		fmt.Fprintln(stderr, "age-plugin-1password: see --help for usage")
		return 2
	}
	return 1
}

// version returns the module version, which Go derives from the git tag.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "(unknown)"
}

type usageError struct{ error }

func runPlugin(args []string, stderr io.Writer) int {
	p, err := newPlugin()
	if err != nil {
		fmt.Fprintf(stderr, "age-plugin-1password: error: %v\n", err)
		return 1
	}
	fs := flag.NewFlagSet("age-plugin-1password", flag.ContinueOnError)
	fs.SetOutput(stderr)
	p.RegisterFlags(fs)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return p.Main()
}

func defaultTag() string {
	if tag := os.Getenv(tagEnv); tag != "" {
		return tag
	}
	return "age-key"
}

// tagFlags is a flag set with the --tag flag that all commands share.
type tagFlags struct {
	*flag.FlagSet
	tag      string
	explicit bool // whether --tag was used
}

func newTagFlags(name string) *tagFlags {
	f := &tagFlags{FlagSet: flag.NewFlagSet(name, flag.ContinueOnError)}
	f.SetOutput(io.Discard) // run reports errors
	f.StringVar(&f.tag, "tag", defaultTag(), "")
	return f
}

func (f *tagFlags) parse(args []string) error {
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		return err
	} else if err != nil {
		return usageError{err}
	}
	if f.NArg() > 0 {
		return usageError{fmt.Errorf("unexpected argument %q", f.Arg(0))}
	}
	f.Visit(func(fl *flag.Flag) { f.explicit = f.explicit || fl.Name == "tag" })
	if err := checkTag(f.tag); err != nil {
		return usageError{err}
	}
	return nil
}

// identity returns the plugin identity for the selected tag. age doesn't pass
// flags to plugins, so an explicit --tag has to be recorded in the identity.
// Otherwise, it's left out so that the environment applies at decryption time.
func (f *tagFlags) identity() string {
	if !f.explicit {
		return plugin.EncodeIdentity(pluginName, nil)
	}
	return plugin.EncodeIdentity(pluginName, []byte(f.tag))
}

func keygen(args []string, stdout, stderr io.Writer) error {
	now := time.Now()
	f := newTagFlags("keygen")
	vault := f.String("vault", "", "")
	title := f.String("title", "age encryption key "+now.Format("02/01/06"), "")
	pq := f.Bool("pq", true, "")
	if err := f.parse(args); err != nil {
		return err
	}

	var kind, recipient, secret string
	if *pq {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			return err
		}
		kind, recipient, secret = "post-quantum", id.Recipient().String(), id.String()
	} else {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			return err
		}
		kind, recipient, secret = "classic X25519", id.Recipient().String(), id.String()
	}

	saved, err := createItem(newItem(*title, f.tag, kind, recipient, secret), *vault)
	if err != nil {
		return err
	}
	// Make sure the key can be recovered before anything is encrypted to it.
	keys, err := saved.keys()
	if err != nil || len(keys) != 1 || keys[0].recipient.String() != recipient {
		return fmt.Errorf("1Password item %s doesn't contain the key that was generated, do not use it", saved.ID)
	}

	fmt.Fprintf(stderr, "Saved %s to 1Password, item ID %s\n", describe(keys[0]), saved.ID)
	fmt.Fprintf(stdout, "# created: %s\n", now.Format(time.RFC3339))
	fmt.Fprintf(stdout, "# recipient: %s\n", recipient)
	fmt.Fprintln(stdout, f.identity())
	return nil
}

func list(args []string, stdout, stderr io.Writer) error {
	f := newTagFlags("list")
	if err := f.parse(args); err != nil {
		return err
	}
	keys, err := loadKeys(f.tag, func(msg string) {
		fmt.Fprintf(stderr, "age-plugin-1password: warning: %s\n", msg)
	})
	if err != nil {
		return err
	}
	for _, k := range keys {
		fmt.Fprintf(stdout, "# %s\n%s\n", describe(k), k.recipient)
	}
	return nil
}

func identity(args []string, stdout io.Writer) error {
	f := newTagFlags("identity")
	if err := f.parse(args); err != nil {
		return err
	}
	fmt.Fprintln(stdout, f.identity())
	return nil
}

// describe returns the title and vault of a key on a single line, so that it
// can't break out of a comment.
func describe(k *key) string {
	s := k.title
	if k.vault != "" {
		s += " (" + k.vault + ")"
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}
