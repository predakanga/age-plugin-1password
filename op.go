package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"unicode"

	"filippo.io/age"
)

// item is the subset of 1Password's item JSON that we read and write.
type item struct {
	ID       string   `json:"id,omitempty"`
	Title    string   `json:"title"`
	Category string   `json:"category,omitempty"`
	Tags     []string `json:"tags,omitempty"`
	Vault    *vault   `json:"vault,omitempty"`
	Fields   []field  `json:"fields,omitempty"`
}

type vault struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type field struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
	Label   string `json:"label"`
	Value   string `json:"value,omitempty"`
}

// key is an age key pair loaded from 1Password.
type key struct {
	age.Identity
	recipient interface {
		age.RecipientWithLabels
		fmt.Stringer
	}
	title, vault string
}

// classicRecipient gives X25519 recipients an explicit, empty label set, so
// that both key types can be handled uniformly.
type classicRecipient struct{ *age.X25519Recipient }

func (r classicRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	s, err := r.Wrap(fileKey)
	return s, nil, err
}

// newItem builds the 1Password item for a secret key. The recipient comes
// before the secret, in a plain text field, so it's readable in the GUI.
func newItem(title, tag, kind, recipient, secret string) *item {
	return &item{
		Title:    title,
		Category: "SECURE_NOTE",
		Tags:     []string{tag},
		Fields: []field{
			{ID: "notesPlain", Type: "STRING", Purpose: "NOTES", Label: "notesPlain",
				Value: "age " + kind + " encryption key, used by age-plugin-1password.\n" +
					"Share the recipient to let others encrypt to you. Never share the secret key."},
			{ID: "recipient", Type: "STRING", Label: "recipient", Value: recipient},
			{ID: "secret-key", Type: "CONCEALED", Label: "secret key", Value: secret},
		},
	}
}

// keys returns the age keys held in the item. Secret keys are recognized by
// their prefix, whatever the field is called, so that hand-made items work too.
func (it *item) keys() ([]*key, error) {
	var keys []*key
	for _, f := range it.Fields {
		k := &key{title: it.Title}
		if it.Vault != nil {
			k.vault = it.Vault.Name
		}
		switch v := strings.TrimSpace(f.Value); {
		case strings.HasPrefix(v, "AGE-SECRET-KEY-PQ-1"):
			id, err := age.ParseHybridIdentity(v)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", f.Label, err)
			}
			k.Identity, k.recipient = id, id.Recipient()
		case strings.HasPrefix(v, "AGE-SECRET-KEY-1"):
			id, err := age.ParseX25519Identity(v)
			if err != nil {
				return nil, fmt.Errorf("field %q: %w", f.Label, err)
			}
			k.Identity, k.recipient = id, classicRecipient{id.Recipient()}
		default:
			continue
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// op runs the 1Password CLI. Secrets must only be passed through stdin, as
// arguments are visible to other processes.
func op(stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command("op", args...)
	if stdin != nil {
		// Otherwise stdin is /dev/null. In particular, op must never inherit
		// ours, which carries the plugin protocol.
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if errors.Is(err, exec.ErrNotFound) {
		return nil, errors.New("the 1Password CLI (op) was not found in PATH")
	}
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("1Password CLI: %s", msg)
		}
		return nil, fmt.Errorf("1Password CLI: %w", err)
	}
	return out, nil
}

// loadKeys fetches every age key from the items with the given tag. Items that
// can't be parsed are skipped, and reported through warn.
func loadKeys(tag string, warn func(string)) ([]*key, error) {
	list, err := op(nil, "item", "list", "--tags="+tag, "--format=json")
	if err != nil {
		return nil, err
	}
	var found []json.RawMessage
	if err := json.Unmarshal(list, &found); err != nil {
		return nil, fmt.Errorf("parsing 1Password item list: %w", err)
	}
	if len(found) == 0 {
		warn(fmt.Sprintf("no 1Password items are tagged %q", tag))
		return nil, nil
	}

	// Passing the list back in fetches all the items with a single process, and
	// includes the vault IDs, which service accounts require.
	out, err := op(list, "item", "get", "-", "--reveal", "--format=json")
	if err != nil {
		return nil, err
	}
	var keys []*key
	// The output is a stream of objects, rather than an array.
	for dec := json.NewDecoder(bytes.NewReader(out)); ; {
		var it item
		if err := dec.Decode(&it); err == io.EOF {
			break
		} else if err != nil {
			return nil, fmt.Errorf("parsing 1Password items: %w", err)
		}
		k, err := it.keys()
		if err != nil {
			warn(fmt.Sprintf("skipping 1Password item %q: %v", it.Title, err))
			continue
		}
		keys = append(keys, k...)
	}
	if len(keys) == 0 {
		warn(fmt.Sprintf("no 1Password items tagged %q contain an age secret key", tag))
	}
	return keys, nil
}

// createItem stores the item, and returns it as saved by 1Password.
func createItem(it *item, vault string) (*item, error) {
	in, err := json.Marshal(it)
	if err != nil {
		return nil, err
	}
	args := []string{"item", "create", "--reveal", "--format=json"}
	if vault != "" {
		args = append(args, "--vault="+vault)
	}
	out, err := op(in, append(args, "-")...)
	if err != nil {
		return nil, err
	}
	saved := &item{}
	if err := json.Unmarshal(out, saved); err != nil {
		return nil, fmt.Errorf("parsing created 1Password item: %w", err)
	}
	return saved, nil
}

func checkTag(tag string) error {
	if strings.TrimSpace(tag) == "" {
		return errors.New("the tag can't be empty")
	}
	// op splits --tags on commas, and would match items with any of them.
	if strings.Contains(tag, ",") || strings.ContainsFunc(tag, unicode.IsControl) {
		return fmt.Errorf("invalid tag %q: commas and control characters are not allowed", tag)
	}
	return nil
}
