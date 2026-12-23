package main

import (
	"errors"
	"fmt"
	"slices"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

// tagIdentity is a plugin identity. It refers to all the keys with a 1Password
// tag, and holds no secrets.
type tagIdentity struct {
	tag  string
	warn func(string)

	loaded bool
	keys   []*key
}

// parseIdentity decodes the payload of an AGE-PLUGIN-1PASSWORD-1... string,
// which is the tag, or empty to use the environment or the default.
func parseIdentity(data []byte, warn func(string)) (*tagIdentity, error) {
	tag := string(data)
	if tag == "" {
		tag = defaultTag()
	}
	if err := checkTag(tag); err != nil {
		return nil, err
	}
	return &tagIdentity{tag: tag, warn: warn}, nil
}

func (i *tagIdentity) load() ([]*key, error) {
	if !i.loaded {
		keys, err := loadKeys(i.tag, i.warn)
		if err != nil {
			return nil, err
		}
		i.keys, i.loaded = keys, true
	}
	return i.keys, nil
}

func (i *tagIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	// Don't trigger a 1Password prompt for files we can't possibly decrypt.
	if !slices.ContainsFunc(stanzas, func(s *age.Stanza) bool {
		return s.Type == "mlkem768x25519" || s.Type == "X25519"
	}) {
		return nil, age.ErrIncorrectIdentity
	}
	keys, err := i.load()
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		fileKey, err := k.Unwrap(stanzas)
		if errors.Is(err, age.ErrIncorrectIdentity) {
			continue
		}
		return fileKey, err
	}
	return nil, age.ErrIncorrectIdentity
}

// tagRecipient encrypts to all the keys of a tagIdentity, for "age -e -i".
type tagRecipient struct{ *tagIdentity }

func (r tagRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	s, _, err := r.WrapWithLabels(fileKey)
	return s, err
}

func (r tagRecipient) WrapWithLabels(fileKey []byte) ([]*age.Stanza, []string, error) {
	keys, err := r.load()
	if err != nil {
		return nil, nil, err
	}
	if len(keys) == 0 {
		return nil, nil, fmt.Errorf("no age keys found in 1Password with tag %q", r.tag)
	}
	var stanzas []*age.Stanza
	var labels []string
	for n, k := range keys {
		s, l, err := k.recipient.WrapWithLabels(fileKey)
		if err != nil {
			return nil, nil, err
		}
		if n > 0 && !slices.Equal(l, labels) {
			return nil, nil, fmt.Errorf("tag %q has both post-quantum and classic keys, which can't be mixed: encrypt to specific recipients instead", r.tag)
		}
		stanzas, labels = append(stanzas, s...), l
	}
	return stanzas, labels, nil
}

func newPlugin() (*plugin.Plugin, error) {
	p, err := plugin.New(pluginName)
	if err != nil {
		return nil, err
	}
	warn := func(msg string) { p.DisplayMessage(msg) }
	p.HandleIdentity(func(data []byte) (age.Identity, error) {
		return parseIdentity(data, warn)
	})
	p.HandleIdentityAsRecipient(func(data []byte) (age.Recipient, error) {
		i, err := parseIdentity(data, warn)
		if err != nil {
			return nil, err
		}
		return tagRecipient{i}, nil
	})
	return p, nil
}
