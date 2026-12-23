package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/plugin"
)

// The test binary doubles as the plugin and as a fake op, based on the name it
// is invoked with, so tests go through the real age plugin client.
func TestMain(m *testing.M) {
	switch filepath.Base(os.Args[0]) {
	case "age-plugin-1password":
		main()
	case "op":
		fakeOp(os.Args[1:])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// fakeOp implements the op commands we use, on a directory of JSON items.
func fakeOp(args []string) {
	dir := os.Getenv("FAKE_OP_DIR")
	fail := func(v ...any) {
		fmt.Fprintln(os.Stderr, v...)
		os.Exit(1)
	}
	log, err := os.OpenFile(filepath.Join(dir, "log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		fail(err)
	}
	fmt.Fprintln(log, strings.Join(args, " "))
	log.Close()
	if msg := os.Getenv("FAKE_OP_ERROR"); msg != "" {
		fail(msg)
	}
	flagValue := func(name string) string {
		for _, a := range args {
			if v, ok := strings.CutPrefix(a, name+"="); ok {
				return v
			}
		}
		return ""
	}
	conceal := func(it *item) {
		for i := range it.Fields {
			if it.Fields[i].Type == "CONCEALED" && !slices.Contains(args, "--reveal") {
				it.Fields[i].Value = "[concealed]"
			}
		}
	}
	read := func(path string) *item {
		b, err := os.ReadFile(path)
		if err != nil {
			fail(err)
		}
		it := &item{}
		if err := json.Unmarshal(b, it); err != nil {
			fail(err)
		}
		return it
	}
	out := json.NewEncoder(os.Stdout)

	switch strings.Join(args[:2], " ") {
	case "item list":
		found := []*item{}
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, path := range paths {
			it := read(path)
			if slices.ContainsFunc(it.Tags, func(t string) bool {
				return t == flagValue("--tags") || strings.HasPrefix(t, flagValue("--tags")+"/")
			}) {
				it.Fields = nil
				found = append(found, it)
			}
		}
		out.Encode(found)
	case "item get":
		var ids []item
		if err := json.NewDecoder(os.Stdin).Decode(&ids); err != nil {
			fail(err)
		}
		for _, id := range ids {
			it := read(filepath.Join(dir, id.ID+".json"))
			conceal(it)
			out.Encode(it)
		}
	case "item create":
		it := &item{}
		if err := json.NewDecoder(os.Stdin).Decode(it); err != nil {
			fail(err)
		}
		paths, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		it.ID = fmt.Sprintf("item%d", len(paths))
		it.Vault = &vault{ID: "v", Name: "Private"}
		if v := flagValue("--vault"); v != "" {
			it.Vault.Name = v
		}
		b, _ := json.Marshal(it)
		if err := os.WriteFile(filepath.Join(dir, it.ID+".json"), b, 0o600); err != nil {
			fail(err)
		}
		conceal(it)
		out.Encode(it)
	default:
		fail("unexpected command:", args)
	}
}

// setup puts the plugin and the fake op in PATH, and returns op's directory.
func setup(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	bin, dir := t.TempDir(), t.TempDir()
	for _, name := range []string{"op", "age-plugin-1password"} {
		if err := os.Symlink(exe, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	t.Setenv("FAKE_OP_DIR", dir)
	t.Setenv("FAKE_OP_ERROR", "")
	t.Setenv(tagEnv, "")
	return dir
}

func cli(t *testing.T, args ...string) (stdout, stderr string) {
	t.Helper()
	var o, e bytes.Buffer
	if code := run(args, &o, &e); code != 0 {
		t.Fatalf("%v: exit code %d: %s", args, code, &e)
	}
	return o.String(), e.String()
}

func lines(s string) (out []string) {
	for l := range strings.Lines(s) {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

func readItem(t *testing.T, dir, name string) *item {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	it := &item{}
	if err := json.Unmarshal(b, it); err != nil {
		t.Fatal(err)
	}
	return it
}

func addItem(t *testing.T, dir string, it *item) {
	t.Helper()
	b, err := json.Marshal(it)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, it.ID+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func opLog(t *testing.T, dir string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "log"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

func encrypt(t *testing.T, r ...age.Recipient) []byte {
	t.Helper()
	b, err := tryEncrypt(r...)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tryEncrypt(r ...age.Recipient) ([]byte, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, r...)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, "hello"); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func encryptTo(t *testing.T, recipients string) []byte {
	t.Helper()
	r, err := age.ParseRecipients(strings.NewReader(recipients))
	if err != nil {
		t.Fatal(err)
	}
	return encrypt(t, r...)
}

// client returns the plugin client for an identity, and the messages shown.
func client(t *testing.T, s string) (*plugin.Identity, *[]string) {
	t.Helper()
	var msgs []string
	id, err := plugin.NewIdentity(s, &plugin.ClientUI{
		DisplayMessage: func(_, m string) error { msgs = append(msgs, m); return nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, &msgs
}

func decrypt(t *testing.T, ciphertext []byte, identity string) (msgs []string, err error) {
	t.Helper()
	id, m := client(t, identity)
	r, err := age.Decrypt(bytes.NewReader(ciphertext), id)
	if err != nil {
		return *m, err
	}
	if b, err := io.ReadAll(r); err != nil || string(b) != "hello" {
		t.Fatalf("got %q, %v", b, err)
	}
	return *m, nil
}

func TestRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		name, prefix, secretPrefix string
		args                       []string
	}{
		{"post-quantum", "age1pq1", "AGE-SECRET-KEY-PQ-1", nil},
		{"classic", "age1", "AGE-SECRET-KEY-1", []string{"--pq=false"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := setup(t)
			out, stderr := cli(t, append([]string{"keygen"}, tt.args...)...)
			ids := lines(out)
			if len(ids) != 1 {
				t.Fatalf("unexpected keygen output: %s", out)
			}

			it := readItem(t, dir, "item0")
			if want := "age encryption key " + time.Now().Format("02/01/06"); it.Title != want {
				t.Errorf("title = %q, want %q", it.Title, want)
			}
			if it.Category != "SECURE_NOTE" || !slices.Equal(it.Tags, []string{"age-key"}) {
				t.Errorf("unexpected category or tags: %+v", it)
			}
			recipient, secret := it.Fields[1], it.Fields[2]
			if recipient.Label != "recipient" || recipient.Type != "STRING" || !strings.HasPrefix(recipient.Value, tt.prefix) {
				t.Errorf("unexpected recipient field: %+v", recipient)
			}
			if secret.Type != "CONCEALED" || !strings.HasPrefix(secret.Value, tt.secretPrefix) {
				t.Errorf("unexpected secret key field: %+v", secret)
			}
			if !strings.Contains(out, "# recipient: "+recipient.Value+"\n") {
				t.Errorf("recipient missing from keygen output: %s", out)
			}

			listed, _ := cli(t, "list")
			if got := lines(listed); !slices.Equal(got, []string{recipient.Value}) {
				t.Errorf("list = %q, want %q", got, recipient.Value)
			}
			if msgs, err := decrypt(t, encryptTo(t, listed), ids[0]); err != nil || len(msgs) != 0 {
				t.Errorf("decrypt: %v, messages %q", err, msgs)
			}

			// Using the identity as a recipient.
			id, _ := client(t, ids[0])
			if _, err := decrypt(t, encrypt(t, id.Recipient()), ids[0]); err != nil {
				t.Errorf("decrypt after encrypting to identity: %v", err)
			}

			if strings.Contains(out+stderr+listed+opLog(t, dir), "AGE-SECRET-KEY") {
				t.Error("secret key leaked in output or op arguments")
			}
		})
	}
}

func TestTagSelection(t *testing.T) {
	setup(t)
	id := func(args ...string) string {
		out, _ := cli(t, append([]string{"identity"}, args...)...)
		return lines(out)[0]
	}
	cli(t, "keygen")
	cli(t, "keygen", "--tag", "work")
	work, _ := cli(t, "list", "--tag", "work")
	if len(lines(work)) != 1 {
		t.Fatalf("list --tag work = %q", work)
	}
	ciphertext := encryptTo(t, work)
	check := func(name, identity string, want bool) {
		t.Helper()
		if _, err := decrypt(t, ciphertext, identity); (err == nil) != want {
			t.Errorf("%s: err = %v, want success = %v", name, err, want)
		}
	}

	check("default", id(), false)
	check("flag", id("--tag", "work"), true)
	t.Setenv(tagEnv, "work")
	check("env", id(), true)
	check("flag overrides env", id("--tag", "age-key"), false)
	if out, _ := cli(t, "list"); out != work {
		t.Errorf("list with env = %q, want %q", out, work)
	}
	// The environment is not baked into the identity.
	fromEnv := id()
	t.Setenv(tagEnv, "")
	if fromEnv != id() {
		t.Error("identity depends on the environment")
	}
}

func TestManyKeysSingleFetch(t *testing.T) {
	dir := setup(t)
	for range 3 {
		cli(t, "keygen")
	}
	out, _ := cli(t, "list")
	rs := lines(out)
	os.Remove(filepath.Join(dir, "log"))
	id, _ := cli(t, "identity")
	if _, err := decrypt(t, encryptTo(t, rs[2]), lines(id)[0]); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(opLog(t, dir), "\n"); got != 2 {
		t.Errorf("op was run %d times, want 2", got)
	}
}

func TestOtherItemsWithTag(t *testing.T) {
	dir := setup(t)
	addItem(t, dir, &item{ID: "a", Title: "Unrelated", Tags: []string{"age-key"},
		Fields: []field{{ID: "x", Type: "STRING", Label: "x", Value: "y"}}})
	addItem(t, dir, &item{ID: "b", Title: "Broken", Tags: []string{"age-key"},
		Fields: []field{{ID: "x", Type: "CONCEALED", Label: "x", Value: "AGE-SECRET-KEY-PQ-1NOPE"}}})
	// A hand-made item, with different labels and stray whitespace.
	k, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	addItem(t, dir, &item{ID: "c", Title: "Manual", Tags: []string{"age-key/old"},
		Fields: []field{{ID: "x", Type: "CONCEALED", Label: "my key", Value: " " + k.String() + "\n"}}})

	id, _ := cli(t, "identity")
	msgs, err := decrypt(t, encrypt(t, k.Recipient()), lines(id)[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 1 || !strings.Contains(msgs[0], `"Broken"`) {
		t.Errorf("messages = %q", msgs)
	}
	if strings.Contains(strings.Join(msgs, ""), "NOPE") {
		t.Error("secret leaked in message")
	}
}

func TestMixedKeysAsRecipient(t *testing.T) {
	setup(t)
	cli(t, "keygen")
	cli(t, "keygen", "--pq=false")
	s, _ := cli(t, "identity")
	id, _ := client(t, lines(s)[0])
	if _, err := tryEncrypt(id.Recipient()); err == nil || !strings.Contains(err.Error(), "can't be mixed") {
		t.Errorf("err = %v", err)
	}
}

func TestFailures(t *testing.T) {
	dir := setup(t)
	s, _ := cli(t, "identity")
	id := lines(s)[0]
	k, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := encrypt(t, k.Recipient())

	msgs, err := decrypt(t, ciphertext, id)
	if err == nil || len(msgs) != 1 || !strings.Contains(msgs[0], `tagged "age-key"`) {
		t.Errorf("no items: err = %v, messages = %q", err, msgs)
	}

	// Passphrase-encrypted files must not cause a 1Password prompt.
	os.Remove(filepath.Join(dir, "log"))
	sr, err := age.NewScryptRecipient("x")
	if err != nil {
		t.Fatal(err)
	}
	sr.SetWorkFactor(1)
	if _, err := decrypt(t, encrypt(t, sr), id); err == nil {
		t.Error("decrypted passphrase file")
	}
	if log := opLog(t, dir); log != "" {
		t.Errorf("op was run: %s", log)
	}

	t.Setenv("FAKE_OP_ERROR", "[ERROR] not signed in")
	if _, err := decrypt(t, ciphertext, id); err == nil || !strings.Contains(err.Error(), "not signed in") {
		t.Errorf("op failure: err = %v", err)
	}
	if code := run([]string{"keygen"}, io.Discard, io.Discard); code != 1 {
		t.Errorf("keygen with failing op: exit code %d", code)
	}
}

func TestUsage(t *testing.T) {
	setup(t)
	for _, args := range [][]string{
		nil, {"nope"}, {"list", "extra"}, {"list", "--nope"}, {"keygen", "--tag", "a,b"}, {"identity", "--tag", ""},
	} {
		if code := run(args, io.Discard, io.Discard); code != 2 {
			t.Errorf("%q: exit code %d, want 2", args, code)
		}
	}
	for _, args := range [][]string{{"--help"}, {"keygen", "--help"}} {
		if out, _ := cli(t, args...); out != usage {
			t.Errorf("%q: got %q", args, out)
		}
	}
	if out, _ := cli(t, "--version"); strings.TrimSpace(out) == "" {
		t.Error("--version printed nothing")
	}
	// The installed binary dispatches the same way.
	if out, err := exec.Command("age-plugin-1password", "--help").Output(); err != nil || string(out) != usage {
		t.Errorf("binary --help: %v, %q", err, out)
	}
}
