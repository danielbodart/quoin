package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/danielbodart/quoin/sudo"
	"golang.org/x/crypto/ssh"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func key(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func line(k ssh.PublicKey) string {
	return strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(k)), "\n")
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestServeRefusesABadConfigBeforeTheSocket(t *testing.T) {
	err := runServe([]string{"-config", writeConfig(t, `{"user": "dan"}`)})
	if err == nil || !strings.Contains(err.Error(), `unknown field "user"`) {
		t.Errorf("got %v", err)
	}
}

func TestAConfigReadsEverySetting(t *testing.T) {
	a, b := key(t), key(t)
	path := writeConfig(t, `{
		"forUser": "dan",
		"remoteKeys": [`+quote(line(a)+" alice@laptop")+`, `+quote(line(b))+`],
		"danger": {"reboot **": {"reason": "reboots this machine"},
		           "systemctl **": {"args": {"postgresql*": "touches the database"}}}
	}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]sudo.Extra{
		"reboot **":    {Reason: "reboots this machine"},
		"systemctl **": {Args: map[string]string{"postgresql*": "touches the database"}},
	}
	if c.ForUser != "dan" || len(c.RemoteKeys) != 2 || !reflect.DeepEqual(c.Danger, want) {
		t.Errorf("got %+v", c)
	}
	if len(c.keys) != 2 || !slices.Equal(c.keys[0].Marshal(), a.Marshal()) || !slices.Equal(c.keys[1].Marshal(), b.Marshal()) {
		t.Errorf("keys %v", c.keys)
	}
	if err := runCheck([]string{path}); err != nil {
		t.Error(err)
	}
}

func TestAConfigReadsExecRulesAndThePolicy(t *testing.T) {
	path := writeConfig(t, `{
		"forUser": "dan",
		"exec": {"/run/current-system/sw/bin/journalctl **": {"runAs": "root", "answer": "allow"},
		         "/run/current-system/sw/bin/journalctl ** [arg --vacuum*]": {"answer": "ask"},
		         "/run/current-system/sw/bin/lpq": {"runAs": "lp", "answer": "refuse"}},
		"policy": {"courier": "/run/quoin-courier/sock", "allowedSigners": "/etc/quoin/allowed_signers", "fileName": "chase.json"}
	}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]sudo.Rule{
		"/run/current-system/sw/bin/journalctl **":                 {RunAs: "root", Answer: "allow"},
		"/run/current-system/sw/bin/journalctl ** [arg --vacuum*]": {Answer: "ask"},
		"/run/current-system/sw/bin/lpq":                           {RunAs: "lp", Answer: "refuse"},
	}
	if !reflect.DeepEqual(c.Exec, want) || c.Policy == nil || c.Policy.FileName != "chase.json" || c.Policy.Courier != "/run/quoin-courier/sock" {
		t.Errorf("got %+v %+v", c.Exec, c.Policy)
	}
}

func TestAConfigThatWouldSilentlyNotApplyIsRefused(t *testing.T) {
	k := line(key(t))
	for _, bad := range []string{
		`{}`,
		`{"forUser": ""}`,
		`{"user": "dan"}`,
		`{"forUser": "dan", "remoteKeys": ["not a key"]}`,
		`{"forUser": "dan", "remoteKeys": [` + quote(k+"\n"+k) + `]}`,
		`{"forUser": "dan", "remoteKeys": ` + quote(k) + `}`,
		`{"forUser": "dan", "danger": {"reboot": {}}}`,
		`{"forUser": "dan", "danger": {"reboot": {"reason": ""}}}`,
		`{"forUser": "dan", "danger": {"reboot": {"why": "x"}}}`,
		`{"forUser": "dan", "danger": {"reboot": "x"}}`,
		`{"forUser": "dan", "danger": {"** reboot": {"reason": "x"}}}`,
		`{"forUser": "dan", "danger": {"systemctl **": {"args": {"quoin*": "x"}}}}`,
		`{"forUser": "dan", "danger": {"systemctl **": {"args": {"": "x"}}}}`,
		`{"forUser": "dan"} {}`,
		`{"forUser": "dan", "exec": {"journalctl **": {"answer": "allow"}}}`,
		`{"forUser": "dan", "exec": {"/run/current-system/sw/bin/id": {"answer": "yes"}}}`,
		`{"forUser": "dan", "exec": {"/run/current-system/sw/bin/id": {"answer": "allow", "runas": "root"}}}`,
		`{"forUser": "dan", "exec": {"/run/current-system/sw/bin/id": "allow"}}`,
		`{"forUser": "dan", "exec": {"/run/current-system/sw/bin/cat ** [arg shadow]": {"answer": "allow"}}}`,
		`{"forUser": "dan", "policy": {"courier": "sock", "allowedSigners": "/etc/quoin/allowed_signers", "fileName": "chase.json"}}`,
		`{"forUser": "dan", "policy": {"courier": "/run/quoin-courier/sock", "allowedSigners": "/etc/quoin/allowed_signers", "fileName": "chase.json.sig"}}`,
		`{"forUser": "dan", "policy": {"courier": "/run/quoin-courier/sock", "allowedSigners": "/etc/quoin/allowed_signers"}}`,
	} {
		if err := runCheck([]string{writeConfig(t, bad)}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// remoteKeys takes four key types, ssh-mldsa44-ed25519 among them, and
// refuses any other, on Linux and on a Mac alike.
func TestRemoteKeysAreTheFourTypesBothPlatformsVerify(t *testing.T) {
	ml, err := ssh.GenerateCompositeKey(ssh.KeyAlgoMLDSA44Ed25519)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]any{"mldsa": ml, "rsa": rk}
	for name, c := range map[string]elliptic.Curve{"p256": elliptic.P256(), "p384": elliptic.P384(), "p521": elliptic.P521()} {
		if keys[name], err = ecdsa.GenerateKey(c, rand.Reader); err != nil {
			t.Fatal(err)
		}
	}
	for name, want := range map[string]bool{"mldsa": true, "p256": true, "p384": true, "p521": false, "rsa": false} {
		s, err := ssh.NewSignerFromKey(keys[name])
		if err != nil {
			t.Fatal(err)
		}
		cfg := `{"forUser": "dan", "remoteKeys": [` + quote(line(s.PublicKey())) + `]}`
		err = runCheck([]string{writeConfig(t, cfg)})
		if (err == nil) != want || (!want && !strings.Contains(err.Error(), "not one of ecdsa-sha2-nistp256")) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The schema names the same keys the decoder reads.
func TestTheSchemaMatchesTheConfig(t *testing.T) {
	var s struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
		Defs       struct {
			Danger struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"danger"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal([]byte(schema), &s); err != nil {
		t.Fatal(err)
	}
	keys := func(typ reflect.Type) []string {
		var ks []string
		for f := range typ.Fields() {
			if tag := f.Tag.Get("json"); tag != "" {
				ks = append(ks, strings.Split(tag, ",")[0])
			}
		}
		slices.Sort(ks)
		return ks
	}
	props := func(m map[string]json.RawMessage) []string {
		var ks []string
		for k := range m {
			ks = append(ks, k)
		}
		slices.Sort(ks)
		return ks
	}
	if got, want := props(s.Properties), keys(reflect.TypeFor[config]()); !slices.Equal(got, want) {
		t.Errorf("schema has %v, config has %v", got, want)
	}
	if got, want := props(s.Defs.Danger.Properties), keys(reflect.TypeFor[sudo.Extra]()); !slices.Equal(got, want) {
		t.Errorf("schema's danger has %v, sudo.Extra has %v", got, want)
	}
	var rule struct {
		Defs struct {
			Rule struct {
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"rule"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal([]byte(schema), &rule); err != nil {
		t.Fatal(err)
	}
	if got, want := props(rule.Defs.Rule.Properties), keys(reflect.TypeFor[sudo.Rule]()); !slices.Equal(got, want) {
		t.Errorf("schema's rule has %v, sudo.Rule has %v", got, want)
	}
	if !slices.Equal(s.Required, []string{"forUser"}) {
		t.Errorf("required %v", s.Required)
	}
}

// A Mac's gate takes forUser and remoteKeys alone, and refuses a setting it
// would not apply. quoin-sudo check on Linux takes them all.
func TestAMacsConfigIsForUserAndRemoteKeysAlone(t *testing.T) {
	ok, err := loadConfig(writeConfig(t, `{"forUser": "dan", "remoteKeys": [`+quote(line(key(t)))+`]}`))
	if err != nil {
		t.Fatal(err)
	}
	if err := ok.macOS(); err != nil {
		t.Errorf("forUser and remoteKeys: %v", err)
	}
	for name, body := range map[string]string{
		"danger": `{"forUser": "dan", "danger": {"reboot **": {"reason": "reboots"}}}`,
		"exec":   `{"forUser": "dan", "exec": {"/usr/bin/id **": {"answer": "allow"}}}`,
		"policy": `{"forUser": "dan", "policy": {"courier": "/run/c", "allowedSigners": "/etc/a", "fileName": "chase.json"}}`,
	} {
		c, err := loadConfig(writeConfig(t, body))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := c.macOS(); err == nil || !strings.Contains(err.Error(), name+": not on macOS yet") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
