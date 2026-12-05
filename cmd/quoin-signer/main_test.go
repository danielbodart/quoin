package main

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/danielbodart/quoin/internal/agentsrv"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestServeRefusesToStartWithoutTheAgentFd(t *testing.T) {
	os.Unsetenv("LISTEN_PID")
	os.Unsetenv("LISTEN_FDS")
	os.Unsetenv("LISTEN_FDNAMES")
	me, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	path := writeConfig(t, `{"forUser": "`+me.Username+`", "terminal": "allow"}`)
	err = runServe([]string{"-config", path})
	if err == nil || !strings.Contains(err.Error(), "no socket named agent") {
		t.Errorf("got %v", err)
	}
}

func TestAConfigReadsEverySetting(t *testing.T) {
	path := writeConfig(t, `{
		"forUser": "dan", "terminal": "ask",
		"sshsig": {"git": "allow", "file": "ask"},
		"ssh": {"hosts": {"github.com": "allow", "gitlab.com": "ask", "*.example": "allow", "**.bodar.com": "ask"},
			"forwardedThrough": ["dan-blade", "*-mac"]},
		"policy": {"courier": "/run/quoin-courier/sock", "allowedSigners": "/etc/quoin/allowed_signers", "fileName": "chase.json"},
		"loginSigners": ["proxy.service"], "policySigners": ["proxy.service", "helper.service"]
	}`)
	c, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	want := &config{
		ForUser: "dan", Terminal: agentsrv.Ask,
		SSHSIG: map[string]agentsrv.Rule{"git": agentsrv.Allow, "file": agentsrv.Ask},
		SSH: sshConfig{Hosts: map[string]agentsrv.Rule{"github.com": agentsrv.Allow, "gitlab.com": agentsrv.Ask,
			"*.example": agentsrv.Allow, "**.bodar.com": agentsrv.Ask},
			ForwardedThrough: []string{"dan-blade", "*-mac"}},
		Policy:       &policyConfig{Courier: "/run/quoin-courier/sock", AllowedSigners: "/etc/quoin/allowed_signers", FileName: "chase.json"},
		LoginSigners: []string{"proxy.service"}, PolicySigners: []string{"proxy.service", "helper.service"},
	}
	if !reflect.DeepEqual(c, want) {
		t.Errorf("got %+v", c)
	}
	if err := runCheck([]string{path}); err != nil {
		t.Error(err)
	}
}

func TestAConfigThatWouldSilentlyNotApplyIsRefused(t *testing.T) {
	for _, bad := range []string{
		`{"terminal": "allow"}`,
		`{"forUser": "dan"}`,
		`{"forUser": "dan", "terminal": "refuse"}`,
		`{"forUser": "dan", "terminal": "allow", "sshsig": {"git": "yes"}}`,
		`{"forUser": "dan", "terminal": "allow", "sshsig": {"": "allow"}}`,
		`{"forUser": "dan", "terminal": "allow", "sshsig": {"quoin-policy:~/x": "allow"}}`,
		`{"forUser": "dan", "terminal": "allow", "sshsig": {"quoin-policy": "ask"}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"github.com": "refuse"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"github.com,evil": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"git**.com": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"a.**": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"a..b": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"|1|c2FsdA==|aGFzaA==": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"hosts": {"!evil": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"forwardedThrough": [""]}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"forwardedThrough": ["dan-blade,evil"]}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"forwardedThrough": ["dan-blade", "dan-blade"]}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"forwardedThrough": "dan-blade"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "sock", "allowedSigners": "/a", "fileName": "chase.json"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "/s", "allowedSigners": "/a/../b", "fileName": "chase.json"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "/s", "allowedSigners": "/a", "fileName": "chase.json.sig"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "/s", "allowedSigners": "/a", "fileName": "a/b"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "/s", "allowedSigners": "/a"}}`,
		`{"forUser": "dan", "terminal": "allow", "policy": {"courier": "/s", "allowedSigners": "/a", "fileName": "c", "home": "/h"}}`,
		`{"forUser": "dan", "terminal": "allow", "ssh": {"host": {"github.com": "allow"}}}`,
		`{"forUser": "dan", "terminal": "allow", "hosts": {"github.com": "allow"}}`,
		`{"forUser": "dan", "terminal": "allow"} {}`,
		`{"forUser": "dan", "terminal": "allow", "loginSigners": ["proxy"]}`,
		`{"forUser": "dan", "terminal": "allow", "loginSigners": [""]}`,
		`{"forUser": "dan", "terminal": "allow", "loginSigners": ["a/b.service"]}`,
		`{"forUser": "dan", "terminal": "allow", "policySigners": ["proxy.service", "proxy.service"]}`,
		`{"forUser": "dan", "terminal": "allow", "policySigners": ["a-very-long-name.service"]}`,
		`{"forUser": "dan", "terminal": "allow", "policySigners": "proxy.service"}`,
	} {
		if err := runCheck([]string{writeConfig(t, bad)}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}

// The schema names the same keys the decoder reads.
func TestTheSchemaMatchesTheConfig(t *testing.T) {
	var s struct {
		Properties map[string]struct {
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	if err := json.Unmarshal([]byte(schema), &s); err != nil {
		t.Fatal(err)
	}
	keys := func(typ reflect.Type) []string {
		var ks []string
		for f := range typ.Fields() {
			ks = append(ks, f.Tag.Get("json"))
		}
		slices.Sort(ks)
		return ks
	}
	var top, ssh, pol []string
	for k := range s.Properties["policy"].Properties {
		pol = append(pol, k)
	}
	slices.Sort(pol)
	if want := keys(reflect.TypeFor[policyConfig]()); !slices.Equal(pol, want) {
		t.Errorf("schema's policy has %v, config's has %v", pol, want)
	}
	for k := range s.Properties {
		top = append(top, k)
	}
	for k := range s.Properties["ssh"].Properties {
		ssh = append(ssh, k)
	}
	slices.Sort(top)
	slices.Sort(ssh)
	if want := keys(reflect.TypeFor[config]()); !slices.Equal(top, want) {
		t.Errorf("schema has %v, config has %v", top, want)
	}
	if want := keys(reflect.TypeFor[sshConfig]()); !slices.Equal(ssh, want) {
		t.Errorf("schema's ssh has %v, config's has %v", ssh, want)
	}
}

func TestKeygenTakesEcdsaOrMLDSAAlone(t *testing.T) {
	err := runKeygen([]string{"-out", t.TempDir(), "-type", "rsa"})
	if err == nil || !strings.Contains(err.Error(), `-type "rsa" is not ecdsa or mldsa44-ed25519`) {
		t.Errorf("got %v", err)
	}
}
