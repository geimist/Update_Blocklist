package main

import "testing"

func TestCheckBlocklistType(t *testing.T) {
	valid := map[string]string{
		"all":               "all",
		"ssh":               "ssh",
		"mail,ssh":          "ssh,mail",
		"ssh, mail,ssh":     "ssh,mail",
		"ssh,all":           "all",
		"strongips,ssh,all": "all,strongips",
	}
	for in, want := range valid {
		got, err := checkSetting("blocklist_typ", in)
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "ssh,", "foo", "ssh,foo", "../ssh"} {
		if got, err := checkSetting("blocklist_typ", in); err == nil {
			t.Errorf("%q was accepted as %q", in, got)
		}
	}
}
