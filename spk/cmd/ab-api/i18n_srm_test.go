package main

import "testing"

func TestSwapDSMForSRM(t *testing.T) {
	m := map[string]string{
		"a": "Imports into the DSM IP block list.",
		"b": "DSM-Firewall und GeoIP",
		"c": "DSM version: {dsm}\nDSM build: {dsm_build}",
		"d": "No router words here",
	}
	swapDSMForSRM(m)
	want := map[string]string{
		"a": "Imports into the SRM IP block list.",
		"b": "SRM-Firewall und GeoIP",
		"c": "SRM version: {dsm}\nSRM build: {dsm_build}",
		"d": "No router words here",
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s: got %q want %q", k, m[k], v)
		}
	}
}
