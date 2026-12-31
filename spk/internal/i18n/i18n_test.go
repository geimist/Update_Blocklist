package i18n

import "testing"

func TestResolvePriority(t *testing.T) {
	if got := Resolve("fre", "ger", "de"); got != "fre" {
		t.Fatalf("personal wins: %s", got)
	}
	if got := Resolve("def", "ger", "en"); got != "ger" {
		t.Fatalf("dsm wins: %s", got)
	}
	if got := Resolve("", "def", "de-DE,en"); got != "ger" {
		t.Fatalf("browser: %s", got)
	}
	if got := Resolve("", "def", ""); got != "ger" {
		t.Fatalf("fallback: %s", got)
	}
	if got := Resolve("enu", "ger", ""); got != "enu" {
		t.Fatalf("missing catalogue still reports the code: %s", got)
	}
}

func TestBrowserLanguages(t *testing.T) {
	for accept, want := range map[string]string{
		"ja": "jpn", "ja-JP,ja;q=0.9": "jpn", "es-ES,es;q=0.9": "spn", "nb-NO": "nor", "nn": "nor",
		"pt": "ptg", "pt-PT": "ptg", "pt-BR,pt;q=0.9": "ptb",
		"zh-CN,zh;q=0.9": "chs", "zh-Hans-CN": "chs", "zh-TW": "cht", "zh-Hant-TW": "cht", "zh-HK": "cht",
		"en-GB": "enu", "fi": "ger",
	} {
		if got := Resolve("", "def", accept); got != want {
			t.Errorf("%q: got %s, want %s", accept, got, want)
		}
	}
}
