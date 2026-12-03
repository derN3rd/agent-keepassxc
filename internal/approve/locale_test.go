package approve

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Every embedded locale must load: a dropped one silently falls back to English.
func TestLocalesLoad(t *testing.T) {
	files, err := localeFiles.ReadDir("locales")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if lang := strings.TrimSuffix(f.Name(), ".json"); locales[lang] == (texts{}) {
			t.Errorf("locales/%s is missing a string or its verbs differ from en.json", f.Name())
		}
	}
}

// A translation records the en.json it was made from (Source).
func TestLocalesUpToDate(t *testing.T) {
	b, err := localeFiles.ReadFile("locales/en.json")
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%x", sha256.Sum256(b))[:12]
	for lang, tx := range locales {
		if lang != "en" && tx.Source != sum {
			t.Errorf("locales/%s.json was made from another en.json (source %q, want %q); run the translate-prompts skill (.claude/skills/translate-prompts)", lang, tx.Source, sum)
		}
	}
}

// Every language must show the whole request (invariant 6) and fit the
// design example on screen.
func TestEveryLocaleShowsWholeRequest(t *testing.T) {
	read := Request{Kind: KindRead, Origin: origin, Items: []Item{github, aws}, TTL: 5 * time.Minute, TOTP: true, Reason: "push release tag"}
	search := Request{Kind: KindSearch, Origin: origin, TTL: 5 * time.Minute}
	for lang, tx := range locales {
		read.Lang, search.Lang = lang, lang
		if err := Validate(read); err != nil {
			t.Errorf("%s: design example: %v", lang, err)
			continue
		}
		msg := Message(read)
		t.Logf("%s:\n%s\n", lang, sentence(tx, msg)) // go test -v shows each prompt as macOS does
		for _, want := range []string{origin, github.Label, aws.Label, "username", "GH_USER", "password", "GH_PASS",
			"Recovery Code", "AWS_RC", "push release tag", fmt.Sprintf(tx.Minutes, 5), tx.TOTP} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: prompt lacks %q:\n%s", lang, want, msg)
			}
		}
		if err := Validate(search); err != nil {
			t.Errorf("%s: search: %v", lang, err)
		}
		if msg := Message(search); !strings.Contains(msg, origin) || !strings.Contains(msg, fmt.Sprintf(tx.Minutes, 5)) {
			t.Errorf("%s: search prompt lacks origin or duration: %q", lang, msg)
		}
	}
}

func TestMatchesRejectsBrokenTranslations(t *testing.T) {
	en := locales["en"]
	for name, edit := range map[string]func(*texts){
		"missing string":    func(x *texts) { x.TOTP = " " },
		"dropped reason":    func(x *texts) { x.Reason = "Reason given by the agent (unverified)" },
		"extra verb":        func(x *texts) { x.Field = "%[1]s as %[2]s %[3]s" },
		"wrong verb":        func(x *texts) { x.Minutes = "%[1]s minutes" },
		"stray percent":     func(x *texts) { x.TOTP = "100% expired" },
		"macos one slot":    func(x *texts) { x.MacOS = "%@ is trying." },
		"macos extra verb":  func(x *texts) { x.MacOS = "%@ is trying to %@ %s." },
		"agent twice, ttl0": func(x *texts) { x.Search = "allow %[1]s, %[1]s" },
	} {
		x := en
		edit(&x)
		if matches(x, en) {
			t.Errorf("%s: accepted", name)
		}
	}
	if !matches(en, en) {
		t.Error("en.json does not match itself")
	}
}

func TestLang(t *testing.T) {
	for tag, want := range map[string]string{
		"en-US": "en", "en-DE": "en", "": "en", "nl-NL": "en",
		"zh-Hant-TW": "en", "zh-Hant-HK": "en", "zh-TW": "en",
	} {
		if got := Lang(tag); got != want {
			t.Errorf("Lang(%q) = %q, want %q", tag, got, want)
		}
	}
	// Only languages that have a locale file map to it.
	for tag, want := range map[string]string{
		"de-DE": "de", "de": "de", "ja-JP": "ja", "zh-Hans-CN": "zh-CN", "zh_CN": "zh-CN",
		"pt-BR": "pt-BR", "pt-PT": "pt-BR", "es-419": "es", "fr-CA": "fr", "uk-UA": "uk",
	} {
		if _, ok := locales[want]; !ok {
			continue
		}
		if got := Lang(tag); got != want {
			t.Errorf("Lang(%q) = %q, want %q", tag, got, want)
		}
	}
}

func TestUnknownLangIsEnglish(t *testing.T) {
	r := Request{Kind: KindSearch, Origin: origin, TTL: time.Minute, Lang: "xx"}
	if got, want := Message(r), "allow "+origin+" to search entry titles and URLs in KeePassXC for 1 minute"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestWidth(t *testing.T) {
	for r, want := range map[rune]int{
		'a': 1, 'ä': 1, 'ğ': 1, 'ệ': 1, 'ж': 1, 'λ': 1, 'क': 1,
		'中': 2, 'あ': 2, 'カ': 2, '한': 2, 'ａ': 2, '🔑': 2, '“': 2,
	} {
		if got := width(r); got != want {
			t.Errorf("width(%q) = %d, want %d", r, got, want)
		}
	}
}
