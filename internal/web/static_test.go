package web_test

import (
	"io/fs"
	"regexp"
	"testing"

	"github.com/Parag08/cryptomap/internal/web"
)

func TestHomepageSignInLinksOpenTheLoginForm(t *testing.T) {
	page, err := fs.ReadFile(web.Static(), "home.html")
	if err != nil {
		t.Fatal(err)
	}
	links := regexp.MustCompile(`<a [^>]*href="([^"]*)"[^>]*>Sign in</a>`).FindAllSubmatch(page, -1)
	if len(links) == 0 {
		t.Fatal("no Sign in link on the homepage")
	}
	for _, m := range links {
		if string(m[1]) != "/login" {
			t.Errorf("Sign in link points to %q, want /login", m[1])
		}
	}
}

// The server sends a strict CSP (no inline styles or scripts, same origin
// only), so the homepage must not rely on anything it blocks.
func TestHomepageWorksUnderTheCSP(t *testing.T) {
	static := web.Static()
	page, err := fs.ReadFile(static, "home.html")
	if err != nil {
		t.Fatal(err)
	}
	for name, banned := range map[string]*regexp.Regexp{
		"inline style attribute": regexp.MustCompile(`\sstyle=`),
		"inline <style>":         regexp.MustCompile(`<style`),
		"inline script":          regexp.MustCompile(`<script(>|[^>]*[^"]>)[^<]`),
		"event handler":          regexp.MustCompile(`\son[a-z]+=`),
		"other origin asset":     regexp.MustCompile(`(?:src=|<link[^>]*href=)"(https?:)?//`),
	} {
		if m := banned.Find(page); m != nil {
			t.Errorf("%s in home.html: %q", name, m)
		}
	}
	// Every asset it references is embedded.
	refs := regexp.MustCompile(`(?:src|href)="/static/([^"]+)"`).FindAllSubmatch(page, -1)
	if len(refs) < 3 {
		t.Fatalf("found %d /static/ references, want the stylesheet and two scripts", len(refs))
	}
	for _, m := range refs {
		if _, err := fs.Stat(static, string(m[1])); err != nil {
			t.Errorf("home.html references a missing file: %v", err)
		}
	}
	css, err := fs.ReadFile(static, "css/home.css")
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile(`(@import|url\((https?:)?//)[^;]*`).Find(css); m != nil {
		t.Errorf("home.css loads from another origin: %q", m)
	}
	for _, m := range regexp.MustCompile(`url\(\.\./([^)]+)\)`).FindAllSubmatch(css, -1) {
		if _, err := fs.Stat(static, string(m[1])); err != nil {
			t.Errorf("home.css references a missing file: %v", err)
		}
	}
}
