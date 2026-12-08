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
