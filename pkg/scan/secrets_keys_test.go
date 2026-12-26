// Kestiro Copyright 2026. Licensed under the Apache License, Version 2.0.

package scan

import (
	"strings"
	"testing"
)

// A password or key written into the code is found; the word "password" in a
// translation, a label, a route or the rules of a form is none.
func TestREQ_DET010_HardcodedKeysNotWordsAboutThem(t *testing.T) {
	hits := func(rel, text string) (rules []string) {
		for _, h := range scanApp(t, map[string]string{rel: text}).Hits {
			if strings.HasPrefix(h.Rule.ID, "code.hardcoded-") {
				rules = append(rules, h.Rule.ID)
			}
		}
		return rules
	}
	for _, c := range []struct{ rel, text, want string }{
		{"config/db.js", "module.exports = { user: 'app', password: 'wint3r-Garden!' };\n", "code.hardcoded-password"},
		{"app/auth.py", "import jwt\n\ndef sign(user):\n    return jwt.encode({'sub': user}, 'change-me-later', algorithm='HS256')\n", "code.hardcoded-key"},
		{"src/session.js", "app.use(session({ secret: 'keyboard cat', resave: false }));\n", "code.hardcoded-key"},
		{"src/session3.ts", "app.use(\n  session({\n    store: new RedisStore({ client }),\n    secret: 'keyboard cat',\n    resave: false,\n  }),\n);\n", "code.hardcoded-key"},
		{"src/cookies.js", "app.use(cookieParser('mr. brown'));\n", "code.hardcoded-key"},
		{"lang/login.py", "DB_PASSWORD = 'wint3r-Garden!'\n", "code.hardcoded-password"},

		{"public/i18n/fr.json", `{"password": "Motdepasse", "newPassword": "Nouveau-mot"}` + "\n", ""},
		{"public/intl/messages/de-DE.json", `{"label": {"password": "Passwort"}}` + "\n", ""},
		{"resources/lang/es/auth.php", "<?php\nreturn ['password' => 'Contraseña'];\n", ""},
		{"src/messages.ts", "export const labels = { password: 'label.password', confirmPassword: 'label.confirm-password' };\n", ""},
		{"app/Http/Requests/Login.php", "<?php\nclass Login { public function rules() { return ['password' => 'required|string|min:12']; } }\n", ""},
		{"config/routes.rb", "Rails.application.routes.draw do\n  get '/login/forgot_password' => 'login#forgot_password'\nend\n", ""},
		{"src/quiz.js", "const quiz = { question: 'Name of the first pet?', secret: 'rex-the-dog' };\n", ""},
		{"src/session2.js", "app.use(session({ secret: process.env.SESSION_SECRET, resave: false }));\n", ""},
	} {
		if got := strings.Join(hits(c.rel, c.text), ","); got != c.want {
			t.Errorf("%s: reported %q, want %q", c.rel, got, c.want)
		}
	}
}

// redirect_to a page of the application itself is no open redirect.
func TestREQ_DET015_RedirectsInsideTheApplication(t *testing.T) {
	hits := func(to string) (n int) {
		for _, h := range scanApp(t, map[string]string{"app/controllers/tags_controller.rb": "class TagsController < ApplicationController\n  def update\n    redirect_to " + to + "\n  end\nend\n"}).Hits {
			if strings.HasPrefix(h.Rule.ID, "code.open-redirect") {
				n++
			}
		}
		return n
	}
	for _, own := range []string{"tag_path(params[:id])", "tag_url(params[:id])"} {
		if hits(own) != 0 {
			t.Errorf("redirect_to %s was reported", own)
		}
	}
	for _, open := range []string{"params[:next]", "params[:return_url], allow_other_host: true"} {
		if hits(open) != 1 {
			t.Errorf("redirect_to %s was not reported once", open)
		}
	}
}
