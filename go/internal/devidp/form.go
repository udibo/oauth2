package devidp

import (
	"net/http"
	"time"

	"github.com/udibo/oauth2/go"
)

const formCookie = "dev_idp_form"

type formGrant struct {
	kind, target, browser, session string
	expires                        time.Time
}

func (p *provider) formPage(kind string, v view) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		browser := cookieID(r, formCookie)
		if !oauth2.ValidVerifier(browser) {
			browser = oauth2.NewVerifier()
			http.SetCookie(w, p.cookie(formCookie, browser, 0))
		}
		token := oauth2.NewVerifier()
		now := p.clock()
		s := p.state
		s.mu.Lock()
		for key, f := range s.forms {
			if !now.Before(f.expires) {
				delete(s.forms, key)
			}
		}
		if len(s.forms) >= 10000 {
			s.mu.Unlock()
			problem(w, http.StatusServiceUnavailable, "too many pending forms")
			return
		}
		s.forms[token] = formGrant{kind, v.Return, browser, cookieID(r, sessionCookie), now.Add(10 * time.Minute)}
		s.mu.Unlock()
		v.Token = token
		page(kind, v)(w, r)
	}
}
func (p *provider) consumeForm(r *http.Request, kind, target string) bool {
	token := r.PostForm.Get("form_token")
	s := p.state
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.forms[token]
	if !ok || f.kind != kind || f.target != target || f.browser != cookieID(r, formCookie) || f.session != cookieID(r, sessionCookie) {
		return false
	}
	delete(s.forms, token)
	return p.clock().Before(f.expires)
}
