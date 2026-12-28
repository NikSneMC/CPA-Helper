package app

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"cpa-helper/backend/internal/oidc"
	"cpa-helper/backend/internal/security"
	"golang.org/x/oauth2"
)

func (a *App) localAllowed(admin bool) bool { return a.sso.Mode != "oidc" || admin && a.sso.LocalAdmin }

func (a *App) localCookie(w http.ResponseWriter, id int, secret string) error {
	return security.SetLoginCookie(w, id, secret, 0, 0, a.sso.Secure)
}

func (a *App) providers(w http.ResponseWriter, r *http.Request) error {
	if err := requireMethod(r, http.MethodGet); err != nil {
		return err
	}
	count, err := a.userCount(r.Context())
	if err != nil {
		return err
	}
	setup := count == 0 && a.sso.Mode != "oidc"
	writeJSON(w, http.StatusOK, map[string]any{
		"mode": a.sso.Mode, "local_login": a.localAllowed(true), "setup_required": setup,
		"oidc": map[string]any{
			"enabled": a.sso.Issuer != "" && !setup, "auto_redirect": a.sso.AutoRedirect,
			"display_name": a.sso.DisplayName, "login_url": "/api/auth/oidc/login",
		},
	})
	return nil
}

type loginFlow struct {
	browser, nonce, verifier, target string
	link                             int
	expires                          time.Time
}

type loginFlows struct {
	sync.Mutex
	pending map[string]loginFlow
}

func (f *loginFlows) add(state string, flow loginFlow) bool {
	f.Lock()
	defer f.Unlock()
	if f.pending == nil {
		f.pending = make(map[string]loginFlow)
	}
	for k, v := range f.pending {
		if time.Now().After(v.expires) {
			delete(f.pending, k)
		}
	}
	if len(f.pending) >= 4096 {
		return false
	}
	f.pending[state] = flow
	return true
}

func (f *loginFlows) take(state, browser string) (loginFlow, bool) {
	f.Lock()
	defer f.Unlock()
	v, ok := f.pending[state]
	if !ok || v.browser != browser {
		return loginFlow{}, false
	}
	delete(f.pending, state)
	return v, time.Now().Before(v.expires)
}

func returnPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.IsAbs() || u.Host != "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(u.Path, "//") || strings.ContainsAny(u.Path, "\\\r\n\t") || strings.HasPrefix(u.Path, "/api/") || u.Path == "/login" {
		return "/"
	}
	return u.String()
}

const flowCookie = "cpa_oidc_browser"

func (a *App) handleOIDC(w http.ResponseWriter, r *http.Request, path string) error {
	if a.sso.Issuer == "" {
		return notFoundError("Not Found")
	}
	w.Header().Set("Referrer-Policy", "no-referrer")
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	flow := loginFlow{target: returnPath(r.URL.Query().Get("redirect")), browser: rand.Text(), nonce: rand.Text(), verifier: oauth2.GenerateVerifier(), expires: time.Now().Add(5 * time.Minute)}
	if path == "/oidc/link" {
		if r.Method != http.MethodPost && r.Method != http.MethodDelete {
			return methodNotAllowed()
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			return forbiddenError("请求无效")
		}
		user, err := a.currentUser(ctx, r)
		if err != nil {
			return err
		}
		if r.Method == http.MethodDelete {
			if !user.CanUnlink {
				return forbiddenError("无法解除绑定")
			}
			if _, err := a.db.ExecContext(ctx, `DELETE FROM user_identities WHERE user_id=? AND issuer=?`, user.ID, a.sso.Issuer); err != nil {
				return err
			}
			w.WriteHeader(http.StatusNoContent)
			return nil
		}
		if !user.CanLink {
			return forbiddenError("无法绑定账号")
		}
		flow.link = user.ID
		flow.target = "/account/settings"
	} else {
		if err := requireMethod(r, http.MethodGet); err != nil {
			return err
		}
		if path == "/oidc/callback" {
			return a.callback(ctx, w, r)
		}
	}
	state := rand.Text()
	location, err := a.sso.Start(ctx, state, flow.nonce, flow.verifier)
	if err != nil || !a.flows.add(state, flow) {
		if flow.link != 0 {
			return appError("oidc_unavailable", 503, "身份提供商暂时不可用")
		}
		http.Redirect(w, r, "/login?error=provider", 303)
		return nil
	}
	http.SetCookie(w, &http.Cookie{Name: flowCookie, Value: flow.browser, MaxAge: 300, Path: "/api/auth/oidc", Secure: a.sso.Secure, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	if flow.link != 0 {
		writeJSON(w, 200, map[string]string{"url": location})
	} else {
		http.Redirect(w, r, location, 303)
	}
	return nil
}

func (a *App) callback(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	fail := func(reason string) error { http.Redirect(w, r, "/login?error="+reason, 303); return nil }
	cookie, err := r.Cookie(flowCookie)
	if err != nil {
		return fail("session")
	}
	q := r.URL.Query()
	flow, ok := a.flows.take(q.Get("state"), cookie.Value)
	if !ok || q.Get("code") == "" || q.Has("error") {
		return fail("session")
	}
	if flow.link != 0 {
		user, err := a.currentUser(ctx, r)
		if err != nil || !user.CanLink || user.ID != flow.link {
			return fail("session")
		}
	}
	external, err := a.sso.Finish(ctx, q.Get("code"), flow.nonce, flow.verifier)
	if errors.Is(err, oidc.ErrDenied) {
		return fail("denied")
	}
	if err != nil {
		return fail("provider")
	}
	id, link, err := a.resolveExternal(ctx, external, flow.link)
	if errors.Is(err, errCollision) {
		return fail("collision")
	}
	if err != nil {
		return fail("denied")
	}
	cfg, err := a.loadConfig(ctx)
	if err != nil {
		return err
	}
	if err := security.SetLoginCookie(w, id, cfg.SessionSecret, link, a.sso.Lifetime, a.sso.Secure); err != nil {
		return err
	}
	http.Redirect(w, r, flow.target, 303)
	return nil
}

var errCollision = errors.New("identity or username already in use")

func (a *App) resolveExternal(ctx context.Context, x oidc.Identity, linkUser int) (int, int64, error) {
	a.usernameMu.Lock()
	defer a.usernameMu.Unlock()
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	now := dbTime(time.Now())
	var id int
	var link int64
	err = tx.QueryRowContext(ctx, `SELECT id,user_id FROM user_identities WHERE issuer=? AND subject=?`, a.sso.Issuer, x.Subject).Scan(&link, &id)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		id = linkUser
		if id == 0 {
			username, nickname := x.Username, x.Nickname
			if username == "" {
				username = x.Subject
			}
			if nickname == "" {
				nickname = username
			}
			var count, collision int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*),COUNT(CASE WHEN username=? THEN 1 END) FROM users`, username).Scan(&count, &collision); err != nil {
				return 0, 0, err
			}
			if collision != 0 {
				return 0, 0, errCollision
			}
			if !a.sso.AllowSignup || count == 0 && (a.sso.Mode != "oidc" || !x.Admin) {
				return 0, 0, oidc.ErrDenied
			}
			res, err := tx.ExecContext(ctx, `INSERT INTO users(username,nickname,is_admin,created_at,updated_at) VALUES(?,?,?,?,?)`, username, nickname, x.Admin && (count == 0 || a.sso.Managed), now, now)
			if err != nil {
				return 0, 0, err
			}
			uid, err := res.LastInsertId()
			if err != nil {
				return 0, 0, err
			}
			id = int(uid)
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO user_identities(user_id,issuer,subject,email,profile_username,profile_name,created_at,last_login_at) VALUES(?,?,?,?,?,?,?,?)`, id, a.sso.Issuer, x.Subject, x.Email, x.Username, x.Nickname, now, now)
		if err != nil {
			return 0, 0, err
		}
		link, err = res.LastInsertId()
		if err != nil {
			return 0, 0, err
		}
	case err != nil:
		return 0, 0, err
	case linkUser != 0:
		return 0, 0, errCollision
	default:
		if _, err := tx.ExecContext(ctx, `UPDATE user_identities SET email=COALESCE(NULLIF(?,''),email),
   profile_username=COALESCE(NULLIF(?,''),profile_username),profile_name=COALESCE(NULLIF(?,''),profile_name),
   last_login_at=? WHERE id=?`, x.Email, x.Username, x.Nickname, now, link); err != nil {
			return 0, 0, err
		}
	}
	if err := syncProfile(ctx, tx, id, x.Username, x.Nickname); err != nil {
		return 0, 0, err
	}
	if a.sso.Managed {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET is_admin=?,updated_at=? WHERE id=? AND is_admin<>?`, x.Admin, now, id, x.Admin); err != nil {
			return 0, 0, err
		}
	}
	return id, link, tx.Commit()
}

// Usage records are keyed by username, while API keys and balances use the stable user ID.
func syncProfile(ctx context.Context, tx *sql.Tx, id int, username, nickname string) error {
	var oldName, oldNickname string
	if err := tx.QueryRowContext(ctx, `SELECT username,nickname FROM users WHERE id=? AND disabled_at IS NULL`, id).Scan(&oldName, &oldNickname); err != nil {
		return err
	}
	if username == "" {
		username = oldName
	}
	if nickname == "" {
		nickname = oldNickname
	}
	if username == oldName && nickname == oldNickname {
		return nil
	}
	if username != oldName {
		var taken bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE username=?)
   OR EXISTS(SELECT 1 FROM usage_records WHERE usage_username=?)`, username, username).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return errCollision
		}
		if _, err := tx.ExecContext(ctx, `UPDATE usage_records SET usage_username=? WHERE usage_username=?`, username, oldName); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE user_quota_charges SET usage_username=? WHERE user_id=?`, username, id); err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE users SET username=?,nickname=?,updated_at=? WHERE id=?`, username, nickname, dbTime(time.Now()), id)
	return err
}

// Apply profiles cached before local names were synchronized, before starting the collector.
func (a *App) syncStoredProfiles(ctx context.Context) error {
	tx, err := a.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `SELECT u.id,COALESCE(i.profile_username,''),COALESCE(i.profile_name,'')
   FROM user_identities i JOIN users u ON i.user_id=u.id
   WHERE i.issuer=? AND u.disabled_at IS NULL AND
   (NULLIF(i.profile_username,'')<>u.username OR NULLIF(i.profile_name,'')<>u.nickname)`, a.sso.Issuer)
	if err != nil {
		return err
	}
	defer rows.Close()
	type profile struct {
		id                 int
		username, nickname string
	}
	var profiles []profile
	for rows.Next() {
		var p profile
		if err := rows.Scan(&p.id, &p.username, &p.nickname); err != nil {
			return err
		}
		profiles = append(profiles, p)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, p := range profiles {
		err := syncProfile(ctx, tx, p.id, p.username, p.nickname)
		if errors.Is(err, errCollision) {
			log.Printf("OIDC profile sync skipped for user %d: username already in use", p.id)
			continue
		}
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}
