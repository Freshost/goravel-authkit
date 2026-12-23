package middleware

import (
	"errors"
	contractshttp "github.com/goravel/framework/contracts/http"
	"github.com/goravel/framework/facades"

	"github.com/freshost/goravel-authkit/helpers"
	"github.com/freshost/goravel-authkit/repositories"
	"github.com/freshost/goravel-authkit/services"
)

// RememberLogin re-establishes a session from a valid "remember me" cookie when
// the request has no live session. It must run BEFORE Authenticated (so the
// freshly-logged-in user is seen) and only matters on guarded routes. When the
// cookie is missing, already-authenticated, or invalid it is a transparent
// no-op (invalid cookies are cleared). On success it logs the user in via the
// native session guard, stamps password_changed_at, rotates the session id,
// re-issues the rotated remember cookie, and audits the silent login. A disabled
// account is refused and its remember tokens revoked. Pass a nil audit to skip
// the audit write.
func RememberLogin(guard, rememberCookieName string, users repositories.UsersRepository, remember *services.Remember, audit *services.Audit, sessions *services.Sessions) contractshttp.Middleware {
	return &rememberLoginMiddleware{
		guard:              guard,
		rememberCookieName: rememberCookieName,
		users:              users,
		remember:           remember,
		audit:              audit,
		sessions:           sessions,
	}
}

type rememberLoginMiddleware struct {
	guard              string
	rememberCookieName string
	users              repositories.UsersRepository
	remember           *services.Remember
	audit              *services.Audit
	sessions           *services.Sessions
}

func (middleware *rememberLoginMiddleware) Handle(ctx contractshttp.Context) {
	guard := middleware.guard
	rememberCookieName := middleware.rememberCookieName
	users := middleware.users
	remember := middleware.remember
	audit := middleware.audit
	sessions := middleware.sessions
	// Already authenticated, or no remember cookie: nothing to do.
	sess := ctx.Request().Session()
	if sess == nil {
		_ = ctx.Response().Json(503, contractshttp.Json{"error": "authentication_unavailable"}).Abort()
		return
	}
	auth := facades.Auth(ctx).Guard(guard)
	if auth.Check() {
		ctx.Request().Next()
		return
	}
	cookie := helpers.ReadRememberCookie(ctx, rememberCookieName)
	if cookie == "" {
		ctx.Request().Next()
		return
	}

	credential, rotated, err := remember.ResolveVerified(ctx.Context(), cookie)
	unavailable := func() {
		// A superseded validator would trigger replay detection after the grace window.
		if rotated != "" {
			helpers.ClearRememberCookie(ctx, rememberCookieName)
		}
		_ = ctx.Response().Json(503, contractshttp.Json{"error": "authentication_unavailable"}).Abort()
	}
	if errors.Is(err, services.ErrInternal) {
		unavailable()
		return
	}
	if err != nil {
		helpers.ClearRememberCookie(ctx, rememberCookieName)
		ctx.Request().Next()
		return
	}

	// Confirm the account still exists and is not locked (loaded from the
	// instance's table, not Goravel's model-bound provider). A remember token
	// issued before password_changed_at is invalid even if physical cleanup
	// failed, so reset/disable credentials cannot later revive.
	userID := credential.UserID
	user, err := users.FindByID(ctx.Context(), userID)
	if err != nil {
		unavailable()
		return
	}
	if user == nil || user.IsDisabled() || !credential.CredentialStamp.Equal(user.PasswordChangedAt) {
		_ = remember.Revoke(ctx.Context(), cookie)
		helpers.ClearRememberCookie(ctx, rememberCookieName)
		ctx.Request().Next()
		return
	}

	// LoginUsingID destroys the old session ID and stages a new cookie.
	headers := ctx.Response().Writer().Header()
	previous := headers.Values("Set-Cookie")
	if _, err := auth.LoginUsingID(userID.String()); err != nil {
		unavailable()
		return
	}
	rollback := func() {
		sess.Forget(helpers.PasswordChangedAtKey(guard), helpers.SessionTrackingTokenKey(guard))
		_ = auth.Logout()
		headers["Set-Cookie"] = previous
		unavailable()
	}

	sess.Put(helpers.PasswordChangedAtKey(guard), FormatPasswordTimestamp(user.PasswordChangedAt))
	// A rotated remember credential does not prove a fresh interactive login.
	helpers.ClearAuthentication(ctx, guard)
	if sessions != nil {
		if old := helpers.SessionTrackingToken(ctx, guard); old != "" && old != credential.SessionID {
			if err := sessions.Forget(ctx.Context(), old); err != nil {
				rollback()
				return
			}
		}
		sess.Put(helpers.SessionTrackingTokenKey(guard), credential.SessionID)
		if err := sessions.Track(ctx.Context(), credential.SessionID, user.ID, ctx.Request().Ip(), ctx.Request().Header("User-Agent", ""), credential.Selector); err != nil {
			rollback()
			return
		}
	}
	// Save ages flash data. Keep it available to the handler and leave the
	// normal end-of-request save in place for any subsequent mutations.
	sess.Reflash()
	if err := sess.Save(); err != nil {
		rollback()
		return
	}

	// Resolve returns an empty value when a concurrent request already rotated
	// the cookie — in that case leave the existing cookie untouched.
	if rotated != "" {
		helpers.SetRememberCookie(ctx, rememberCookieName, rotated, remember.TTL())
	}

	if audit != nil {
		id := user.ID
		rid := id.String()
		if err := audit.Log(ctx.Context(), services.AuditEntry{
			ActorID: &id, ActorEmail: user.Email, Action: "auth.login_remember", ResourceType: "user", ResourceID: &rid, IP: ctx.Request().Ip(),
		}); err != nil {
			facades.Log().Errorf("audit auth.login_remember: %v", err)
		}
	}

	ctx.Request().Next()
}

func (middleware *rememberLoginMiddleware) Signature() string {
	return "goravel-authkit.remember-login." + middleware.guard
}
