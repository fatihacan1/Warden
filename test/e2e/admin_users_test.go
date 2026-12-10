//go:build integration

package e2e

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"github.com/fatihacan1/warden/internal/auth"
	"github.com/fatihacan1/warden/internal/domain"
)

func TestAdminUserManagementSecurity(t *testing.T) {
	a := adminLogin(t)
	c := newClient(t)
	tk := c.signUp(randEmail(), pw)

	sessions, _ := A.Store.ListActiveSessions(context.Background(), mustUUID(t, tk.UserID))
	sid := sessions[0].ID.String()

	routes := []struct {
		path string
		form url.Values
	}{
		{"/admin/users", url.Values{"email": {randEmail()}}},
		{"/admin/users/" + tk.UserID + "/profile", url.Values{"name": {"Test"}}},
		{"/admin/users/" + tk.UserID + "/sessions/" + sid + "/revoke", url.Values{}},
		{"/admin/users/" + tk.UserID + "/verify-email", url.Values{}},
		{"/admin/users/" + tk.UserID + "/password-reset", url.Values{}},
		{"/admin/users/" + tk.UserID + "/mfa/reset", url.Values{}},
		{"/admin/users/" + tk.UserID + "/identities/google/unlink", url.Values{}},
		{"/admin/users/" + tk.UserID + "/delete", url.Values{"confirm_email": {"wrong"}}},
	}

	for _, rt := range routes {
		if res, _ := adminDo(t, "POST", rt.path, a.cookie, rt.form, nil); res.StatusCode != 403 {
			t.Fatalf("%s without CSRF: %d", rt.path, res.StatusCode)
		}
		badOrigin := url.Values{}
		for k, v := range rt.form {
			badOrigin[k] = v
		}
		badOrigin.Set("_csrf", a.csrf)
		if res, _ := adminDo(t, "POST", rt.path, a.cookie, badOrigin, map[string]string{"Origin": "https://evil.example.com"}); res.StatusCode != 403 {
			t.Fatalf("%s cross-origin: %d", rt.path, res.StatusCode)
		}
	}
}

func TestAdminCreateUserAndSignIn(t *testing.T) {
	a := adminLogin(t)
	email := randEmail()
	pass := "AdminCreatedPass123!"

	// Weak password is rejected by password policy.
	res, _ := adminDo(t, "POST", "/admin/users", a.cookie, url.Values{
		"_csrf":    {a.csrf},
		"email":    {email},
		"password": {"short"},
	}, nil)
	if res.StatusCode != 303 || strings.Contains(res.Header.Get("Location"), "ok=usercreated") {
		t.Fatalf("weak password should be refused, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	// Valid user with password and roles can sign in with that password.
	res, _ = adminDo(t, "POST", "/admin/users", a.cookie, url.Values{
		"_csrf":          {a.csrf},
		"email":          {email},
		"name":           {"Ada AdminCreated"},
		"password":       {pass},
		"roles":          {"admin, editor"},
		"email_verified": {"on"},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=usercreated") {
		t.Fatalf("create user failed: %d %s", res.StatusCode, res.Header.Get("Location"))
	}

	c := newClient(t)
	r := c.do("POST", "/v1/auth/signin", map[string]string{"email": email, "password": pass}, "")
	if r.Status != 200 {
		t.Fatalf("created user sign-in failed: %d %s", r.Status, r.Body)
	}

	// Passwordless user with send_verification=on queues verification email.
	email2 := randEmail()
	res, _ = adminDo(t, "POST", "/admin/users", a.cookie, url.Values{
		"_csrf":             {a.csrf},
		"email":             {email2},
		"send_verification": {"on"},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=usercreated") {
		t.Fatalf("create passwordless user failed: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if tok := tokenFor(t, email2, "verify"); tok == "" {
		t.Fatal("expected verification token in email")
	}
}

func TestAdminUserProfileSessionVerifyResetMFA(t *testing.T) {
	a := adminLogin(t)
	c := newClient(t)
	email := randEmail()
	tk1 := c.signUp(email, pw)
	uid := mustUUID(t, tk1.UserID)
	s1List, _ := A.Store.ListActiveSessions(context.Background(), uid)
	sid1 := s1List[0].ID.String()
	sr := c.do("POST", "/v1/auth/signin", map[string]string{"email": email, "password": pw}, "").json(t)
	tk2Refresh := sr["tokens"].(map[string]any)["refresh_token"].(string)

	// Edit profile name.
	res, _ := adminDo(t, "POST", "/admin/users/"+tk1.UserID+"/profile", a.cookie, url.Values{
		"_csrf": {a.csrf},
		"name":  {"Updated Name"},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=profile") {
		t.Fatalf("update profile: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	u, err := A.Store.GetUserByID(context.Background(), uid)
	if err != nil || u.Name != "Updated Name" {
		t.Fatalf("name not updated: %+v %v", u, err)
	}

	// Revoke a single session (tk1), leaving tk2 active.
	res, _ = adminDo(t, "POST", "/admin/users/"+tk1.UserID+"/sessions/"+sid1+"/revoke", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=sessionrevoked") {
		t.Fatalf("revoke session: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if r := c.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": tk1.Refresh}, ""); r.Status != 401 {
		t.Fatalf("revoked session refresh should fail, got %d", r.Status)
	}
	if r := c.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": tk2Refresh}, ""); r.Status != 200 {
		t.Fatalf("other session refresh should still succeed, got %d", r.Status)
	}

	// Mark email as verified.
	res, _ = adminDo(t, "POST", "/admin/users/"+tk1.UserID+"/verify-email", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=emailverified") {
		t.Fatalf("verify email: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	u, _ = A.Store.GetUserByID(context.Background(), uid)
	if !u.EmailVerified() {
		t.Fatal("user email should be verified")
	}

	// Send password reset email -> standard reset email is sent.
	res, _ = adminDo(t, "POST", "/admin/users/"+tk1.UserID+"/password-reset", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=passwordreset") {
		t.Fatalf("password reset: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if tok := tokenFor(t, email, "reset"); tok == "" {
		t.Fatal("expected password reset token in email")
	}

	// Enroll TOTP, then reset 2FA from admin.
	sr3 := c.do("POST", "/v1/auth/signin", map[string]string{"email": email, "password": pw}, "").json(t)
	tk3Access := sr3["tokens"].(map[string]any)["access_token"].(string)
	tk3Refresh := sr3["tokens"].(map[string]any)["refresh_token"].(string)
	secret := c.do("POST", "/v1/me/mfa/totp/setup", nil, tk3Access).json(t)["secret"].(string)
	code, _ := totp.GenerateCodeCustom(secret, time.Now(), totp.ValidateOpts{Period: 30, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if r := c.do("POST", "/v1/me/mfa/totp/enable", map[string]string{"code": code}, tk3Access); r.Status != 200 {
		t.Fatalf("enable totp: %d %s", r.Status, r.Body)
	}

	res, _ = adminDo(t, "POST", "/admin/users/"+tk1.UserID+"/mfa/reset", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=mfareset") {
		t.Fatalf("reset mfa: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	u, _ = A.Store.GetUserByID(context.Background(), uid)
	if u.MFAEnabled() {
		t.Fatal("MFA should be disabled after admin reset")
	}
	if n, _ := A.Store.CountUnusedRecoveryCodes(context.Background(), uid); n != 0 {
		t.Fatalf("recovery codes should be deleted, got %d", n)
	}
	if r := c.do("POST", "/v1/auth/refresh", map[string]string{"refresh_token": tk3Refresh}, ""); r.Status != 401 {
		t.Fatalf("sessions should be revoked after MFA reset, got %d", r.Status)
	}
}

func TestAdminUnlinkIdentityAndDeleteUser(t *testing.T) {
	a := adminLogin(t)
	ctx := context.Background()

	// Create passwordless user with a single social identity.
	email := randEmail()
	u, err := A.Auth.CreateUser(ctx, auth.CreateUserInput{Email: email}, "e2e", domain.RequestMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := A.Store.CreateIdentity(ctx, &domain.Identity{
		ID: uuid.Must(uuid.NewV7()), UserID: u.ID, Provider: "github", Subject: "gh-" + u.ID.String(), Email: email,
	}); err != nil {
		t.Fatal(err)
	}

	// Unlinking last sign-in method must be refused.
	res, _ := adminDo(t, "POST", "/admin/users/"+u.ID.String()+"/identities/github/unlink", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || strings.Contains(res.Header.Get("Location"), "ok=identityunlinked") {
		t.Fatalf("unlinking last credential should be refused, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if ids, _ := A.Store.ListIdentities(ctx, u.ID); len(ids) != 1 {
		t.Fatalf("identity should still exist, got %d", len(ids))
	}

	// Add a second identity, then unlinking github succeeds.
	if err := A.Store.CreateIdentity(ctx, &domain.Identity{
		ID: uuid.Must(uuid.NewV7()), UserID: u.ID, Provider: "google", Subject: "go-" + u.ID.String(), Email: email,
	}); err != nil {
		t.Fatal(err)
	}
	res, _ = adminDo(t, "POST", "/admin/users/"+u.ID.String()+"/identities/github/unlink", a.cookie, url.Values{
		"_csrf": {a.csrf},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=identityunlinked") {
		t.Fatalf("unlink github with backup credential: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if ids, _ := A.Store.ListIdentities(ctx, u.ID); len(ids) != 1 || ids[0].Provider != "google" {
		t.Fatalf("expected only google identity left, got %+v", ids)
	}

	// Delete with wrong typed email must be refused.
	res, _ = adminDo(t, "POST", "/admin/users/"+u.ID.String()+"/delete", a.cookie, url.Values{
		"_csrf":         {a.csrf},
		"confirm_email": {"wrong@example.com"},
	}, nil)
	if res.StatusCode != 303 || strings.Contains(res.Header.Get("Location"), "ok=userdeleted") {
		t.Fatalf("delete with wrong email should be refused, got %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := A.Store.GetUserByID(ctx, u.ID); err != nil {
		t.Fatalf("user should still exist after failed delete: %v", err)
	}

	// Delete with exact typed email succeeds.
	res, _ = adminDo(t, "POST", "/admin/users/"+u.ID.String()+"/delete", a.cookie, url.Values{
		"_csrf":         {a.csrf},
		"confirm_email": {email},
	}, nil)
	if res.StatusCode != 303 || !strings.Contains(res.Header.Get("Location"), "ok=userdeleted") {
		t.Fatalf("delete user failed: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if _, err := A.Store.GetUserByID(ctx, u.ID); err == nil {
		t.Fatal("user should be deleted")
	}
}
