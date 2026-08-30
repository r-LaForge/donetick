package auth

import (
	"strings"
	"sync/atomic"

	"donetick.com/core/config"
	uModel "donetick.com/core/internal/user/model"
)

// EmailAllowlist restricts which email addresses may hold or use an account on
// this instance. It is configured from a single environment variable
// (DT_ACCESS_CONTROL_EMAIL_ALLOWLIST, or the DT_EMAIL_ALLOWLIST alias) and is
// enforced at every authentication and account-creation entry point.
//
// The list accepts a comma, semicolon, space or newline separated mix of:
//   - exact addresses:  alice@example.com
//   - whole domains:    @example.com  or  *@example.com
//
// When the variable is empty or unset the allowlist is disabled and every
// address is permitted, which preserves upstream Donetick behaviour.
type EmailAllowlist struct {
	enabled bool
	emails  map[string]struct{}
	domains map[string]struct{}
}

// NewEmailAllowlist parses the raw configuration value into an allowlist.
func NewEmailAllowlist(raw string) *EmailAllowlist {
	a := &EmailAllowlist{
		emails:  make(map[string]struct{}),
		domains: make(map[string]struct{}),
	}

	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
	}) {
		entry = strings.ToLower(strings.TrimSpace(entry))
		entry = strings.Trim(entry, `"'`)
		if entry == "" {
			continue
		}
		switch {
		case strings.HasPrefix(entry, "*@"):
			a.domains[entry[2:]] = struct{}{}
		case strings.HasPrefix(entry, "@"):
			a.domains[entry[1:]] = struct{}{}
		default:
			a.emails[entry] = struct{}{}
		}
	}

	a.enabled = len(a.emails) > 0 || len(a.domains) > 0
	return a
}

// Enabled reports whether any allowlist entries were configured.
func (a *EmailAllowlist) Enabled() bool {
	return a != nil && a.enabled
}

// IsAllowed reports whether the given email address may access this instance.
// A disabled allowlist permits everything; an enabled one rejects blank
// addresses, since an unidentifiable account cannot be matched against the list.
func (a *EmailAllowlist) IsAllowed(email string) bool {
	if !a.Enabled() {
		return true
	}

	email = strings.ToLower(strings.TrimSpace(email))
	if email == "" {
		return false
	}
	if _, ok := a.emails[email]; ok {
		return true
	}

	// Require a non-empty local part and domain: "@corp.net" is not an
	// address and must not match a domain entry.
	at := strings.LastIndex(email, "@")
	if at <= 0 || at == len(email)-1 {
		return false
	}
	_, ok := a.domains[email[at+1:]]
	return ok
}

// Entries returns the number of configured entries, for startup logging.
func (a *EmailAllowlist) Entries() int {
	if a == nil {
		return 0
	}
	return len(a.emails) + len(a.domains)
}

// globalAllowlist holds the process-wide allowlist. It is stored in a package
// global rather than threaded through constructors because the check has to be
// applied inside middleware whose signatures are fixed by gin/fx call sites.
var globalAllowlist atomic.Pointer[EmailAllowlist]

// InitEmailAllowlist installs the process-wide allowlist from configuration.
// Call once, at startup, before the HTTP server is built.
func InitEmailAllowlist(cfg *config.Config) *EmailAllowlist {
	a := NewEmailAllowlist(cfg.AccessControl.EmailAllowlist)
	globalAllowlist.Store(a)
	return a
}

// Allowlist returns the process-wide allowlist, never nil.
func Allowlist() *EmailAllowlist {
	if a := globalAllowlist.Load(); a != nil {
		return a
	}
	return &EmailAllowlist{}
}

// IsEmailAllowed checks a raw email address against the process-wide allowlist.
func IsEmailAllowed(email string) bool {
	return Allowlist().IsAllowed(email)
}

// IsUserAllowed checks an existing account against the process-wide allowlist.
//
// Child (sub-account) users are exempt: they are created without an email
// address by a parent whose own email must already have passed this check, and
// they cannot exist independently of that parent.
func IsUserAllowed(u *uModel.User) bool {
	if !Allowlist().Enabled() {
		return true
	}
	if u == nil {
		return false
	}
	if u.UserType == uModel.UserTypeChild {
		return true
	}
	return IsEmailAllowed(u.Email)
}

// IsUserDetailsAllowed is IsUserAllowed for the UserDetails wrapper carried in
// the gin context.
func IsUserDetailsAllowed(u *uModel.UserDetails) bool {
	if u == nil {
		return !Allowlist().Enabled()
	}
	return IsUserAllowed(&u.User)
}
