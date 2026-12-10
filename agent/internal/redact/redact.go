// Package redact removes secrets from process command lines before they
// leave the machine.
package redact

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

const mask = "•••"

// rule masks what one pattern finds: replace is the replacement template,
// in which the secret itself has become the mask.
type rule struct {
	re      *regexp.Regexp
	replace string
}

// value is one argument: quoted, or up to the next space.
const value = `("[^"]*"|'[^']*'|\S+)`

// flagName is an option whose value is a secret, after any prefix words
// ("--db-password", "--api-token", "--secret-access-key").
const flagName = `(?:--?|/)(?:[a-z0-9]+[-_.])*(?:pass(?:word|wd|phrase)?|pwd|token|secret(?:[-_]?(?:access[-_]?)?key)?|` +
	`api[-_]?key|access[-_]?key|auth|credentials?|private[-_]?key|client[-_]?secret)`

var rules = []rule{
	// --password=x, /password=x style flags. The flag starts the line or
	// follows a space or a quote, so a path such as /usr/bin/pwd is not one.
	{regexp.MustCompile(`(?i)((?:^|[\s"'])` + flagName + `=)` + value), "${1}" + mask},
	// --token x, -auth x: the same with a space. A next word that starts
	// with "-" is taken for the next flag ("--no-auth --port 80"), not a
	// value.
	{regexp.MustCompile(`(?i)((?:^|[\s"'])` + flagName + `\s+)("[^"]*"|'[^']*'|[^\s-]\S*)`), "${1}" + mask},
	// KEY=value environment-style assignments with a secret-sounding name.
	{regexp.MustCompile(`(?i)\b([A-Z0-9_]*(?:PASSWORD|PASSWD|PASSPHRASE|_PWD|TOKEN|SECRET|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)[A-Z0-9_]*=)` + value), "${1}" + mask},
	// user:password@host in URLs, the user possibly empty (redis://:pw@…).
	// A password with an unescaped "@" in it runs to the last "@" before
	// the host.
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://[^:/\s@]*:)([^\s/?#]+)(@)`), "${1}" + mask + "${3}"},
	// HTTP headers that carry credentials: Authorization (any scheme), and
	// X-Api-Key, Private-Token, X-Vault-Token and the like.
	{regexp.MustCompile(`(?i)(\b(?:proxy-)?authorization\s*:\s*(?:[a-z][a-z0-9-]*\s+)?)("[^"]*"|'[^']*'|[^\s"']+)`), "${1}" + mask},
	// These take a space after the colon, as headers are written, so a
	// path such as /run/secrets/token:/token is not one.
	{regexp.MustCompile(`(?i)(\b(?:[a-z0-9]+-)*(?:api-?key|token|secret):\s+)("[^"]*"|'[^']*'|[^\s"']+)`), "${1}" + mask},
	// Bearer tokens.
	{regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`), "${1}" + mask},
	// Programs whose short options take a password: sshpass -p pw,
	// mysql -ppw (with a space, mysql's -p prompts and the next word is the
	// database), redis-cli -a pw, curl -u user:pw (the user is kept). Only
	// within one command of a pipeline or list.
	{regexp.MustCompile(`(\bsshpass\s+(?:-[ev]\s+)*-p\s*)` + value), "${1}" + mask},
	{regexp.MustCompile(`(\b(?:mysql[a-z]*|mariadb[a-z-]*)\b[^|;&]*?\s-p)("[^"]*"|'[^']*'|[^\s"']+)`), "${1}" + mask},
	{regexp.MustCompile(`(\bredis-cli\b[^|;&]*?\s-a\s+)` + value), "${1}" + mask},
	{regexp.MustCompile(`(\bcurl\b[^|;&]*?\s(?:-u|-U|--user|--proxy-user)(?:=|\s*)["']?[^\s:"']*:)([^\s"']+)`), "${1}" + mask},
	// Well-known token shapes, as whole words.
	{regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|` +
		`xox[abeprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|[sr]k_(?:live|test)_[A-Za-z0-9]{16,}|` +
		`(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{36}|` +
		`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})`), mask},
}

// MaxLength caps a command line on the wire.
const MaxLength = 512

// CommandLine returns cmd with secrets masked and its length capped, cut
// at a character boundary.
func CommandLine(cmd string) string {
	out := strings.TrimSpace(cmd)
	for _, r := range rules {
		out = r.re.ReplaceAllString(out, r.replace)
	}
	if len(out) > MaxLength {
		n := MaxLength
		for n > 0 && !utf8.RuneStart(out[n]) {
			n--
		}
		out = out[:n] + "…"
	}
	return out
}
