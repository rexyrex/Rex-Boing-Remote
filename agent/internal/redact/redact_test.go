package redact

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCommandLine(t *testing.T) {
	cases := map[string]string{
		"node server.js":                                   "node server.js",
		"mysql -u root --password=hunter2 db":              "mysql -u root --password=••• db",
		"app --token abcdef123456 --verbose":               "app --token ••• --verbose",
		"env DB_PASSWORD=s3cret ./run":                     "env DB_PASSWORD=••• ./run",
		"curl https://alex:pa55w0rd@example.com/x":         "curl https://alex:•••@example.com/x",
		"curl -H Authorization: Bearer abcdefghijklmnop":   "curl -H Authorization: Bearer •••",
		"git push https://ghp_abcdefghijklmnopqrstuvwxyz1": "git push https://•••",
	}
	for in, want := range cases {
		if got := CommandLine(in); got != want {
			t.Errorf("CommandLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// Secrets in the shapes programs commonly take them.
func TestCommandLineSecrets(t *testing.T) {
	cases := map[string]string{
		// Flags with a prefix word, with = and with a space.
		"app --db-password secret --verbose":                    "app --db-password ••• --verbose",
		"app --db-password=secret":                              "app --db-password=•••",
		"minio --secret-key abc123 server /data":                "minio --secret-key ••• server /data",
		"java -Dspring.datasource.password=s3cret -jar app.jar": "java -Dspring.datasource.password=••• -jar app.jar",
		"aws --secret-access-key=wJalrXUtnFEMI":                 "aws --secret-access-key=•••",
		`sh -c "app --api-token abc123"`:                        `sh -c "app --api-token •••`, // an unquoted value runs to the next space
		"openssl enc -pass pass:hunter2 -in x":                  "openssl enc -pass ••• -in x",
		`tool.exe /password secret /quiet`:                      `tool.exe /password ••• /quiet`,
		"MYSQL_PWD=hunter2 mysqldump db":                        "MYSQL_PWD=••• mysqldump db",
		"BORG_PASSPHRASE=x borg create ::a":                     "BORG_PASSPHRASE=••• borg create ::a",
		// Program-specific short options.
		"sshpass -p hunter2 ssh alex@host":                 "sshpass -p ••• ssh alex@host",
		"sshpass -phunter2 ssh alex@host":                  "sshpass -p••• ssh alex@host",
		"sshpass -e ssh -p 2222 alex@host":                 "sshpass -e ssh -p 2222 alex@host",
		"/usr/bin/mysql -h db -P 3306 -uroot -psecret app": "/usr/bin/mysql -h db -P 3306 -uroot -p••• app",
		`mysqldump -u root -p"se cret" app`:                `mysqldump -u root -p••• app`,
		"mysql -u root -p app":                             "mysql -u root -p app",
		"redis-cli -h cache -a hunter2 ping":               "redis-cli -h cache -a ••• ping",
		"curl -u alex:hunter2 https://example.com":         "curl -u alex:••• https://example.com",
		"curl --user=alex:hunter2 https://x":               "curl --user=alex:••• https://x",
		"curl -u alex https://example.com":                 "curl -u alex https://example.com",
		// Headers.
		`curl -H "Authorization: Basic YWxleDpodW50ZXIy" https://x`: `curl -H "Authorization: Basic •••" https://x`,
		`curl -H "Authorization: token abc123" https://x`:           `curl -H "Authorization: token •••" https://x`,
		`curl -H "X-Api-Key: abc123" https://x`:                     `curl -H "X-Api-Key: •••" https://x`,
		`curl --header "PRIVATE-TOKEN: abc123" https://x`:           `curl --header "PRIVATE-TOKEN: •••" https://x`,
		// URLs.
		"curl https://alex:p@ss@example.com/x":       "curl https://alex:•••@example.com/x",
		"redis-cli -u redis://:hunter2@cache:6379/0": "redis-cli -u redis://:•••@cache:6379/0",
		"curl http://host:8080/login?next=a@b":       "curl http://host:8080/login?next=a@b",
		"curl https://alex:pw@host?x=a@b":            "curl https://alex:•••@host?x=a@b",
		// Token shapes.
		"gh auth --with github_pat_11ABCDEFG0123456789_abcdefghijkl": "gh auth --with •••",
		"git clone https://oauth2:glpat-abcdefghij0123456789@gitlab": "git clone https://oauth2:•••@gitlab",
		"run glpat-abcdefghij0123456789xyz":                          "run •••",
		"aws --key ASIAABCDEFGHIJKLMNOP s3 ls":                       "aws --key ••• s3 ls",
		"pay sk_live_abcdefghijklmnop1234":                           "pay •••",
	}
	for in, want := range cases {
		if got := CommandLine(in); got != want {
			t.Errorf("CommandLine(%q)\n got %q\nwant %q", in, got, want)
		}
	}
}

// Command lines that only look like they carry a secret are left alone.
func TestCommandLineFalsePositives(t *testing.T) {
	for _, in := range []string{
		"/usr/bin/pwd -P",
		"/opt/app/auth --port 8080",
		"/srv/token/worker --threads 4",
		"app --no-auth --port 8080",
		"app --password-file /run/secrets/db",
		"ssh -p 2222 alex@host",
		"docker run -p 8080:80 -u 1000:1000 nginx",
		"rsync --disk-cache-directory-something x",
		"task-abcdefghijklmnopqrstuvwxyz run",
		"mysqld --port=3306 --pid-file=/run/mysqld.pid",
		"docker run -v /run/secrets/token:/token:ro app",
		"java -jar app.jar --spring.profiles.active=prod",
	} {
		if got := CommandLine(in); got != in {
			t.Errorf("CommandLine(%q) = %q, want it unchanged", in, got)
		}
	}
}

// A long command line is cut at a character boundary, never inside one
// (nor inside the mask).
func TestCommandLineCutsAtACharacter(t *testing.T) {
	for pad := 0; pad < 4; pad++ {
		in := strings.Repeat("a", pad) + strings.Repeat("é", 400)
		out := CommandLine(in)
		if !utf8.ValidString(out) || !strings.HasSuffix(out, "…") || len(out) > MaxLength+len("…") {
			t.Errorf("pad %d: %d bytes, valid %v", pad, len(out), utf8.ValidString(out))
		}
	}
	in := strings.Repeat("x", MaxLength-4) + " --token=abc"
	if out := CommandLine(in); !utf8.ValidString(out) {
		t.Errorf("cut inside the mask: %q", out[len(out)-12:])
	}
}
