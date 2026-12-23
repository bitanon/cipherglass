package scan

import (
	"encoding/json"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/bitanon/pqc-scanner/internal/finding"
)

// known describes a cryptographic library. since is the first version with
// ML-KEM or ML-DSA, or "" when it has none that we have confirmed.
type known struct {
	since string
	has   string
}

var libraries = map[string]map[string]known{
	"PyPI": {
		"cryptography": {"48", "ML-KEM and ML-DSA"}, "pycryptodome": {"4.3", "ML-KEM and ML-DSA"}, "pycryptodomex": {}, "pycrypto": {},
		"pynacl": {}, "rsa": {}, "ecdsa": {}, "pyjwt": {}, "python-jose": {}, "authlib": {}, "joserfc": {}, "paramiko": {}, "pyopenssl": {},
		"liboqs-python": {"0", "ML-KEM, ML-DSA and more"}, "bcrypt": {}, "argon2-cffi": {}, "asyncssh": {}, "m2crypto": {},
	},
	"npm": {
		"jsonwebtoken": {}, "jose": {}, "node-forge": {}, "crypto-js": {}, "elliptic": {}, "tweetnacl": {}, "node-rsa": {}, "jsrsasign": {},
		"@noble/curves": {}, "@noble/secp256k1": {}, "@noble/ed25519": {}, "@noble/hashes": {}, "@noble/ciphers": {}, "libsodium-wrappers": {}, "sodium-native": {}, "openpgp": {}, "jsencrypt": {}, "bcrypt": {}, "bcryptjs": {}, "argon2": {}, "ssh2": {},
		"@noble/post-quantum": {"0", "ML-KEM, ML-DSA and SLH-DSA"},
	},
	"Go": {
		"golang.org/x/crypto": {}, "github.com/golang-jwt/jwt": {}, "github.com/go-jose/go-jose": {}, "github.com/lestrrat-go/jwx": {}, "github.com/dgrijalva/jwt-go": {}, "github.com/btcsuite/btcd/btcec": {}, "github.com/decred/dcrd/dcrec/secp256k1": {}, "github.com/ProtonMail/go-crypto": {},
		"github.com/cloudflare/circl": {"1.5", "ML-KEM and ML-DSA"}, "filippo.io/mlkem768": {"0", "ML-KEM"},
	},
	"Maven": {
		"org.bouncycastle:bcprov-jdk18on": {"1.79", "ML-KEM and ML-DSA"}, "org.bouncycastle:bcpkix-jdk18on": {"1.79", "ML-DSA certificates"}, "org.bouncycastle:bcprov-jdk15on": {}, "org.bouncycastle:bcpkix-jdk15on": {}, "org.bouncycastle:bc-fips": {},
		"io.jsonwebtoken:jjwt": {}, "io.jsonwebtoken:jjwt-api": {}, "com.auth0:java-jwt": {}, "com.nimbusds:nimbus-jose-jwt": {}, "org.bitbucket.b_c:jose4j": {}, "com.google.crypto.tink:tink": {}, "com.jcraft:jsch": {}, "org.springframework.security:spring-security-crypto": {},
	},
	"crates.io": {
		"rsa": {}, "ring": {}, "openssl": {}, "p256": {}, "p384": {}, "k256": {}, "ed25519-dalek": {}, "x25519-dalek": {}, "curve25519-dalek": {}, "jsonwebtoken": {}, "rustls": {}, "sha2": {}, "sha1": {}, "md5": {}, "md-5": {}, "aes-gcm": {}, "chacha20poly1305": {},
		"aws-lc-rs": {}, "ml-kem": {"0", "ML-KEM"}, "ml-dsa": {"0", "ML-DSA"}, "pqcrypto": {"0", "post-quantum schemes"}, "oqs": {"0", "post-quantum schemes"},
	},
	"Packagist": {"phpseclib/phpseclib": {}, "firebase/php-jwt": {}, "lcobucci/jwt": {}, "defuse/php-encryption": {}, "paragonie/halite": {}, "web-token/jwt-framework": {}},
	"RubyGems":  {"jwt": {}, "rbnacl": {}, "bcrypt": {}, "ed25519": {}, "net-ssh": {}, "openssl": {}, "json-jwt": {}},
	"NuGet":     {"bouncycastle.cryptography": {}, "portable.bouncycastle": {}, "system.identitymodel.tokens.jwt": {}, "microsoft.identitymodel.tokens": {}, "jose-jwt": {}, "ssh.net": {}},
	"pub.dev":   {"pointycastle": {}, "crypto": {}, "cryptography": {}, "encrypt": {}, "hashlib": {}, "dart_jsonwebtoken": {}, "jose": {}, "cipherlib": {"0", "ML-KEM"}},
}

var (
	rePyReq    = regexp.MustCompile(`(?m)^\s*["']?([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:[=<>~!^]=?=?\s*["']?([\w.]+))?`)
	rePoetry   = regexp.MustCompile(`(?m)^\s*["']?([A-Za-z0-9._-]+)["']?\s*=\s*(?:\{[^}\n]*version\s*=\s*)?["'][\^~=<> ]*([\w.]+)`)
	rePyList   = regexp.MustCompile(`["']([A-Za-z0-9._-]+)(?:\[[^\]]*\])?\s*(?:[=<>~!^]=?=?\s*([\w.]+)[^"']*)?["']`)
	reGoMod    = regexp.MustCompile(`(?m)^\s*(?:require\s+)?([\w.-]+\.[\w-]+/[\w./-]+|[\w-]+\.\w+/[\w./-]+)\s+v([\w.+-]+)`)
	reMavenDep = regexp.MustCompile(`(?s)<dependency>(.*?)</dependency>`)
	reXMLTag   = regexp.MustCompile(`<(groupId|artifactId|version)>\s*([^<]+?)\s*</`)
	reGradle   = regexp.MustCompile(`["']([\w.-]+):([\w.-]+):([\w.+-]+)["']`)
	reGemfile  = regexp.MustCompile(`(?m)^\s*gem\s+["']([\w-]+)["'](?:\s*,\s*["'][~<>= ]*([\w.]+)["'])?`)
	reNuGet    = regexp.MustCompile(`<Package(?:Reference|Version)\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?`)
	rePubspec  = regexp.MustCompile(`(?m)^\s{2}([a-z_0-9]+):\s*["']?[\^>=<~ ]*([\d][\w.+-]*)?`)
	// reOwnName is the name of the project itself.
	reOwnName = regexp.MustCompile(`(?m)^\s*name\s*[=:]\s*["']?([\w.\-]+)`)
	reMajor   = regexp.MustCompile(`/v\d+$`)
)

// dependencies reads a manifest and returns the cryptographic libraries in it.
func dependencies(path string, src []byte) []finding.Library {
	var out []finding.Library
	text := string(src)
	add := func(eco, name, version string, off int) {
		key := name
		if eco != "Go" && eco != "Maven" && eco != "npm" {
			key = strings.ToLower(name)
		}
		if eco == "PyPI" {
			key = strings.NewReplacer("_", "-", ".", "-").Replace(key)
		}
		k, ok := libraries[eco][reMajor.ReplaceAllString(key, "")]
		if !ok {
			return
		}
		line := 0
		if off >= 0 {
			line = 1 + strings.Count(text[:off], "\n")
		}
		out = append(out, finding.Library{Name: name, Version: version, Ecosystem: eco, File: path, Line: line, PostQuantum: k.describe(version)})
	}
	own := ""
	if m := reOwnName.FindStringSubmatch(text); m != nil {
		own = m[1]
	}
	each := func(eco string, re *regexp.Regexp, within string) {
		for _, m := range re.FindAllStringSubmatchIndex(within, -1) {
			if within[m[2]:m[3]] == own {
				continue
			}
			v := ""
			if len(m) > 4 && m[4] >= 0 {
				v = within[m[4]:m[5]]
			}
			add(eco, within[m[2]:m[3]], v, m[2])
		}
	}
	base := filepath.Base(path)
	switch {
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"), base == "constraints.txt":
		each("PyPI", rePyReq, text)
	case base == "pyproject.toml":
		each("PyPI", rePoetry, text)
		each("PyPI", rePyList, text)
	case base == "setup.py", base == "setup.cfg", base == "Pipfile":
		each("PyPI", rePyList, text)
		if base != "setup.py" {
			each("PyPI", rePyReq, text)
		}
	case base == "package.json":
		var p struct{ Dependencies, DevDependencies, PeerDependencies map[string]string }
		if json.Unmarshal(src, &p) != nil {
			return nil
		}
		for _, m := range []map[string]string{p.Dependencies, p.DevDependencies, p.PeerDependencies} {
			for n, v := range m {
				add("npm", n, strings.TrimLeft(v, "^~>=< "), strings.Index(text, strconv.Quote(n)))
			}
		}
	case base == "go.mod":
		each("Go", reGoMod, text)
	case base == "pom.xml":
		for _, m := range reMavenDep.FindAllStringSubmatchIndex(text, -1) {
			v := map[string]string{}
			for _, t := range reXMLTag.FindAllStringSubmatch(text[m[2]:m[3]], -1) {
				v[t[1]] = t[2]
			}
			if strings.HasPrefix(v["version"], "$") {
				v["version"] = ""
			}
			add("Maven", v["groupId"]+":"+v["artifactId"], v["version"], m[0])
		}
	case strings.HasSuffix(base, ".gradle"), strings.HasSuffix(base, ".gradle.kts"), base == "libs.versions.toml":
		for _, m := range reGradle.FindAllStringSubmatchIndex(text, -1) {
			add("Maven", text[m[2]:m[3]]+":"+text[m[4]:m[5]], text[m[6]:m[7]], m[0])
		}
	case base == "Cargo.toml":
		each("crates.io", rePoetry, text)
	case base == "composer.json":
		var p struct {
			Require map[string]string `json:"require"`
		}
		if json.Unmarshal(src, &p) == nil {
			for n, v := range p.Require {
				add("Packagist", n, strings.TrimLeft(v, "^~>=< "), strings.Index(text, n))
			}
		}
	case base == "Gemfile":
		each("RubyGems", reGemfile, text)
	case strings.HasSuffix(base, ".csproj"), base == "Directory.Packages.props":
		each("NuGet", reNuGet, text)
	case base == "pubspec.yaml":
		each("pub.dev", rePubspec, text)
	}
	seen := map[string]bool{}
	uniq := out[:0]
	for _, l := range out {
		if !seen[l.Name] {
			seen[l.Name] = true
			uniq = append(uniq, l)
		}
	}
	return uniq
}

func (k known) describe(version string) string {
	switch {
	case k.has == "":
		return ""
	case k.since == "0":
		return "Provides " + k.has + "."
	case version == "":
		return "Provides " + k.has + " from version " + k.since + "."
	case atLeast(version, k.since):
		return "This version provides " + k.has + "."
	}
	return "Update to " + k.since + " or later for " + k.has + "."
}

func atLeast(v, min string) bool {
	a, b := strings.Split(v, "."), strings.Split(min, ".")
	for i := range b {
		x, y := 0, 0
		if i < len(a) {
			x, _ = strconv.Atoi(strings.TrimRight(a[i], "abcdefghijklmnopqrstuvwxyz*-+"))
		}
		y, _ = strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return true
}
