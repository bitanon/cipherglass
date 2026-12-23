package rules

import (
	"strings"

	"github.com/bitanon/pqc-scanner/internal/algo"
	"github.com/bitanon/pqc-scanner/internal/source"
)

func init() {
	// Server settings. The same directives appear in files, in Helm values
	// and in heredocs, so the value is read as text up to the line's end.
	server := []rule{
		// nginx, PostgreSQL, Apache, HAProxy, Envoy, OpenSSL
		{id: "tls-groups", match: `(?m)^\s*(?:ssl_ecdh_curve|ssl_groups|ssl_conf_command\s+(?:Groups|Curves)|SSLOpenSSLConfCmd\s+(?:Groups|Curves|ECDHParameters)|ssl-default-(?:bind|server)-curves|Groups|Curves)\s*=?\s*(.+)$`, inStrings: true, emit: func(c *call) {
			v := strings.Trim(strings.TrimSpace(c.group(1)), `;"'`)
			if v == "auto" {
				return
			}
			c.groups(TLSConfig, algo.ParseList(v, algo.KeyAgreement))
		}},
		{id: "tls-groups", match: `(?m)^[^\n]*\b(?:bind|server)\s[^\n]*\bcurves\s+(\S+)`, inStrings: true, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(c.group(1), algo.KeyAgreement))
		}},
		{id: "tls-ciphers", match: `(?m)^\s*(?:ssl_ciphers|ssl_prefer_ciphers|SSLCipherSuite|SSLProxyCipherSuite|ssl-default-(?:bind|server)-ciphers(?:uites)?|CipherString|tls_cipher_list|smtpd_tls_\w*cipherlist)\s*=?\s*(.+)$`, inStrings: true, emit: func(c *call) {
			c.add(TLSConfig, algo.ParseList(strings.Trim(c.group(1), `;"' `), "")...)
		}},
		{id: "tls-versions", match: `(?mi)^\s*(?:ssl_protocols|SSLProtocol|SSLProxyProtocol|ssl_min_protocol_version|ssl_minimum_protocol_version|tls_min_version)\s*=?\s*(.+)$`, inStrings: true, emit: serverProtocols},
		{id: "tls-versions", match: `(?m)^\s*(?:ssl_max_protocol_version|MaxProtocol)\s*=\s*["']?([\w.]+)`, inStrings: true, emit: maxTLS},
		{id: "tls-versions", match: `(?m)^[^\n]*\bssl-max-ver\s+([\w.]+)`, inStrings: true, emit: maxTLS},
		{id: "tls-dhparam", match: `(?m)^\s*(?:ssl_dhparam|SSLOpenSSLConfCmd\s+DHParameters|ssl-dh-param-file)\s+\S+`, emit: fixed(TLSConfig, algo.NewDH(0))},
		{id: "openssl-config", match: `(?m)^\s*default_bits\s*=\s*(\d+)`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, source.Literal(c.group(1)).Int)) }},
		{id: "openssl-config", match: `(?m)^\s*default_md\s*=\s*(\w+)`, emit: groupName(CertUse, algo.Hash)},

		// OpenSSH
		{id: "ssh-kex", match: `(?mi)^\s*KexAlgorithms[\s=]+(\S+)`, inStrings: true, emit: func(c *call) { sshList(c, algo.KeyAgreement) }},
		{id: "ssh-hostkeys", match: `(?mi)^\s*(?:HostKeyAlgorithms|PubkeyAccepted(?:Algorithms|KeyTypes)|HostbasedAcceptedAlgorithms|CASignatureAlgorithms)[\s=]+(\S+)`, inStrings: true, emit: func(c *call) { sshList(c, algo.Signature) }},
		{id: "ssh-ciphers", match: `(?m)^\s*Ciphers[\s=]+(\S+)`, inStrings: true, emit: func(c *call) { sshList(c, "") }},
		{id: "ssh-macs", match: `(?m)^\s*MACs[\s=]+(\S+)`, inStrings: true, emit: func(c *call) { sshList(c, algo.MAC) }},
		{id: "ssh-hostkeys", match: `(?m)^\s*HostKey\s+\S*ssh_host_(rsa|dsa|ecdsa|ed25519)_key`, inStrings: true, emit: groupName(SSHConfig, algo.Signature)},

		// Java
		{id: "java-security", match: `(?m)^\s*jdk\.tls\.namedGroups\s*=\s*(.+)$`, inStrings: true, emit: func(c *call) {
			c.groups(TLSConfig, algo.ParseList(c.group(1), algo.KeyAgreement))
		}},
		// Certificate tools
		{id: "cert-key-type", match: `(?m)^\s*key-type\s*=\s*(rsa|ecdsa)\b`, emit: groupName(KeyGen, algo.PublicKey)},
		{id: "cert-key-type", match: `(?m)^\s*rsa-key-size\s*=\s*(\d+)`, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, source.Literal(c.group(1)).Int)) }},
	}
	register(server, source.Config)

	commands := []rule{
		{id: "cmd-openssl", match: `\bopenssl\s+genrsa\b([^\n;|&]*)`, inStrings: true, emit: func(c *call) { c.add(KeyGen, algo.NewRSA(algo.PublicKey, lastNumber(c.group(1)))) }},
		{id: "cmd-openssl", match: `\bopenssl\s+gendsa\b`, inStrings: true, emit: fixed(KeyGen, algo.NewDSA(0))},
		{id: "cmd-openssl", match: `-newkey["',\s]+(rsa|ec|ed25519|ed448|dsa|ml-dsa-\d+|slh-dsa-[\w-]+)(?::(\d+))?`, inStrings: true, emit: func(c *call) {
			for _, a := range algo.Parse(c.group(1), algo.PublicKey) {
				if a.Family == "RSA" {
					a = algo.NewRSA(algo.PublicKey, source.Literal(c.group(2)).Int)
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "cmd-openssl", match: `\bopenssl\s+(?:genpkey|req)\b[^\n;|&]*-(?:algorithm|algo)\s+([\w-]+)([^\n;|&]*)`, inStrings: true, emit: func(c *call) {
			for _, a := range algo.Parse(c.group(1), algo.PublicKey) {
				switch rest := c.group(2); a.Family {
				case "RSA":
					if m := mustRE(`rsa_keygen_bits:(\d+)`).FindStringSubmatch(rest); m != nil {
						a = algo.NewRSA(algo.PublicKey, source.Literal(m[1]).Int)
					}
				case "EC":
					if m := mustRE(`ec_paramgen_curve:([\w-]+)`).FindStringSubmatch(rest); m != nil {
						a = algo.NewEC(algo.PublicKey, m[1])
					}
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "cmd-openssl", match: `\bopenssl\s+ecparam\b[^\n;|&]*-name\s+([\w-]+)`, inStrings: true, emit: func(c *call) { c.add(KeyGen, algo.NewEC(algo.PublicKey, c.group(1))) }},
		{id: "cmd-openssl", match: `\bopenssl\s+dhparam\b([^\n;|&]*)`, inStrings: true, emit: func(c *call) { c.add(KeyExchange, algo.NewDH(lastNumber(c.group(1)))) }},
		{id: "cmd-openssl", match: `\bopenssl\s+(?:dgst|x509|req|ca)\b[^\n;|&]*\s-(md5|sha1|sha224|sha256|sha384|sha512)\b`, inStrings: true, emit: groupName(Hashing, algo.Hash)},
		{id: "cmd-openssl", match: `\bopenssl\s+enc\b[^\n;|&]*?\s-((?:aes|des|bf|rc4|rc2|camellia|chacha20|aria|sm4)[\w-]*)`, inStrings: true, emit: groupName(Encrypt, "")},
		{id: "cmd-ssh-keygen", match: `\bssh-keygen\b([^\n;|&]*)`, inStrings: true, emit: func(c *call) {
			t := mustRE(`-t\s*["']?(\w[\w-]*)`).FindStringSubmatch(c.group(1))
			if t == nil {
				return // also used to print or remove keys
			}
			bits := 0
			if m := mustRE(`-b\s*["']?(\d+)`).FindStringSubmatch(c.group(1)); m != nil {
				bits = source.Literal(m[1]).Int
			}
			for _, a := range algo.Parse(strings.TrimSuffix(t[1], "-sk"), algo.Signature) {
				switch a.Family {
				case "RSA":
					a = algo.NewRSA(algo.Signature, bits)
				case "ECDSA":
					a = algo.NewEC(algo.Signature, map[int]string{256: "p256", 384: "p384", 521: "p521"}[bits])
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "cmd-keytool", match: `\bkeytool\b([^\n;|&]*-genkey(?:pair)?[^\n;|&]*)`, inStrings: true, emit: func(c *call) {
			alg, bits := "", 0
			if m := mustRE(`-keyalg\s+([\w-]+)`).FindStringSubmatch(c.group(1)); m != nil {
				alg = m[1]
			}
			if m := mustRE(`-keysize\s+(\d+)`).FindStringSubmatch(c.group(1)); m != nil {
				bits = source.Literal(m[1]).Int
			}
			for _, a := range algo.Parse(alg, algo.PublicKey) {
				if a.Family == "RSA" {
					a = algo.NewRSA(algo.PublicKey, bits)
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "cmd-checksum", match: `(?:^|[\s;|&(])(md5sum|sha1sum)\b`, emit: func(c *call) { c.add(Hashing, algo.NewHash(strings.TrimSuffix(c.group(1), "sum"))) }},
		{id: "cmd-certbot", match: `\bcertbot\b[^\n;|&]*--key-type\s+(rsa|ecdsa)`, inStrings: true, emit: groupName(KeyGen, algo.PublicKey)},
	}
	register(commands, source.Shell, source.YAML)

	register([]rule{
		{id: "tf-tls-key", needs: `\btls_private_key\b`, match: `\bresource\s+"[^"]*"\s+"[^"]*"\s*\{`, emit: func(c *call) {
			if !strings.Contains(string(c.f.Code[c.m[0]:c.m[1]]), "tls_private_key") {
				return
			}
			alg := tfValue(c, "algorithm")
			for _, a := range algo.Parse(alg.Str, algo.PublicKey) {
				switch a.Family {
				case "RSA":
					bits := tfValue(c, "rsa_bits").Int
					if bits == 0 {
						bits = 2048 // the provider's default
					}
					a = algo.NewRSA(algo.PublicKey, bits)
				case "ECDSA", "EC":
					curve := tfValue(c, "ecdsa_curve").Str
					if curve == "" {
						curve = "P224" // the provider's default
					}
					a = algo.NewEC(algo.PublicKey, curve)
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "tf-aws-kms", match: `\b(?:customer_master_key_spec|key_spec|key_pair_spec)\s*=\s*`, emit: func(c *call) { c.add(KeyGen, kmsSpec(c.valueAfter().Str)...) }},
		{id: "tf-aws-acm", needs: `\baws_acm`, match: `\bkey_algorithm\s*=\s*`, emit: func(c *call) { c.add(KeyGen, kmsSpec(c.valueAfter().Str)...) }},
		{id: "tf-gcp-kms", needs: `\bgoogle_kms`, match: `\balgorithm\s*=\s*`, emit: func(c *call) { c.add(KeyGen, kmsSpec(c.valueAfter().Str)...) }},
		{id: "tf-azure-key", needs: `\bazurerm_key_vault`, match: `\bkey_type\s*=\s*`, emit: func(c *call) {
			t := strings.TrimSuffix(c.valueAfter().Str, "-HSM")
			rest := source.Span{Start: c.m[1], End: min(len(c.f.Bare), c.m[1]+400)}
			for _, a := range algo.Parse(t, algo.PublicKey) {
				if a.Family == "RSA" {
					if s, ok := c.f.Key(rest, "key_size"); ok {
						a = algo.NewRSA(algo.PublicKey, c.f.Resolve(c.f.Text(s)).Int)
					}
				} else if s, ok := c.f.Key(rest, "curve"); ok {
					a = algo.NewEC(algo.PublicKey, c.f.Resolve(c.f.Text(s)).Str)
				}
				c.add(KeyGen, a)
			}
		}},
		{id: "tf-lb-policy", match: `\bssl_policy\s*=\s*`, emit: lbPolicy},
		{id: "tf-tls-version", match: `\b(?:minimum_protocol_version|min_tls_version|minimum_tls_version|tls_min_version)\s*=\s*`, emit: func(c *call) { minVersion(c, c.valueAfter().Str) }},
	}, source.Terraform)

	register([]rule{
		{id: "yaml-kms", match: `(?m)^\s*(?:KeySpec|CustomerMasterKeySpec|KeyAlgorithm)\s*:\s*["']?([\w-]+)`, inStrings: true, emit: func(c *call) { c.add(KeyGen, kmsSpec(c.group(1))...) }},
		{id: "yaml-lb-policy", match: `(?m)^\s*(?:SslPolicy|alb\.ingress\.kubernetes\.io/ssl-policy)\s*:\s*["']?([\w-]+)`, inStrings: true, emit: func(c *call) { elbPolicy(c, c.group(1)) }},
		{id: "yaml-cert-manager", needs: `cert-manager\.io`, match: `(?m)^(\s*)privateKey\s*:\s*\n`, emit: certManager},
		{id: "yaml-tls-groups", match: `(?m)^\s*(?:ecdh_curves|curvePreferences|ecdhCurves|curve_preferences)\s*:\s*(\[[^\]]*\]|(?:\n\s*-\s*\S+)+)`, inStrings: true, emit: func(c *call) {
			t := strings.NewReplacer("[", " ", "]", " ", "\n", " ", "- ", " ", `"`, "", "'", "", "CurveP", "P").Replace(c.group(1))
			c.groups(TLSConfig, algo.ParseList(t, algo.KeyAgreement))
		}},
		{id: "yaml-tls-version", match: `(?m)^\s*(?:minVersion|tls_minimum_protocol_version|min_version|MinimumProtocolVersion|minProtocolVersion)\s*:\s*["']?([\w.]+)`, inStrings: true, emit: func(c *call) { minVersion(c, c.group(1)) }},
		{id: "yaml-tls-version", match: `(?m)^\s*(?:maxVersion|tls_maximum_protocol_version|max_version)\s*:\s*["']?([\w.]+)`, inStrings: true, emit: maxTLS},
		{id: "yaml-server-config", match: `(?m)^\s*(?:ssl_ecdh_curve|ssl-ecdh-curve)\s*:?\s*["']?([\w:.-]+)`, inStrings: true, emit: func(c *call) {
			if c.group(1) != "auto" {
				c.groups(TLSConfig, algo.ParseList(c.group(1), algo.KeyAgreement))
			}
		}},
		{id: "yaml-server-config", match: `(?m)^\s*(?:ssl_protocols|ssl-protocols)\s*:?\s*["']?([\w .]+)`, inStrings: true, emit: serverProtocols},
	}, source.YAML)
}

func sshList(c *call, hint algo.Primitive) {
	v := c.group(1)
	if v != "" && v[0] == '-' {
		return // takes algorithms away from the default
	}
	list := algo.ParseList(v, hint)
	if hint == algo.KeyAgreement && !strings.HasPrefix(v, "+") && !strings.HasPrefix(v, "^") {
		c.groups(SSHConfig, list)
		return
	}
	c.add(SSHConfig, list...)
}

// serverProtocols reads "TLSv1.2 TLSv1.3" and Apache's "all -SSLv3 -TLSv1".
func serverProtocols(c *call) {
	v := strings.TrimSpace(strings.Trim(c.group(1), `;"' `))
	fields := strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' })
	if len(fields) > 0 && strings.EqualFold(strings.TrimPrefix(fields[0], "+"), "all") {
		off := strings.ToLower(v) + " "
		for _, p := range []struct{ name, version string }{{"-sslv3 ", "SSL3"}, {"-tlsv1 ", "TLS1"}, {"-tlsv1.1 ", "TLS1_1"}, {"-tlsv1.3 ", ""}} {
			has := strings.Contains(off, p.name)
			if p.version != "" && p.version != "SSL3" && !has {
				c.add(TLSConfig, tlsVersion(p.version)...)
			}
			if p.version == "" && has {
				c.note(TLSConfig, tls12Note, algo.NewProtocol("TLS 1.2"))
			}
		}
		return
	}
	directive := strings.ToLower(string(c.f.Code[c.m[0]:c.m[2]]))
	if strings.Contains(directive, "min") {
		minVersion(c, v)
		return
	}
	c.protocols(fields)
}

// minVersion reports a floor only when it allows an obsolete version.
func minVersion(c *call, v string) {
	v, _, _ = strings.Cut(v, "_20")
	for _, a := range tlsVersion(v) {
		switch a.Name {
		case "SSL 3.0", "TLS 1.0", "TLS 1.1":
			c.add(TLSConfig, a)
		}
	}
}

// kmsSpec reads cloud key specifications such as ECC_NIST_P256.
func kmsSpec(s string) []algo.Algorithm {
	switch {
	case s == "" || s == "SYMMETRIC_DEFAULT" || s == "GOOGLE_SYMMETRIC_ENCRYPTION":
		return nil
	case strings.HasPrefix(s, "ECC_"):
		return []algo.Algorithm{algo.NewEC(algo.PublicKey, strings.NewReplacer("ECC_NIST_EDWARDS25519", "ed25519", "ECC_NIST_", "", "ECC_SECG_P256K1", "secp256k1").Replace(s))}
	case strings.HasPrefix(s, "EC_"):
		if a := algo.Parse(s, algo.PublicKey); a != nil {
			return a
		}
		return []algo.Algorithm{algo.NewEC(algo.PublicKey, s[3:])}
	case strings.HasPrefix(s, "PQ_SIGN_"):
		s = strings.TrimPrefix(s, "PQ_SIGN_")
	}
	return algo.Parse(s, algo.PublicKey)
}

func lbPolicy(c *call) { elbPolicy(c, c.valueAfter().Str) }

// elbPolicy reads AWS load balancer policy names. Those with "PQ" in them
// offer hybrid post-quantum groups.
func elbPolicy(c *call, v string) {
	if !strings.HasPrefix(v, "ELBSecurityPolicy") {
		return
	}
	if strings.Contains(v, "-PQ") {
		c.note(TLSConfig, "AWS policy "+v+".", algo.NewHybrid("X25519MLKEM768", 768))
		return
	}
	c.note(TLSConfig, "AWS policy "+v+" has no post-quantum groups. Choose one with PQ in its name.", algo.NewEC(algo.KeyAgreement, ""))
	for _, old := range []string{"2015-05", "2016-08", "TLS-1-0", "TLS13-1-0", "FS-2018-06"} {
		if strings.Contains(v, old) {
			c.add(TLSConfig, algo.NewProtocol("TLS 1.0"))
			break
		}
	}
}

func tfValue(c *call, key string) source.Value {
	open := c.m[1] - 1
	_, end := c.f.Args(open)
	if end <= open {
		return source.Value{}
	}
	if s, ok := c.f.Key(source.Span{Start: open, End: end}, key); ok {
		return c.f.Resolve(c.f.Text(s))
	}
	return source.Value{}
}

func certManager(c *call) {
	alg, size := "RSA", 0
	indent := len(c.group(1))
	for _, line := range strings.Split(string(c.f.Code[c.m[1]:min(len(c.f.Code), c.m[1]+600)]), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if len(line)-len(strings.TrimLeft(line, " ")) <= indent {
			break
		}
		k, v, _ := strings.Cut(strings.TrimSpace(line), ":")
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "algorithm":
			alg = v
		case "size":
			size = source.Literal(v).Int
		}
	}
	switch strings.ToUpper(alg) {
	case "RSA":
		if size == 0 {
			size = 2048 // cert-manager's default
		}
		c.add(CertUse, algo.NewRSA(algo.PublicKey, size))
	case "ECDSA":
		if size == 0 {
			size = 256
		}
		c.add(CertUse, algo.NewEC(algo.Signature, map[int]string{256: "p256", 384: "p384", 521: "p521"}[size]))
	case "ED25519":
		c.add(CertUse, algo.NewEC(algo.Signature, "ed25519"))
	}
}
