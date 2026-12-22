// Package policy says until when each algorithm may be used, according to
// published transition plans.
package policy

import (
	"fmt"
	"strings"
	"time"

	"github.com/dipu-bd/pqc-scanner/internal/algo"
)

// Status is what a policy says about an algorithm on a given day.
type Status string

const (
	Allowed    Status = "allowed"
	Deprecated Status = "deprecated"
	Disallowed Status = "disallowed"
	// Unlisted means the policy does not name the algorithm.
	Unlisted Status = "not listed"
)

// Verdict holds the last years an algorithm is fully allowed and allowed at
// all. 0 means no end date.
type Verdict struct {
	DeprecatedAfter int
	DisallowedAfter int
	Unlisted        bool
}

// At returns the status on a day.
func (v Verdict) At(t time.Time) Status {
	switch y := t.UTC().Year(); {
	case v.DisallowedAfter != 0 && y > v.DisallowedAfter:
		return Disallowed
	case v.DeprecatedAfter != 0 && y > v.DeprecatedAfter:
		return Deprecated
	case v.Unlisted:
		return Unlisted
	}
	return Allowed
}

func (v Verdict) String() string {
	switch {
	case v.DisallowedAfter == past:
		return "not allowed"
	case v.DeprecatedAfter == 0 && v.DisallowedAfter == 0 && v.Unlisted:
		return "not listed"
	case v.DeprecatedAfter == 0 && v.DisallowedAfter == 0:
		return "allowed"
	case v.DeprecatedAfter == 0 || v.DeprecatedAfter == v.DisallowedAfter:
		return fmt.Sprintf("not allowed after %d", v.DisallowedAfter)
	}
	return fmt.Sprintf("deprecated after %d, not allowed after %d", v.DeprecatedAfter, v.DisallowedAfter)
}

// past marks algorithms that are already not allowed.
const past = 2023

// Policy is one transition plan.
type Policy struct {
	ID     string
	Name   string
	Who    string
	Source string
	// Terms explains the two dates in the plan's own terms.
	Terms string
	judge func(a algo.Algorithm, r algo.Assessment) Verdict
}

// Judge returns the policy's verdict on an algorithm.
func (p *Policy) Judge(a algo.Algorithm) Verdict {
	r := algo.Assess(a)
	if a.Primitive == algo.Unknown {
		return Verdict{Unlisted: true}
	}
	if a.Primitive == algo.Protocol {
		if r.Class == algo.Weak {
			return Verdict{DisallowedAfter: past}
		}
		return Verdict{Unlisted: true}
	}
	return p.judge(a, r)
}

// All lists the policies. The first is the default.
var All = []*Policy{
	{
		ID: "nist", Name: "NIST IR 8547", Who: "US federal agencies and many of their suppliers. The most widely used reference.",
		Source: "https://csrc.nist.gov/pubs/ir/8547/final",
		Terms:  "Deprecated: may be used, but the user accepts some risk. Not allowed: no longer permitted for protecting data.",
		judge: func(a algo.Algorithm, r algo.Assessment) Verdict {
			switch {
			case a.TooShortToday(), a.Family == "DSA", r.Class == algo.Weak && a.Family != "SHA-1" && a.Family != "AES":
				return Verdict{DisallowedAfter: past}
			case a.Family == "SHA-1" && a.Primitive == algo.Hash:
				return Verdict{DisallowedAfter: 2030}
			case r.Class == algo.Vulnerable:
				return Verdict{DeprecatedAfter: 2030, DisallowedAfter: 2035}
			case a.Family == "AES" || a.Family == "SHA-2" || a.Family == "SHA-3" || a.Family == "HMAC" || a.Family == "ML-KEM" || a.Family == "ML-DSA" ||
				a.Family == "SLH-DSA" || a.Family == "LMS" || a.Family == "XMSS" || a.Family == "Hybrid-KEM" || a.Family == "PBKDF2" || a.Family == "HKDF":
				return Verdict{}
			}
			return Verdict{Unlisted: true}
		},
	},
	{
		ID: "cnsa2", Name: "NSA CNSA 2.0", Who: "US national security systems and their suppliers.",
		Source: "https://www.nsa.gov/Portals/75/documents/CNSA%20Suite%20documents%2009-2026/CSI_CNSA_2.0_FAQ_.pdf",
		Terms:  "Deprecated: not accepted in new purchases from 1 January 2027. Not allowed: CNSA 2.0 algorithms are required by the end of 2031.",
		judge: func(a algo.Algorithm, r algo.Assessment) Verdict {
			ok := false
			switch a.Family {
			case "AES":
				// An unknown key size cannot be judged.
				if a.Bits == 0 && r.Class != algo.Weak {
					return Verdict{Unlisted: true}
				}
				ok = a.Bits == 256 && r.Class != algo.Weak
			case "ML-KEM":
				ok = a.Bits == 1024
			case "ML-DSA":
				ok = a.Bits == 87
			case "SHA-2":
				ok = a.Name == "SHA-384" || a.Name == "SHA-512"
			case "LMS", "XMSS":
				ok = true
			case "Hybrid-KEM":
				ok = a.Name == "SecP384r1MLKEM1024" || a.Name == "MLKEM1024P384"
			case "HMAC", "HKDF", "PBKDF2":
				if a.Digest == "" {
					return Verdict{Unlisted: true}
				}
				ok = a.Digest == "SHA-384" || a.Digest == "SHA-512"
			}
			switch {
			case ok:
				return Verdict{}
			case r.Class == algo.Weak || a.TooShortToday():
				return Verdict{DisallowedAfter: past}
			}
			return Verdict{DeprecatedAfter: 2026, DisallowedAfter: 2031}
		},
	},
	{
		ID: "asd", Name: "Australian ISM", Who: "Australian government systems and their suppliers.",
		Source: "https://www.cyber.gov.au/ism/2026-12/guidelines-for-cryptography",
		Terms:  "Not allowed: no longer approved after 2030.",
		judge: func(a algo.Algorithm, r algo.Assessment) Verdict {
			end := Verdict{DisallowedAfter: 2030}
			switch {
			case r.Class == algo.Weak || a.TooShortToday():
				return Verdict{DisallowedAfter: past}
			case r.Class == algo.Vulnerable:
				return end
			case a.Name == "ML-KEM-768", a.Name == "ML-DSA-65", a.Name == "SHA-224", a.Name == "SHA-256",
				a.Family == "AES" && (a.Bits == 128 || a.Bits == 192):
				return end
			case a.Name == "ML-KEM-1024", a.Name == "ML-DSA-87", a.Name == "SHA-384", a.Name == "SHA-512", a.Family == "AES" && a.Bits == 256:
				return Verdict{}
			}
			return Verdict{Unlisted: true}
		},
	},
}

// Find returns the policy with an ID.
func Find(id string) (*Policy, error) {
	var ids []string
	for _, p := range All {
		if p.ID == id {
			return p, nil
		}
		ids = append(ids, p.ID)
	}
	return nil, fmt.Errorf("unknown policy %q (use %s)", id, strings.Join(ids, ", "))
}
