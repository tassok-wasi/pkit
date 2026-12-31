// Copyright 2026 Tassok Imam Wasi

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at

//     http://www.apache.org/licenses/LICENSE-2.0

// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pki

import (
	stdcrypto "crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tassok-wasi/pkit/internal/crypto"
)

// CertType defines the role of the certificate in the PKI hierarchy.
type CertType string

const (
	TypeRootCA       CertType = "CA"
	TypeIntermediate CertType = "INTERMEDIATE"
	TypeLeaf         CertType = "LEAF"
)

// CertOptions holds parameters for generating Root CAs, Intermediates, or Leaf certificates.
type CertOptions struct {
	Type       CertType
	Subject    pkix.Name
	SANs       SANs
	TTLInHours int
	// NotBefore and NotAfter optionally override the time window. When
	// NotAfter is set, TTLInHours is ignored. When only NotBefore is set,
	// NotAfter is derived from TTLInHours.
	NotBefore  *time.Time
	NotAfter   *time.Time
	KeyPair    *KeyPair          // Target cert key pair
	ParentCert *x509.Certificate // Issuer cert (nil if self-signed Root CA)
	ParentKey  any               // Issuer private key (nil if self-signed Root CA)
	Usages     *KeyUsageConfig   // Custom key usages (optional)
	// IssuerAncestors lists the parent certificate's own issuers (closest
	// first) so inherited name constraints can be enforced across the chain.
	IssuerAncestors []*x509.Certificate

	// PathLen controls CA path constraints; nil means unconstrained and 0
	// permits signing only leaf certificates.
	PathLen *int

	// CRLDistributionPoints, OCSPURLs, and CAIssuerURLs populate the
	// CRLDistributionPoints and AuthorityInformationAccess extensions.
	CRLDistributionPoints []string
	OCSPURLs              []string
	CAIssuerURLs          []string

	// NameConstraints constrains names permitted in certificates issued by
	// this CA. PolicyOIDs adds certificatePolicies identifiers, and
	// InhibitAnyPolicy sets the inhibitAnyPolicy constraint (nil = unset).
	NameConstraints  *NameConstraints
	PolicyOIDs       []string
	InhibitAnyPolicy *int
}

// NameConstraints holds permitted/excluded name constraints for a CA
// certificate. IP ranges are CIDR strings (for example "10.0.0.0/8").
type NameConstraints struct {
	PermittedDNSDomains     []string
	ExcludedDNSDomains      []string
	PermittedIPRanges       []string
	ExcludedIPRanges        []string
	PermittedEmailAddresses []string
	ExcludedEmailAddresses  []string
	PermittedURIDomains     []string
	ExcludedURIDomains      []string
}

// IsEmpty reports whether no name constraints are configured.
func (nc *NameConstraints) IsEmpty() bool {
	if nc == nil {
		return true
	}
	return len(nc.PermittedDNSDomains) == 0 && len(nc.ExcludedDNSDomains) == 0 &&
		len(nc.PermittedIPRanges) == 0 && len(nc.ExcludedIPRanges) == 0 &&
		len(nc.PermittedEmailAddresses) == 0 && len(nc.ExcludedEmailAddresses) == 0 &&
		len(nc.PermittedURIDomains) == 0 && len(nc.ExcludedURIDomains) == 0
}

// ValidateNameConstraints checks and normalizes name constraint values.
func ValidateNameConstraints(nc *NameConstraints) error {
	if nc == nil {
		return nil
	}
	for _, list := range [][]string{
		nc.PermittedDNSDomains, nc.ExcludedDNSDomains,
		nc.PermittedEmailAddresses, nc.ExcludedEmailAddresses,
		nc.PermittedURIDomains, nc.ExcludedURIDomains,
	} {
		for _, v := range list {
			if strings.TrimSpace(v) == "" {
				return errors.New("name constraint entries cannot be empty")
			}
		}
	}
	for _, raw := range append(append([]string{}, nc.PermittedIPRanges...), nc.ExcludedIPRanges...) {
		if _, err := parseIPRangeConstraint(raw); err != nil {
			return err
		}
	}
	return nil
}

func parseIPRangeConstraint(raw string) (*net.IPNet, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, errors.New("IP name constraint cannot be empty")
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("invalid IP name constraint %q: %w", raw, err)
		}
		return network, nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return nil, fmt.Errorf("invalid IP name constraint %q: expected an IP address or CIDR", raw)
	}
	if v4 := ip.To4(); v4 != nil {
		return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}, nil
	}
	return &net.IPNet{IP: ip, Mask: net.CIDRMask(128, 128)}, nil
}

// ValidatePolicyOIDs parses and validates dotted-decimal certificate policy OIDs.
func ValidatePolicyOIDs(values []string) ([]asn1.ObjectIdentifier, error) {
	seen := make(map[string]bool, len(values))
	out := make([]asn1.ObjectIdentifier, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		if seen[value] {
			continue
		}
		parts := strings.Split(value, ".")
		if len(parts) < 2 {
			return nil, fmt.Errorf("invalid policy OID %q: expected dotted-decimal form", raw)
		}
		oid := make(asn1.ObjectIdentifier, len(parts))
		for i, part := range parts {
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n > 2147483647 {
				return nil, fmt.Errorf("invalid policy OID %q: invalid component %q", raw, part)
			}
			oid[i] = n
		}
		if oid[0] > 2 || (oid[0] < 2 && oid[1] > 39) {
			return nil, fmt.Errorf("invalid policy OID %q: invalid leading arcs", raw)
		}
		seen[value] = true
		out = append(out, oid)
	}
	return out, nil
}

func applyNameConstraints(template *x509.Certificate, nc *NameConstraints) error {
	if nc == nil || nc.IsEmpty() {
		return nil
	}
	if err := ValidateNameConstraints(nc); err != nil {
		return err
	}
	clean := func(values []string) []string {
		out := make([]string, 0, len(values))
		for _, v := range values {
			if v = strings.TrimSpace(v); v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	template.PermittedDNSDomains = clean(nc.PermittedDNSDomains)
	template.ExcludedDNSDomains = clean(nc.ExcludedDNSDomains)
	template.PermittedEmailAddresses = clean(nc.PermittedEmailAddresses)
	template.ExcludedEmailAddresses = clean(nc.ExcludedEmailAddresses)
	template.PermittedURIDomains = clean(nc.PermittedURIDomains)
	template.ExcludedURIDomains = clean(nc.ExcludedURIDomains)
	for _, raw := range nc.PermittedIPRanges {
		network, err := parseIPRangeConstraint(raw)
		if err != nil {
			return err
		}
		template.PermittedIPRanges = append(template.PermittedIPRanges, network)
	}
	for _, raw := range nc.ExcludedIPRanges {
		network, err := parseIPRangeConstraint(raw)
		if err != nil {
			return err
		}
		template.ExcludedIPRanges = append(template.ExcludedIPRanges, network)
	}
	template.PermittedDNSDomainsCritical = true
	return nil
}

func applyPolicyOptions(template *x509.Certificate, policyOIDs []string, inhibitAnyPolicy *int) error {
	oids, err := ValidatePolicyOIDs(policyOIDs)
	if err != nil {
		return err
	}
	template.PolicyIdentifiers = oids
	for _, oid := range oids {
		parsed, err := x509.OIDFromASN1OID(oid)
		if err != nil {
			return fmt.Errorf("invalid policy OID %s: %w", oid.String(), err)
		}
		template.Policies = append(template.Policies, parsed)
	}
	if inhibitAnyPolicy != nil {
		if *inhibitAnyPolicy < 0 {
			return errors.New("inhibit any policy must not be negative")
		}
		if !template.IsCA {
			return errors.New("inhibit any policy is only valid on CA certificates")
		}
		if *inhibitAnyPolicy == 0 {
			template.InhibitAnyPolicy = 0
			template.InhibitAnyPolicyZero = true
		} else {
			template.InhibitAnyPolicy = *inhibitAnyPolicy
			template.InhibitAnyPolicyZero = false
		}
		// Go's x509.CreateCertificate does not marshal InhibitAnyPolicy from
		// the template field, so add the RFC 5280 extension explicitly.
		value, err := asn1.Marshal(*inhibitAnyPolicy)
		if err != nil {
			return fmt.Errorf("failed to encode inhibitAnyPolicy: %w", err)
		}
		template.ExtraExtensions = append(template.ExtraExtensions, pkix.Extension{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 54},
			Critical: true,
			Value:    value,
		})
	}
	return nil
}

func dnsConstraintMatches(constraint, name string) bool {
	constraint = strings.ToLower(strings.TrimSpace(constraint))
	name = strings.ToLower(strings.TrimSpace(name))
	if constraint == "" || name == "" {
		return false
	}
	if strings.HasPrefix(constraint, ".") {
		return strings.HasSuffix(name, constraint) && len(name) > len(constraint)
	}
	return name == constraint || strings.HasSuffix(name, "."+constraint)
}

func emailConstraintMatches(constraint, email string) bool {
	constraint = strings.ToLower(strings.TrimSpace(constraint))
	email = strings.ToLower(strings.TrimSpace(email))
	if constraint == "" || email == "" {
		return false
	}
	if strings.Contains(constraint, "@") {
		return email == constraint
	}
	at := strings.LastIndex(email, "@")
	if at < 0 {
		return false
	}
	return dnsConstraintMatches(constraint, email[at+1:])
}

func uriConstraintMatches(constraint, rawURI string) bool {
	u, err := url.Parse(rawURI)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return dnsConstraintMatches(constraint, u.Hostname())
}

func checkNameConstraintsAgainst(parent *x509.Certificate, sans SANs) error {
	if parent == nil {
		return nil
	}
	checkDNS := func(name, kind string) error {
		for _, excluded := range parent.ExcludedDNSDomains {
			if dnsConstraintMatches(excluded, name) {
				return fmt.Errorf("%s %q is excluded by issuer name constraints", kind, name)
			}
		}
		if len(parent.PermittedDNSDomains) > 0 {
			ok := false
			for _, permitted := range parent.PermittedDNSDomains {
				if dnsConstraintMatches(permitted, name) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("%s %q is not permitted by issuer name constraints", kind, name)
			}
		}
		return nil
	}
	for _, name := range sans.DNSNames {
		if err := checkDNS(name, "DNS name"); err != nil {
			return err
		}
	}
	for _, email := range sans.EmailAddresses {
		for _, excluded := range parent.ExcludedEmailAddresses {
			if emailConstraintMatches(excluded, email) {
				return fmt.Errorf("email %q is excluded by issuer name constraints", email)
			}
		}
		if len(parent.PermittedEmailAddresses) > 0 {
			ok := false
			for _, permitted := range parent.PermittedEmailAddresses {
				if emailConstraintMatches(permitted, email) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("email %q is not permitted by issuer name constraints", email)
			}
		}
	}
	for _, u := range sans.URIs {
		raw := u.String()
		host := u.Hostname()
		for _, excluded := range parent.ExcludedURIDomains {
			if uriConstraintMatches(excluded, raw) {
				return fmt.Errorf("URI %q is excluded by issuer name constraints", raw)
			}
		}
		if len(parent.PermittedURIDomains) > 0 {
			ok := false
			for _, permitted := range parent.PermittedURIDomains {
				if uriConstraintMatches(permitted, raw) {
					ok = true
					break
				}
			}
			if !ok || host == "" {
				return fmt.Errorf("URI %q is not permitted by issuer name constraints", raw)
			}
		}
	}
	for _, ip := range sans.IPAddresses {
		for _, excluded := range parent.ExcludedIPRanges {
			if excluded.Contains(ip) {
				return fmt.Errorf("IP %s is excluded by issuer name constraints", ip)
			}
		}
		if len(parent.PermittedIPRanges) > 0 {
			ok := false
			for _, permitted := range parent.PermittedIPRanges {
				if permitted.Contains(ip) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("IP %s is not permitted by issuer name constraints", ip)
			}
		}
	}
	return nil
}

func checkNameConstraints(parent *x509.Certificate, ancestors []*x509.Certificate, sans SANs) error {
	if parent != nil {
		if err := checkNameConstraintsAgainst(parent, sans); err != nil {
			return err
		}
	}
	for _, ancestor := range ancestors {
		if ancestor == nil {
			continue
		}
		if err := checkNameConstraintsAgainst(ancestor, sans); err != nil {
			return err
		}
	}
	return nil
}

type domainConstraint struct {
	domain      string
	includeApex bool
}

func parseDomainConstraint(raw string) domainConstraint {
	value := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(value, ".") {
		return domainConstraint{domain: strings.TrimPrefix(value, "."), includeApex: false}
	}
	return domainConstraint{domain: value, includeApex: true}
}

func (d domainConstraint) valid() bool {
	return d.domain != ""
}

func domainConstraintCovers(outer, inner domainConstraint) bool {
	if !outer.valid() || !inner.valid() {
		return false
	}
	if outer.domain == inner.domain {
		if !outer.includeApex && inner.includeApex {
			return false
		}
		return true
	}
	return strings.HasSuffix(inner.domain, "."+outer.domain)
}

func domainConstraintsOverlap(a, b domainConstraint) bool {
	return domainConstraintCovers(a, b) || domainConstraintCovers(b, a)
}

type emailConstraint struct {
	mailbox string
	domain  domainConstraint
}

func parseEmailConstraint(raw string) emailConstraint {
	value := strings.ToLower(strings.TrimSpace(raw))
	if at := strings.LastIndex(value, "@"); at >= 0 {
		return emailConstraint{mailbox: value}
	}
	return emailConstraint{domain: parseDomainConstraint(value)}
}

func emailConstraintCovers(outer, inner emailConstraint) bool {
	if outer.mailbox != "" {
		return inner.mailbox == outer.mailbox
	}
	if !outer.domain.valid() {
		return false
	}
	if inner.mailbox != "" {
		at := strings.LastIndex(inner.mailbox, "@")
		if at < 0 {
			return false
		}
		return domainConstraintCovers(outer.domain, parseDomainConstraint(inner.mailbox[at+1:]))
	}
	return domainConstraintCovers(outer.domain, inner.domain)
}

func emailConstraintsOverlap(a, b emailConstraint) bool {
	return emailConstraintCovers(a, b) || emailConstraintCovers(b, a)
}

func ipNetLast(network *net.IPNet) net.IP {
	ip := network.IP.Mask(network.Mask)
	last := make(net.IP, len(ip))
	for i := range ip {
		last[i] = ip[i] | ^network.Mask[i]
	}
	return last
}

func ipNetContainsNet(outer, inner *net.IPNet) bool {
	if outer == nil || inner == nil {
		return false
	}
	outerOnes, outerBits := outer.Mask.Size()
	innerOnes, innerBits := inner.Mask.Size()
	if outerBits != innerBits || outerOnes > innerOnes {
		return false
	}
	return outer.Contains(inner.IP) && outer.Contains(ipNetLast(inner))
}

func ipNetsOverlap(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	return ipNetContainsNet(a, b) || ipNetContainsNet(b, a)
}

func checkNameConstraintsNesting(parent *x509.Certificate, child *NameConstraints) error {
	if parent == nil || child == nil || child.IsEmpty() {
		return nil
	}

	parentPermittedDNS := make([]domainConstraint, 0, len(parent.PermittedDNSDomains))
	for _, raw := range parent.PermittedDNSDomains {
		parentPermittedDNS = append(parentPermittedDNS, parseDomainConstraint(raw))
	}
	parentExcludedDNS := make([]domainConstraint, 0, len(parent.ExcludedDNSDomains))
	for _, raw := range parent.ExcludedDNSDomains {
		parentExcludedDNS = append(parentExcludedDNS, parseDomainConstraint(raw))
	}
	for _, raw := range child.PermittedDNSDomains {
		c := parseDomainConstraint(raw)
		if len(parentPermittedDNS) > 0 {
			ok := false
			for _, p := range parentPermittedDNS {
				if domainConstraintCovers(p, c) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("DNS name constraint %q is not permitted by issuer name constraints", raw)
			}
		}
		for _, e := range parentExcludedDNS {
			if domainConstraintsOverlap(c, e) {
				return fmt.Errorf("DNS name constraint %q overlaps an issuer excluded name constraint", raw)
			}
		}
	}

	parentPermittedEmail := make([]emailConstraint, 0, len(parent.PermittedEmailAddresses))
	for _, raw := range parent.PermittedEmailAddresses {
		parentPermittedEmail = append(parentPermittedEmail, parseEmailConstraint(raw))
	}
	parentExcludedEmail := make([]emailConstraint, 0, len(parent.ExcludedEmailAddresses))
	for _, raw := range parent.ExcludedEmailAddresses {
		parentExcludedEmail = append(parentExcludedEmail, parseEmailConstraint(raw))
	}
	for _, raw := range child.PermittedEmailAddresses {
		c := parseEmailConstraint(raw)
		if len(parentPermittedEmail) > 0 {
			ok := false
			for _, p := range parentPermittedEmail {
				if emailConstraintCovers(p, c) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("email name constraint %q is not permitted by issuer name constraints", raw)
			}
		}
		for _, e := range parentExcludedEmail {
			if emailConstraintsOverlap(c, e) {
				return fmt.Errorf("email name constraint %q overlaps an issuer excluded name constraint", raw)
			}
		}
	}

	parentPermittedURI := make([]domainConstraint, 0, len(parent.PermittedURIDomains))
	for _, raw := range parent.PermittedURIDomains {
		parentPermittedURI = append(parentPermittedURI, parseDomainConstraint(raw))
	}
	parentExcludedURI := make([]domainConstraint, 0, len(parent.ExcludedURIDomains))
	for _, raw := range parent.ExcludedURIDomains {
		parentExcludedURI = append(parentExcludedURI, parseDomainConstraint(raw))
	}
	for _, raw := range child.PermittedURIDomains {
		c := parseDomainConstraint(raw)
		if len(parentPermittedURI) > 0 {
			ok := false
			for _, p := range parentPermittedURI {
				if domainConstraintCovers(p, c) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("URI name constraint %q is not permitted by issuer name constraints", raw)
			}
		}
		for _, e := range parentExcludedURI {
			if domainConstraintsOverlap(c, e) {
				return fmt.Errorf("URI name constraint %q overlaps an issuer excluded name constraint", raw)
			}
		}
	}

	for _, raw := range child.PermittedIPRanges {
		network, err := parseIPRangeConstraint(raw)
		if err != nil {
			return err
		}
		if len(parent.PermittedIPRanges) > 0 {
			ok := false
			for _, permitted := range parent.PermittedIPRanges {
				if ipNetContainsNet(permitted, network) {
					ok = true
					break
				}
			}
			if !ok {
				return fmt.Errorf("IP name constraint %q is not permitted by issuer name constraints", raw)
			}
		}
		for _, excluded := range parent.ExcludedIPRanges {
			if ipNetsOverlap(network, excluded) {
				return fmt.Errorf("IP name constraint %q overlaps an issuer excluded name constraint", raw)
			}
		}
	}
	return nil
}

// ValidateURLs verifies that every entry is an absolute http(s) URL.
func ValidateURLs(field string, values []string) ([]string, error) {
	clean := make([]string, 0, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		if value == "" {
			continue
		}
		parsed, err := url.Parse(value)
		if err != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			return nil, fmt.Errorf("invalid %s URL %q: expected an absolute http(s) URL", field, raw)
		}
		clean = append(clean, value)
	}
	return clean, nil
}

// IssueCertificate is the unified builder for generating any X.509 certificate tier.
func IssueCertificate(opts CertOptions) (*x509.Certificate, error) {
	if opts.KeyPair == nil || opts.KeyPair.PublicKey == nil {
		return nil, errors.New("target keypair with public key is required")
	}
	hasNotAfter := opts.NotAfter != nil && !opts.NotAfter.IsZero()
	if !hasNotAfter && opts.TTLInHours <= 0 {
		return nil, errors.New("certificate TTL must be greater than zero")
	}
	switch opts.Type {
	case TypeRootCA, TypeIntermediate, TypeLeaf:
	default:
		return nil, fmt.Errorf("unsupported certificate type: %s", opts.Type)
	}
	if !opts.NameConstraints.IsEmpty() && opts.Type == TypeLeaf {
		return nil, errors.New("name constraints are only valid on CA certificates")
	}

	serialNumber, err := crypto.GetSerialNumber()
	if err != nil {
		return nil, fmt.Errorf("failed to generate serial number: %w", err)
	}

	isCA := opts.Type == TypeRootCA || opts.Type == TypeIntermediate
	notBefore := time.Now().UTC()
	if opts.NotBefore != nil && !opts.NotBefore.IsZero() {
		notBefore = opts.NotBefore.UTC()
	}
	notAfter := notBefore.Add(time.Duration(opts.TTLInHours) * time.Hour)
	if hasNotAfter {
		notAfter = opts.NotAfter.UTC()
	}
	if !notAfter.After(notBefore) {
		return nil, errors.New("certificate not_after must be after not_before")
	}
	validityHours := int(notAfter.Sub(notBefore).Hours())
	if validityHours < 1 {
		validityHours = opts.TTLInHours
	}
	template := GetBaseTemplate(opts.Subject, serialNumber, validityHours, isCA)
	template.NotBefore = notBefore
	template.NotAfter = notAfter

	if opts.Type != TypeRootCA {
		template.DNSNames = opts.SANs.DNSNames
		template.EmailAddresses = opts.SANs.EmailAddresses
		template.IPAddresses = opts.SANs.IPAddresses
		template.URIs = opts.SANs.URIs
	}

	if opts.PathLen != nil {
		if !isCA {
			return nil, errors.New("path length is only valid on CA certificates")
		}
		if *opts.PathLen < 0 {
			return nil, errors.New("path length must not be negative")
		}
		if *opts.PathLen == 0 {
			template.MaxPathLen = 0
			template.MaxPathLenZero = true
		} else {
			template.MaxPathLen = *opts.PathLen
			template.MaxPathLenZero = false
		}
	}

	if err := applyKeyUsages(template, opts); err != nil {
		return nil, err
	}

	if err := applyNameConstraints(template, opts.NameConstraints); err != nil {
		return nil, err
	}
	if err := applyPolicyOptions(template, opts.PolicyOIDs, opts.InhibitAnyPolicy); err != nil {
		return nil, err
	}

	crlURLs, err := ValidateURLs("CRL distribution point", opts.CRLDistributionPoints)
	if err != nil {
		return nil, err
	}
	ocspURLs, err := ValidateURLs("OCSP", opts.OCSPURLs)
	if err != nil {
		return nil, err
	}
	caIssuerURLs, err := ValidateURLs("CA issuer", opts.CAIssuerURLs)
	if err != nil {
		return nil, err
	}
	template.CRLDistributionPoints = crlURLs
	template.OCSPServer = ocspURLs
	template.IssuingCertificateURL = caIssuerURLs

	skid, err := GenerateSKID(opts.KeyPair.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to generate SKID: %w", err)
	}
	template.SubjectKeyId = skid

	var signingCert *x509.Certificate
	var signingKey any

	if opts.Type == TypeRootCA {
		template.AuthorityKeyId = skid
		signingCert = template
		signingKey = opts.KeyPair.PrivateKey
		if signingKey == nil {
			return nil, errors.New("private key is required for a self-signed root CA")
		}
	} else {
		if opts.ParentCert == nil || opts.ParentKey == nil {
			return nil, fmt.Errorf("parent certificate and private key required for type: %s", opts.Type)
		}
		if !opts.ParentCert.IsCA {
			return nil, errors.New("parent certificate must be a CA")
		}
		if opts.ParentCert.KeyUsage != 0 && opts.ParentCert.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errors.New("parent certificate is not permitted to sign certificates")
		}

		now := time.Now()
		if now.Before(opts.ParentCert.NotBefore) {
			return nil, errors.New("parent certificate is not valid yet")
		}
		if now.After(opts.ParentCert.NotAfter) {
			return nil, errors.New("parent certificate has expired")
		}
		if isCA && opts.ParentCert.MaxPathLenZero {
			return nil, errors.New("parent certificate path length does not allow another CA")
		}
		if template.NotAfter.After(opts.ParentCert.NotAfter) {
			return nil, fmt.Errorf("certificate validity exceeds issuer expiry (%s)", opts.ParentCert.NotAfter.Format(time.RFC3339))
		}
		if err := checkNameConstraints(opts.ParentCert, opts.IssuerAncestors, opts.SANs); err != nil {
			return nil, err
		}
		if !opts.NameConstraints.IsEmpty() {
			certs := append([]*x509.Certificate{opts.ParentCert}, opts.IssuerAncestors...)
			for _, ancestor := range certs {
				if err := checkNameConstraintsNesting(ancestor, opts.NameConstraints); err != nil {
					return nil, err
				}
			}
		}

		signer, ok := opts.ParentKey.(stdcrypto.Signer)
		if !ok {
			return nil, errors.New("parent private key does not implement crypto.Signer")
		}
		if !crypto.PublicKeysEqual(signer.Public(), opts.ParentCert.PublicKey) {
			return nil, errors.New("parent private key does not match parent certificate")
		}

		template.AuthorityKeyId = opts.ParentCert.SubjectKeyId
		signingCert = opts.ParentCert
		signingKey = opts.ParentKey
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, template, signingCert, opts.KeyPair.PublicKey, signingKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign certificate: %w", err)
	}

	cert, err := x509.ParseCertificate(derBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse generated certificate: %w", err)
	}

	return cert, nil
}

// GetBaseTemplate generates the basic certificate scaffolding.
func GetBaseTemplate(subject pkix.Name, serialNumber *big.Int, ttlInHour int, isCA bool) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               subject,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(time.Duration(ttlInHour) * time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
}

// applyKeyUsages sets explicit usages or standard defaults for the certificate tier.
func applyKeyUsages(template *x509.Certificate, opts CertOptions) error {
	if opts.Usages != nil && len(opts.Usages.KeyUsages) > 0 {
		template.KeyUsage = 0
		for _, ku := range opts.Usages.KeyUsages {
			template.KeyUsage |= ku
		}
	} else if template.IsCA {
		template.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		if _, ok := opts.KeyPair.PublicKey.(*rsa.PublicKey); ok {
			template.KeyUsage |= x509.KeyUsageKeyEncipherment
		}
	}

	if template.IsCA {
		template.KeyUsage |= x509.KeyUsageCertSign
	} else if template.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return errors.New("leaf certificates cannot have cert-sign or crl-sign key usage")
	}

	if opts.Usages != nil && len(opts.Usages.ExtKeyUsages) > 0 {
		template.ExtKeyUsage = opts.Usages.ExtKeyUsages
	} else if opts.Type == TypeLeaf {
		template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	}

	return nil
}
