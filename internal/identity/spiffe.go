// Package identity implements workload identity for STIT components: SPIFFE
// style URIs carried in X.509 certificates issued by an organisation CA, and
// the TLS configuration every component uses (TLS 1.3, mutual authentication,
// identity taken from the URI SAN rather than from a host name).
//
// Larger installations plug SPIRE in as the issuer; the CA in this package is
// the supported organisation CA for smaller ones and for the lab. Both produce
// the same certificates, so nothing else changes.
package identity

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// Roles a certificate can carry.
const (
	RoleControl   = "control"
	RoleRelay     = "relay"
	RoleConnector = "connector"
	RoleAgent     = "agent"
	RoleWorkload  = "workload"
	RoleBroker    = "broker"
	RoleGateway   = "gateway"
	RoleSigner    = "signer"
)

// ID is a parsed SPIFFE identity.
type ID struct {
	TrustDomain string
	Role        string
	Tenant      string
	Environment string
	Site        string
	Name        string
}

var (
	ErrNoIdentity  = errors.New("identity: certificate carries no single SPIFFE URI")
	ErrTrustDomain = errors.New("identity: certificate belongs to another trust domain")
	ErrMalformedID = errors.New("identity: malformed SPIFFE id")
)

// String renders the canonical URI.
func (i ID) String() string {
	base := "spiffe://" + i.TrustDomain
	switch i.Role {
	case RoleControl:
		return base + "/control"
	case RoleRelay, RoleSigner:
		return base + "/" + i.Role + "/" + i.Name
	case RoleConnector, RoleAgent:
		return fmt.Sprintf("%s/tenant/%s/env/%s/site/%s/%s/%s", base, i.Tenant, i.Environment, i.Site, i.Role, i.Name)
	case RoleWorkload, RoleBroker, RoleGateway:
		return fmt.Sprintf("%s/tenant/%s/env/%s/%s/%s", base, i.Tenant, i.Environment, i.Role, i.Name)
	}
	return base + "/invalid"
}

// Control, Relay and friends build identities.
func Control(td string) ID     { return ID{TrustDomain: td, Role: RoleControl} }
func Relay(td, zone string) ID { return ID{TrustDomain: td, Role: RoleRelay, Name: zone} }
func Gateway(td, tenant, env, name string) ID {
	return ID{TrustDomain: td, Role: RoleGateway, Tenant: tenant, Environment: env, Name: name}
}
func Signer(td, name string) ID { return ID{TrustDomain: td, Role: RoleSigner, Name: name} }
func Connector(td, tenant, env, site, name string) ID {
	return ID{TrustDomain: td, Role: RoleConnector, Tenant: tenant, Environment: env, Site: site, Name: name}
}
func Agent(td, tenant, env, site, name string) ID {
	return ID{TrustDomain: td, Role: RoleAgent, Tenant: tenant, Environment: env, Site: site, Name: name}
}
func Workload(td, tenant, env, name string) ID {
	return ID{TrustDomain: td, Role: RoleWorkload, Tenant: tenant, Environment: env, Name: name}
}
func Broker(td, tenant, env, name string) ID {
	return ID{TrustDomain: td, Role: RoleBroker, Tenant: tenant, Environment: env, Name: name}
}

func validSegment(s string) bool {
	if s == "" || len(s) > 63 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}

// Parse validates and parses a SPIFFE URI. The parser is strict: any form it
// does not produce itself is rejected.
func Parse(uri string) (ID, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "spiffe" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil || u.Port() != "" {
		return ID{}, ErrMalformedID
	}
	id := ID{TrustDomain: u.Host}
	parts := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	for _, p := range parts {
		if !validSegment(p) {
			return ID{}, ErrMalformedID
		}
	}
	switch {
	case len(parts) == 1 && parts[0] == RoleControl:
		id.Role = RoleControl
	case len(parts) == 2 && (parts[0] == RoleRelay || parts[0] == RoleSigner):
		id.Role, id.Name = parts[0], parts[1]
	case len(parts) == 8 && parts[0] == "tenant" && parts[2] == "env" && parts[4] == "site" && (parts[6] == RoleConnector || parts[6] == RoleAgent):
		id.Tenant, id.Environment, id.Site, id.Role, id.Name = parts[1], parts[3], parts[5], parts[6], parts[7]
	case len(parts) == 6 && parts[0] == "tenant" && parts[2] == "env" && (parts[4] == RoleWorkload || parts[4] == RoleBroker || parts[4] == RoleGateway):
		id.Tenant, id.Environment, id.Role, id.Name = parts[1], parts[3], parts[4], parts[5]
	default:
		return ID{}, ErrMalformedID
	}
	if id.String() != uri {
		return ID{}, ErrMalformedID
	}
	return id, nil
}

// FromCertificate extracts the identity of a verified certificate. A
// certificate with zero or several URI SANs has no identity.
func FromCertificate(cert *x509.Certificate, trustDomain string) (ID, error) {
	if cert == nil || len(cert.URIs) != 1 {
		return ID{}, ErrNoIdentity
	}
	id, err := Parse(cert.URIs[0].String())
	if err != nil {
		return ID{}, err
	}
	if id.TrustDomain != trustDomain {
		return ID{}, ErrTrustDomain
	}
	return id, nil
}

// PeerID returns the identity of the authenticated TLS peer.
func PeerID(cs tls.ConnectionState, trustDomain string) (ID, error) {
	if len(cs.VerifiedChains) == 0 || len(cs.VerifiedChains[0]) == 0 {
		return ID{}, ErrNoIdentity
	}
	return FromCertificate(cs.VerifiedChains[0][0], trustDomain)
}

// IssuedAt is the unix time from which the caller's certificate is valid, 0
// without one. It is what a revocation of a workload is compared with.
func IssuedAt(cs *tls.ConnectionState) int64 {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return 0
	}
	return cs.PeerCertificates[0].NotBefore.Unix()
}
