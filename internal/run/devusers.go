package run

import (
	"github.com/brstic/stit/internal/authn"
	"github.com/brstic/stit/internal/devidp"
)

// DevTenant is the organisation of the built-in development users.
const DevTenant = "workshop"

// DevUsers are the people of the Workshop example, as the development
// identity provider knows them when dev.users is not configured. "hwk"
// stands for a sign-in with a passkey; people without it cannot make
// privileged changes or register devices, exactly as with a real provider.
func DevUsers() []devidp.User {
	u := func(sub, name string, groups, roles, stit []string, amr string) devidp.User {
		return devidp.User{Subject: sub, Name: name, Tenant: DevTenant, Groups: groups, Roles: roles, StitRoles: stit, AMR: []string{amr}, Risk: "low"}
	}
	return []devidp.User{
		u("olga", "Olga (service owner)", []string{"dev"}, nil, []string{authn.RoleServiceOwner}, "hwk"),
		u("vera", "Vera (security reviewer)", []string{"security"}, nil, []string{authn.RoleSecurityReviewer}, "hwk"),
		u("oto", "Oto (operator)", []string{"ops"}, nil, []string{authn.RoleOperator}, "hwk"),
		u("ana", "Ana (auditor)", []string{"audit"}, nil, []string{authn.RoleAuditor}, "hwk"),
		u("hana", "Hana (break-glass)", []string{"ops"}, nil, []string{authn.RoleBreakGlass}, "hwk"),
		u("mila", "Mila (DBA)", []string{"dba"}, nil, nil, "hwk"),
		u("luka", "Luka (licensing)", []string{"licensing"}, nil, nil, "hwk"),
		u("kosta", "Kosta (contractor)", []string{"contractors", "dba"}, nil, nil, "pwd"),
		u("sava", "Sava (support)", nil, []string{"support"}, nil, "hwk"),
		u("lena", "Lena (support lead)", nil, []string{"support-lead"}, nil, "hwk"),
		u("c-77", "Customer 77", nil, []string{"customer"}, nil, "pwd"),
		u("c-88", "Customer 88", nil, []string{"customer"}, nil, "pwd"),
	}
}
