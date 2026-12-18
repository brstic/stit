package control

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/brstic/stit/internal/grant"
	"github.com/brstic/stit/internal/revocation"
	"github.com/brstic/stit/internal/store"
)

// SCIM 2.0 provisioning (RFC 7643, RFC 7644), the part an identity provider
// needs to tell STIT who works here and who no longer does.
//
// What it changes is narrow on purpose:
//
//   - a user who is deactivated (active=false) or deleted loses everything
//     issued to them in every environment of the organisation, at once and
//     on the record, and cannot sign in again until reactivated;
//   - reactivation lets the person sign in again; what was issued before
//     stays void.
//
// SCIM does not grant anything. Rights come from policy, which names groups
// and roles as the identity provider asserts them at sign-in; the groups kept
// here are the provider's view, stored for the console and for audits.
//
// The provider authenticates with a bearer token that belongs to one
// organisation. Only the token's SHA-256 is configured.

const (
	kindSCIMUser  = "scim-user"
	kindSCIMName  = "scim-username"
	kindSCIMGroup = "scim-group"
	// kindSCIMBlock marks a subject whose sign-ins are refused.
	kindSCIMBlock = "scim-block"

	scimUserSchema  = "urn:ietf:params:scim:schemas:core:2.0:User"
	scimGroupSchema = "urn:ietf:params:scim:schemas:core:2.0:Group"
	scimListSchema  = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	scimPatchSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	scimErrorSchema = "urn:ietf:params:scim:api:messages:2.0:Error"
)

// SCIMUser is the stored form of a provisioned user. UserName is the
// subject the identity provider puts into its tokens.
type SCIMUser struct {
	ID          string         `json:"id"`
	ExternalID  string         `json:"externalId,omitempty"`
	UserName    string         `json:"userName"`
	DisplayName string         `json:"displayName,omitempty"`
	Active      bool           `json:"active"`
	Emails      []SCIMValue    `json:"emails,omitempty"`
	Name        map[string]any `json:"name,omitempty"`
	Created     time.Time      `json:"created"`
	Modified    time.Time      `json:"modified"`
	Version     int64          `json:"version"`
}

// SCIMValue is a multi-valued attribute entry.
type SCIMValue struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
	Display string `json:"display,omitempty"`
}

// SCIMGroup is the provider's view of a group.
type SCIMGroup struct {
	ID          string      `json:"id"`
	ExternalID  string      `json:"externalId,omitempty"`
	DisplayName string      `json:"displayName"`
	Members     []SCIMValue `json:"members,omitempty"`
	Created     time.Time   `json:"created"`
	Modified    time.Time   `json:"modified"`
	Version     int64       `json:"version"`
}

type scimBlock struct {
	Subject string    `json:"subject"`
	Since   time.Time `json:"since"`
	Reason  string    `json:"reason"`
}

// SCIMTokenHash returns the value to configure for a provider token.
func SCIMTokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

type scimError struct {
	status int
	typ    string
	detail string
}

func (e *scimError) Error() string { return e.detail }

func scimFail(status int, typ, detail string) *scimError {
	return &scimError{status: status, typ: typ, detail: detail}
}

func (s *Server) scimTenant(r *http.Request) (string, bool) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return "", false
	}
	got := SCIMTokenHash(strings.TrimSpace(tok))
	tenant, found := "", false
	// Constant time over every configured hash.
	for h, t := range s.Config.SCIMTokens {
		if subtle.ConstantTimeCompare([]byte(strings.ToLower(h)), []byte(got)) == 1 {
			tenant, found = t, true
		}
	}
	return tenant, found
}

func (s *Server) environmentsOf(tenant string) []string {
	if envs := s.Config.TenantEnvironments[tenant]; len(envs) > 0 {
		return envs
	}
	return []string{"production"}
}

// SCIMHandler serves /scim/v2/.
func (s *Server) SCIMHandler() http.Handler {
	mux := http.NewServeMux()
	route := func(pattern string, fn func(tenant string, r *http.Request) (int, any, error)) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			tenant, ok := s.scimTenant(r)
			if !ok {
				s.count("refused:scim_token")
				writeSCIM(w, http.StatusUnauthorized, scimErrBody(scimFail(http.StatusUnauthorized, "", "a valid provisioning token is required")))
				return
			}
			status, body, err := fn(tenant, r)
			if err != nil {
				var se *scimError
				if !errors.As(err, &se) {
					if errors.Is(err, store.ErrConflict) {
						se = scimFail(http.StatusConflict, "uniqueness", "the resource changed or already exists")
					} else {
						s.Log.Error("scim request failed", "path", r.URL.Path, "error", err)
						se = scimFail(http.StatusServiceUnavailable, "", "the request could not be completed")
					}
				}
				s.count("refused:scim_" + strconv.Itoa(se.status))
				writeSCIM(w, se.status, scimErrBody(se))
				return
			}
			s.count("scim:" + strconv.Itoa(status))
			writeSCIM(w, status, body)
		})
	}
	route("GET /scim/v2/ServiceProviderConfig", func(string, *http.Request) (int, any, error) {
		return 200, map[string]any{
			"schemas":               []string{"urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"},
			"patch":                 map[string]any{"supported": true},
			"bulk":                  map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
			"filter":                map[string]any{"supported": true, "maxResults": 200},
			"changePassword":        map[string]any{"supported": false},
			"sort":                  map[string]any{"supported": false},
			"etag":                  map[string]any{"supported": false},
			"authenticationSchemes": []any{map[string]any{"type": "oauthbearertoken", "name": "Bearer token", "description": "One token per organisation"}},
		}, nil
	})
	route("GET /scim/v2/ResourceTypes", func(string, *http.Request) (int, any, error) {
		return 200, scimList([]any{
			map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "User", "name": "User", "endpoint": "/Users", "schema": scimUserSchema},
			map[string]any{"schemas": []string{"urn:ietf:params:scim:schemas:core:2.0:ResourceType"}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": scimGroupSchema},
		}, 1, 2), nil
	})
	route("GET /scim/v2/Users", s.scimListUsers)
	route("POST /scim/v2/Users", s.scimCreateUser)
	route("GET /scim/v2/Users/{id}", s.scimGetUser)
	route("PUT /scim/v2/Users/{id}", s.scimReplaceUser)
	route("PATCH /scim/v2/Users/{id}", s.scimPatchUser)
	route("DELETE /scim/v2/Users/{id}", s.scimDeleteUser)
	route("GET /scim/v2/Groups", s.scimListGroups)
	route("POST /scim/v2/Groups", s.scimCreateGroup)
	route("GET /scim/v2/Groups/{id}", s.scimGetGroup)
	route("PUT /scim/v2/Groups/{id}", s.scimReplaceGroup)
	route("PATCH /scim/v2/Groups/{id}", s.scimPatchGroup)
	route("DELETE /scim/v2/Groups/{id}", s.scimDeleteGroup)
	return mux
}

func writeSCIM(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusNoContent {
		w.WriteHeader(status)
		return
	}
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(body)
}

func scimErrBody(e *scimError) map[string]any {
	b := map[string]any{"schemas": []string{scimErrorSchema}, "status": strconv.Itoa(e.status), "detail": e.detail}
	if e.typ != "" {
		b["scimType"] = e.typ
	}
	return b
}

func scimList(items []any, start, total int) map[string]any {
	if items == nil {
		items = []any{}
	}
	return map[string]any{"schemas": []string{scimListSchema}, "totalResults": total, "startIndex": start, "itemsPerPage": len(items), "Resources": items}
}

func readSCIM(r *http.Request, v any) error {
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return scimFail(http.StatusBadRequest, "invalidSyntax", "the body could not be read")
	}
	if err := json.Unmarshal(raw, v); err != nil {
		return scimFail(http.StatusBadRequest, "invalidSyntax", "the body is not valid JSON")
	}
	return nil
}

// ---- users -----------------------------------------------------------------

func (u SCIMUser) resource() map[string]any {
	out := map[string]any{
		"schemas": []string{scimUserSchema}, "id": u.ID, "userName": u.UserName, "active": u.Active,
		"meta": map[string]any{"resourceType": "User", "created": u.Created.UTC().Format(time.RFC3339), "lastModified": u.Modified.UTC().Format(time.RFC3339),
			"location": "/scim/v2/Users/" + u.ID, "version": `W/"` + strconv.FormatInt(u.Version, 10) + `"`},
	}
	if u.ExternalID != "" {
		out["externalId"] = u.ExternalID
	}
	if u.DisplayName != "" {
		out["displayName"] = u.DisplayName
	}
	if len(u.Emails) > 0 {
		out["emails"] = u.Emails
	}
	if len(u.Name) > 0 {
		out["name"] = u.Name
	}
	return out
}

// userInput is what a provider sends for a user.
type userInput struct {
	Schemas     []string       `json:"schemas"`
	ExternalID  string         `json:"externalId"`
	UserName    string         `json:"userName"`
	DisplayName string         `json:"displayName"`
	Active      *bool          `json:"active"`
	Emails      []SCIMValue    `json:"emails"`
	Name        map[string]any `json:"name"`
}

var scimNameRe = regexp.MustCompile(`^[A-Za-z0-9._@+\-]{1,128}$`)

func (in userInput) check() error {
	if !scimNameRe.MatchString(in.UserName) {
		return scimFail(http.StatusBadRequest, "invalidValue", "userName must be 1-128 characters of letters, digits and . _ @ + -")
	}
	return nil
}

func (s *Server) scimListUsers(tenant string, r *http.Request) (int, any, error) {
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))
	var users []SCIMUser
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		users = users[:0]
		if filter != "" {
			attr, value, err := parseEqFilter(filter)
			if err != nil {
				return err
			}
			switch attr {
			case "username":
				var id string
				if _, err := tx.GetDoc(kindSCIMName, value, &id); err == nil {
					var u SCIMUser
					if _, err := tx.GetDoc(kindSCIMUser, id, &u); err == nil {
						users = append(users, u)
					}
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
				return nil
			case "externalid":
				all, err := listAll[SCIMUser](tx, kindSCIMUser)
				for _, u := range all {
					if u.ExternalID == value {
						users = append(users, u)
					}
				}
				return err
			default:
				return scimFail(http.StatusBadRequest, "invalidFilter", "filters on userName and externalId with eq are supported")
			}
		}
		all, err := listAll[SCIMUser](tx, kindSCIMUser)
		users = all
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	sort.Slice(users, func(i, j int) bool { return users[i].UserName < users[j].UserName })
	start, count := paging(r, len(users))
	var items []any
	for _, u := range users[start-1 : start-1+count] {
		items = append(items, u.resource())
	}
	return 200, scimList(items, start, len(users)), nil
}

func paging(r *http.Request, total int) (int, int) {
	start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
	if start < 1 {
		start = 1
	}
	count, err := strconv.Atoi(r.URL.Query().Get("count"))
	if err != nil || count < 0 || count > 200 {
		count = 200
	}
	if start > total+1 {
		start = total + 1
	}
	if start-1+count > total {
		count = total - (start - 1)
	}
	return start, count
}

var eqFilterRe = regexp.MustCompile(`^(?i)([A-Za-z]+)\s+eq\s+"((?:[^"\\]|\\.)*)"$`)

func parseEqFilter(f string) (string, string, error) {
	m := eqFilterRe.FindStringSubmatch(f)
	if m == nil {
		return "", "", scimFail(http.StatusBadRequest, "invalidFilter", `only filters of the form attribute eq "value" are supported`)
	}
	v := strings.ReplaceAll(strings.ReplaceAll(m[2], `\"`, `"`), `\\`, `\`)
	return strings.ToLower(m[1]), v, nil
}

func listAll[T any](tx store.Tx, kind string) ([]T, error) {
	var out []T
	after := ""
	for {
		docs, err := tx.ListDocs(kind, after, 500)
		if err != nil {
			return nil, err
		}
		for _, d := range docs {
			var v T
			if err := json.Unmarshal(d.Body, &v); err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		if len(docs) < 500 {
			return out, nil
		}
		after = docs[len(docs)-1].ID
	}
}

func (s *Server) scimCreateUser(tenant string, r *http.Request) (int, any, error) {
	var in userInput
	if err := readSCIM(r, &in); err != nil {
		return 0, nil, err
	}
	if err := in.check(); err != nil {
		return 0, nil, err
	}
	now := s.now()
	u := SCIMUser{ID: "u-" + grant.NewID(), ExternalID: in.ExternalID, UserName: in.UserName, DisplayName: in.DisplayName, Active: in.Active == nil || *in.Active,
		Emails: in.Emails, Name: in.Name, Created: now, Modified: now, Version: 1}
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		var existing string
		if _, err := tx.GetDoc(kindSCIMName, u.UserName, &existing); err == nil {
			return scimFail(http.StatusConflict, "uniqueness", "a user with this userName exists")
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if _, err := tx.PutDoc(kindSCIMName, u.UserName, u.ID, store.MustCreate); err != nil {
			return err
		}
		if _, err := tx.PutDoc(kindSCIMUser, u.ID, u, store.MustCreate); err != nil {
			return err
		}
		if !u.Active {
			if err := s.deprovision(tx, tenant, u.UserName, "created inactive"); err != nil {
				return err
			}
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.user_created", Resource: "subject/" + u.UserName, Outcome: "ok", Detail: mustJSON(map[string]any{"id": u.ID, "active": u.Active})})
	})
	if err != nil {
		return 0, nil, err
	}
	s.wakeTenant(tenant)
	return http.StatusCreated, u.resource(), nil
}

func (s *Server) loadUser(tx store.Tx, id string) (SCIMUser, int64, error) {
	var u SCIMUser
	ver, err := tx.GetDoc(kindSCIMUser, id, &u)
	if errors.Is(err, store.ErrNotFound) {
		return u, 0, scimFail(http.StatusNotFound, "", "no such user")
	}
	return u, ver, err
}

func (s *Server) scimGetUser(tenant string, r *http.Request) (int, any, error) {
	var u SCIMUser
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		var err error
		u, _, err = s.loadUser(tx, r.PathValue("id"))
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return 200, u.resource(), nil
}

// updateUser applies a change to a stored user and carries out what an
// activation change means.
func (s *Server) updateUser(tenant string, r *http.Request, change func(u *SCIMUser) error) (int, any, error) {
	var u SCIMUser
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		cur, ver, err := s.loadUser(tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		next := cur
		if err := change(&next); err != nil {
			return err
		}
		if !scimNameRe.MatchString(next.UserName) {
			return scimFail(http.StatusBadRequest, "invalidValue", "userName must be 1-128 characters of letters, digits and . _ @ + -")
		}
		if next.UserName != cur.UserName {
			// A rename: the old subject keeps nothing it held.
			var other string
			if _, err := tx.GetDoc(kindSCIMName, next.UserName, &other); err == nil {
				return scimFail(http.StatusConflict, "uniqueness", "a user with this userName exists")
			} else if !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err := tx.DeleteDoc(kindSCIMName, cur.UserName); err != nil {
				return err
			}
			if _, err := tx.PutDoc(kindSCIMName, next.UserName, next.ID, store.MustCreate); err != nil {
				return err
			}
			if err := s.deprovision(tx, tenant, cur.UserName, "renamed to "+next.UserName); err != nil {
				return err
			}
			if err := s.unblock(tx, cur.UserName); err != nil {
				return err
			}
		}
		next.Modified, next.Version = s.now(), cur.Version+1
		if _, err := tx.PutDoc(kindSCIMUser, next.ID, next, ver); err != nil {
			return err
		}
		switch {
		case cur.Active && !next.Active:
			if err := s.deprovision(tx, tenant, next.UserName, "deactivated by the identity provider"); err != nil {
				return err
			}
		case !cur.Active && next.Active:
			if err := s.unblock(tx, next.UserName); err != nil {
				return err
			}
			if err := tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.reactivate", Resource: "subject/" + next.UserName, Outcome: "ok",
				Detail: mustJSON(map[string]any{"id": next.ID})}); err != nil {
				return err
			}
		case !next.Active && next.UserName != cur.UserName:
			if err := s.deprovision(tx, tenant, next.UserName, "deactivated by the identity provider"); err != nil {
				return err
			}
		}
		u = next
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.user_updated", Resource: "subject/" + next.UserName, Outcome: "ok",
			Detail: mustJSON(map[string]any{"id": next.ID, "active": next.Active, "version": next.Version})})
	})
	if err != nil {
		return 0, nil, err
	}
	s.wakeTenant(tenant)
	return 200, u.resource(), nil
}

func (s *Server) scimReplaceUser(tenant string, r *http.Request) (int, any, error) {
	var in userInput
	if err := readSCIM(r, &in); err != nil {
		return 0, nil, err
	}
	if err := in.check(); err != nil {
		return 0, nil, err
	}
	return s.updateUser(tenant, r, func(u *SCIMUser) error {
		u.ExternalID, u.UserName, u.DisplayName, u.Emails, u.Name = in.ExternalID, in.UserName, in.DisplayName, in.Emails, in.Name
		u.Active = in.Active == nil || *in.Active
		return nil
	})
}

type patchOp struct {
	Op    string          `json:"op"`
	Path  string          `json:"path"`
	Value json.RawMessage `json:"value"`
}

type patchBody struct {
	Schemas    []string  `json:"schemas"`
	Operations []patchOp `json:"Operations"`
}

// boolish reads true/false sent as a JSON boolean or, as some providers
// do, as a string.
func boolish(raw json.RawMessage) (bool, error) {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return b, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		switch strings.ToLower(s) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, scimFail(http.StatusBadRequest, "invalidValue", "active must be true or false")
}

func (s *Server) scimPatchUser(tenant string, r *http.Request) (int, any, error) {
	var p patchBody
	if err := readSCIM(r, &p); err != nil {
		return 0, nil, err
	}
	if len(p.Operations) == 0 {
		return 0, nil, scimFail(http.StatusBadRequest, "invalidValue", "no operations")
	}
	return s.updateUser(tenant, r, func(u *SCIMUser) error {
		for _, op := range p.Operations {
			kind := strings.ToLower(op.Op)
			if kind != "replace" && kind != "add" {
				return scimFail(http.StatusBadRequest, "invalidValue", "only add and replace are supported on users")
			}
			fields := map[string]json.RawMessage{}
			if op.Path == "" {
				if err := json.Unmarshal(op.Value, &fields); err != nil {
					return scimFail(http.StatusBadRequest, "invalidValue", "a patch without a path needs an object value")
				}
			} else {
				fields[op.Path] = op.Value
			}
			for path, val := range fields {
				switch strings.ToLower(path) {
				case "active":
					b, err := boolish(val)
					if err != nil {
						return err
					}
					u.Active = b
				case "displayname":
					if err := json.Unmarshal(val, &u.DisplayName); err != nil {
						return scimFail(http.StatusBadRequest, "invalidValue", "displayName must be a string")
					}
				case "username":
					if err := json.Unmarshal(val, &u.UserName); err != nil {
						return scimFail(http.StatusBadRequest, "invalidValue", "userName must be a string")
					}
				case "externalid":
					if err := json.Unmarshal(val, &u.ExternalID); err != nil {
						return scimFail(http.StatusBadRequest, "invalidValue", "externalId must be a string")
					}
				case "emails":
					if err := json.Unmarshal(val, &u.Emails); err != nil {
						return scimFail(http.StatusBadRequest, "invalidValue", "emails must be a list")
					}
				case "name":
					if err := json.Unmarshal(val, &u.Name); err != nil {
						return scimFail(http.StatusBadRequest, "invalidValue", "name must be an object")
					}
				default:
					if strings.HasPrefix(strings.ToLower(path), "name.") || strings.HasPrefix(strings.ToLower(path), "emails[") || strings.HasPrefix(path, "urn:") {
						continue // attributes STIT does not use
					}
					return scimFail(http.StatusBadRequest, "invalidPath", "unsupported attribute "+path)
				}
			}
		}
		return nil
	})
}

func (s *Server) scimDeleteUser(tenant string, r *http.Request) (int, any, error) {
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		u, _, err := s.loadUser(tx, r.PathValue("id"))
		if err != nil {
			return err
		}
		if err := s.deprovision(tx, tenant, u.UserName, "deleted by the identity provider"); err != nil {
			return err
		}
		if err := tx.DeleteDoc(kindSCIMUser, u.ID); err != nil {
			return err
		}
		if err := tx.DeleteDoc(kindSCIMName, u.UserName); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.user_deleted", Resource: "subject/" + u.UserName, Outcome: "ok", Detail: mustJSON(map[string]any{"id": u.ID})})
	})
	if err != nil {
		return 0, nil, err
	}
	s.wakeTenant(tenant)
	return http.StatusNoContent, nil, nil
}

// deprovision cuts a subject off: everything issued to it until now is void
// in every environment, and its sign-ins are refused until reactivation.
// The block and the record are written in the same transaction as the
// change that caused them.
func (s *Server) deprovision(tx store.Tx, tenant, subject, reason string) error {
	now := s.now()
	epochs := map[string]int64{}
	for _, env := range s.environmentsOf(tenant) {
		epoch, err := s.revoke(tx, env, revocation.Set{Subjects: map[string]int64{tenant + "/" + subject: now.Unix()}})
		if err != nil {
			return err
		}
		epochs[env] = epoch
	}
	var b scimBlock
	ver, err := tx.GetDoc(kindSCIMBlock, subject, &b)
	switch {
	case errors.Is(err, store.ErrNotFound):
		ver = store.MustCreate
	case err != nil:
		return err
	}
	if _, err := tx.PutDoc(kindSCIMBlock, subject, scimBlock{Subject: subject, Since: now, Reason: reason}, ver); err != nil {
		return err
	}
	return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.deprovision", Resource: "subject/" + subject, Outcome: "ok", Reason: reason,
		Detail: mustJSON(map[string]any{"epochs": epochs})})
}

func (s *Server) unblock(tx store.Tx, subject string) error {
	err := tx.DeleteDoc(kindSCIMBlock, subject)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

func (s *Server) wakeTenant(tenant string) {
	for _, env := range s.environmentsOf(tenant) {
		s.hub.wake(tenant + "/" + env)
	}
}

// blocked reports whether a subject was deprovisioned.
func blocked(tx store.Tx, subject string) (bool, error) {
	var b scimBlock
	_, err := tx.GetDoc(kindSCIMBlock, subject, &b)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ---- groups ----------------------------------------------------------------

func (g SCIMGroup) resource() map[string]any {
	out := map[string]any{
		"schemas": []string{scimGroupSchema}, "id": g.ID, "displayName": g.DisplayName, "members": g.Members,
		"meta": map[string]any{"resourceType": "Group", "created": g.Created.UTC().Format(time.RFC3339), "lastModified": g.Modified.UTC().Format(time.RFC3339),
			"location": "/scim/v2/Groups/" + g.ID, "version": `W/"` + strconv.FormatInt(g.Version, 10) + `"`},
	}
	if g.Members == nil {
		out["members"] = []SCIMValue{}
	}
	if g.ExternalID != "" {
		out["externalId"] = g.ExternalID
	}
	return out
}

type groupInput struct {
	Schemas     []string    `json:"schemas"`
	ExternalID  string      `json:"externalId"`
	DisplayName string      `json:"displayName"`
	Members     []SCIMValue `json:"members"`
}

func (s *Server) scimListGroups(tenant string, r *http.Request) (int, any, error) {
	var groups []SCIMGroup
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		all, err := listAll[SCIMGroup](tx, kindSCIMGroup)
		if err != nil {
			return err
		}
		if filter == "" {
			groups = all
			return nil
		}
		attr, value, err := parseEqFilter(filter)
		if err != nil {
			return err
		}
		groups = groups[:0]
		for _, g := range all {
			if (attr == "displayname" && g.DisplayName == value) || (attr == "externalid" && g.ExternalID == value) {
				groups = append(groups, g)
			}
		}
		if attr != "displayname" && attr != "externalid" {
			return scimFail(http.StatusBadRequest, "invalidFilter", "filters on displayName and externalId with eq are supported")
		}
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].DisplayName < groups[j].DisplayName })
	start, count := paging(r, len(groups))
	var items []any
	for _, g := range groups[start-1 : start-1+count] {
		items = append(items, g.resource())
	}
	return 200, scimList(items, start, len(groups)), nil
}

func (s *Server) scimCreateGroup(tenant string, r *http.Request) (int, any, error) {
	var in groupInput
	if err := readSCIM(r, &in); err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(in.DisplayName) == "" || len(in.DisplayName) > 256 {
		return 0, nil, scimFail(http.StatusBadRequest, "invalidValue", "displayName is required")
	}
	now := s.now()
	g := SCIMGroup{ID: "g-" + grant.NewID(), ExternalID: in.ExternalID, DisplayName: in.DisplayName, Members: in.Members, Created: now, Modified: now, Version: 1}
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		if _, err := tx.PutDoc(kindSCIMGroup, g.ID, g, store.MustCreate); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.group_created", Resource: "group/" + g.DisplayName, Outcome: "ok", Detail: mustJSON(map[string]any{"id": g.ID, "members": len(g.Members)})})
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, g.resource(), nil
}

func (s *Server) scimGetGroup(tenant string, r *http.Request) (int, any, error) {
	var g SCIMGroup
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		_, err := tx.GetDoc(kindSCIMGroup, r.PathValue("id"), &g)
		if errors.Is(err, store.ErrNotFound) {
			return scimFail(http.StatusNotFound, "", "no such group")
		}
		return err
	})
	if err != nil {
		return 0, nil, err
	}
	return 200, g.resource(), nil
}

func (s *Server) updateGroup(tenant string, r *http.Request, change func(g *SCIMGroup) error) (int, any, error) {
	var g SCIMGroup
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		ver, err := tx.GetDoc(kindSCIMGroup, r.PathValue("id"), &g)
		if errors.Is(err, store.ErrNotFound) {
			return scimFail(http.StatusNotFound, "", "no such group")
		}
		if err != nil {
			return err
		}
		before := len(g.Members)
		if err := change(&g); err != nil {
			return err
		}
		g.Modified, g.Version = s.now(), g.Version+1
		if _, err := tx.PutDoc(kindSCIMGroup, g.ID, g, ver); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.group_updated", Resource: "group/" + g.DisplayName, Outcome: "ok",
			Detail: mustJSON(map[string]any{"id": g.ID, "membersBefore": before, "members": len(g.Members)})})
	})
	if err != nil {
		return 0, nil, err
	}
	return 200, g.resource(), nil
}

func (s *Server) scimReplaceGroup(tenant string, r *http.Request) (int, any, error) {
	var in groupInput
	if err := readSCIM(r, &in); err != nil {
		return 0, nil, err
	}
	if strings.TrimSpace(in.DisplayName) == "" {
		return 0, nil, scimFail(http.StatusBadRequest, "invalidValue", "displayName is required")
	}
	return s.updateGroup(tenant, r, func(g *SCIMGroup) error {
		g.ExternalID, g.DisplayName, g.Members = in.ExternalID, in.DisplayName, in.Members
		return nil
	})
}

var memberPathRe = regexp.MustCompile(`^(?i)members\[value eq "([^"]+)"\]$`)

func (s *Server) scimPatchGroup(tenant string, r *http.Request) (int, any, error) {
	var p patchBody
	if err := readSCIM(r, &p); err != nil {
		return 0, nil, err
	}
	return s.updateGroup(tenant, r, func(g *SCIMGroup) error {
		for _, op := range p.Operations {
			kind := strings.ToLower(op.Op)
			path := op.Path
			switch {
			case strings.EqualFold(path, "members") && (kind == "add" || kind == "replace"):
				var ms []SCIMValue
				if err := json.Unmarshal(op.Value, &ms); err != nil {
					return scimFail(http.StatusBadRequest, "invalidValue", "members must be a list")
				}
				if kind == "replace" {
					g.Members = nil
				}
				for _, m := range ms {
					if !hasMember(g.Members, m.Value) {
						g.Members = append(g.Members, m)
					}
				}
			case strings.EqualFold(path, "members") && kind == "remove":
				if len(op.Value) == 0 {
					g.Members = nil
					continue
				}
				var ms []SCIMValue
				if err := json.Unmarshal(op.Value, &ms); err != nil {
					return scimFail(http.StatusBadRequest, "invalidValue", "members must be a list")
				}
				for _, m := range ms {
					g.Members = withoutMember(g.Members, m.Value)
				}
			case memberPathRe.MatchString(path) && kind == "remove":
				g.Members = withoutMember(g.Members, memberPathRe.FindStringSubmatch(path)[1])
			case (path == "" || strings.EqualFold(path, "displayName")) && (kind == "replace" || kind == "add"):
				if path == "" {
					var v struct {
						DisplayName string `json:"displayName"`
					}
					if err := json.Unmarshal(op.Value, &v); err != nil || v.DisplayName == "" {
						return scimFail(http.StatusBadRequest, "invalidValue", "a patch without a path needs displayName")
					}
					g.DisplayName = v.DisplayName
				} else if err := json.Unmarshal(op.Value, &g.DisplayName); err != nil {
					return scimFail(http.StatusBadRequest, "invalidValue", "displayName must be a string")
				}
			default:
				return scimFail(http.StatusBadRequest, "invalidPath", "unsupported group operation")
			}
		}
		return nil
	})
}

func hasMember(ms []SCIMValue, v string) bool {
	for _, m := range ms {
		if m.Value == v {
			return true
		}
	}
	return false
}

func withoutMember(ms []SCIMValue, v string) []SCIMValue {
	out := ms[:0:0]
	for _, m := range ms {
		if m.Value != v {
			out = append(out, m)
		}
	}
	return out
}

func (s *Server) scimDeleteGroup(tenant string, r *http.Request) (int, any, error) {
	err := s.Store.Tx(r.Context(), tenant, func(tx store.Tx) error {
		var g SCIMGroup
		if _, err := tx.GetDoc(kindSCIMGroup, r.PathValue("id"), &g); errors.Is(err, store.ErrNotFound) {
			return scimFail(http.StatusNotFound, "", "no such group")
		} else if err != nil {
			return err
		}
		if err := tx.DeleteDoc(kindSCIMGroup, g.ID); err != nil {
			return err
		}
		return tx.AppendAudit(&store.AuditEvent{Source: "scim", Actor: "scim", Action: "scim.group_deleted", Resource: "group/" + g.DisplayName, Outcome: "ok", Detail: mustJSON(map[string]any{"id": g.ID})})
	})
	if err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}
