# Identity model

A workspace is the operator authority boundary. Projects group isolated
environments. Use separate environments for development, staging and production;
a user ID from one environment is not a user in another.

## One project, several products

A project is not limited to one app. It can hold a whole family of products that
share the same people and customers:

```text
Project "Acme Suite"
└── Environment "production"
    ├── Users and organizations      shared by every product below
    ├── Applications                 Web App, Mobile App, Back office
    └── Resources                    Invoices API, Payroll API, Reports API
                                     each with its own permissions and roles
```

A person has one account and one membership per organization, and receives roles
for each resource separately: Alice can be an administrator in Invoices and have
no access to Payroll. A role belongs to one resource, and each access token is
for one resource. To give access to several products at once, assign one role of
each, or bind those roles to a group.

**Which one do I need?**

| Situation | Create |
| --- | --- |
| Another product for the same users and customers | A resource (and an application, if it has its own client) in the same project |
| A product whose users and customers must be separate | Another project |
| Development, staging and production of the same products | Environments of one project |
| Another customer company using your products | An organization, not a project |

Deciding between a resource and a project comes down to one question: do they
share users and organizations? Users, organizations and roles are never shared
between projects, or between environments of the same project.

## Inside an environment

- **User:** local identity, optional password, OTP preference and metadata.
- **Organization:** tenant/business membership boundary. One user may belong to
  several organizations; login selects one organization for the session.
- **Application:** client experience requesting tokens.
- **Resource:** protected API, immutable audience/prefix and exact permission catalog.
- **Binding:** allows an application to request a resource; does not grant user access.
- **Grant:** permissions for a user + organization + resource. Roles group resource
  permissions and role assignments associate them with an organization member.
- **Group:** named set of members of one organization. Roles bound to a group
  apply to all its members. Groups are created by operators or pushed by a SCIM
  directory (directory groups are read-only to operators except for their roles).
- **Domain:** DNS domain claimed by one organization per environment and
  verified through a TXT record (or force-verified by an operator). Verified
  domains prove the organization owns an email domain; SCIM adoption can be
  restricted to them.
- **Federation connection:** configured external OIDC, OAuth 2.0, SAML or LDAP
  identity provider. Verified identities resolve to local users through saved
  links. Email linking and account creation require the connection's explicit
  `link_email`, `signup` or `jit_provisioning` settings; matching email alone is
  not universal permission to link or provision.
- **Service account:** machine identity bound to an app/resource and permissions.

There is also a built-in **IAM resource**, prefix `iam`, audience
`urn:iamkit:environment:ENV_UUID`. Its permissions authorize selected operations
through `/api/v1`, not workspace operator administration. Do not confuse it with
your Invoices API resource or an application named IAM.

A user can sign in through several methods and still resolve to the same user ID.
Each login creates a session; it does not merge all devices into one session.
Organization units, managers and positions describe structure, not implicit access.

Next: [authorization](authorization.md), [credentials](credentials-and-boundaries.md).
