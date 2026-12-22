# Handbook (0.12.0)

OpenExclusa is account management in Active Directory for first-level support: find accounts, unlock them, set
passwords, create accounts, move people between units and handle leavers, only in released organisational units (OUs)
and with a service account that can do exactly what it needs. This handbook describes the interface. Installation and
operation are covered in `installation.md` and `betrieb.md` (German).

## Roles

| Role | may |
| --- | --- |
| Requester (managers) | file requests (joiner, leaver, change) and see their own requests; as head of a unit request permissions for new employee notices; no access to the directory |
| HR | enter (one by one or from a file), correct (until the manager has submitted) and cancel new employee notices and see their status; no requests, items or directory data |
| Reader | view accounts, OUs, operations and orders |
| Manager (first level) | also unlock, set passwords, disable, enable, create and maintain accounts, move accounts, handle leavers, only in OUs released for "change"; handle requests, tick off orders, confirm other people's requests (four eyes) |
| Admin | also directory connection, releases, templates, unit heads, logon name rule, four eyes and throttling, service providers, shared mailboxes, mail of the tenant, branding, OpenExclusa accounts and roles, audit log |
| Operator | one person for the installation: mail server, network release, installation default of the branding, audit chain anchor |

Roles apply to a tenant and everything below it. Assign them under Administration › Accounts or through a directory
group (Administration › Directory, group → role). Admins and managers sign in with a second factor.

### Custom roles

The gap between reader and manager is often too wide: the front desk should unlock accounts but not create them. An
admin creates a named role under Administration › Active Directory › Custom roles and ticks what it may do: unlock,
set password, disable, enable, edit details, set expiry date, change groups. Optionally it applies only in some of
the organisational units released for "change".

- A custom role is always "reader plus a selection". It can never do more than a manager. Creating accounts, moves
  and leavers stay with managers and admins.
- Protection applies unchanged: protected accounts, privileged groups and groups with a role are off limits for
  custom roles too. Four eyes and throttling apply as well; only managers and admins can confirm a request.
- Assigning: by hand to a person with the reader role (not to yourself, not to managers or admins) or through a
  directory group (see "Groups with a role").
- People with a custom role only see the buttons it allows on an account. The server checks the same again.

## Installing

`apt install ./openexclusa_<version>_amd64.deb` sets everything up and prints a link. Open it in the browser: main
tenant, first admin (also operator), address and certificate (own root or own certificate). After that everything
can be set in the interface; details in `installation.md` (German).

**With Docker:** create a folder with `compose.yaml`, run `docker compose up -d`, open the one-time link from
`docker compose logs openexclusa`; continue as above. OpenExclusa brings its own PostgreSQL and generates passwords
and the key itself. Details and offline operation in `deploy/docker/LIESMICH.md`.

## Setting up (admin)

1. **Service account:** create it in AD and delegate rights with `tools/ad/rechte-delegieren.ps1` (see
   `betrieb.md`); for moves between OUs also with the mode "Verschieben".
2. **Administration › Directory:** add the LDAPS connection with the service account and test it.
3. **Administration › Active Directory:** choose the connection for account management and release OUs for "read" or
   "change". Groups can only be assigned if their OU is released for "change". Start with a single test OU. Before
   releasing an OU for changes OpenExclusa states how many protected accounts and non-grantable groups it holds. It
   does not release the domain root or the OU of the domain controllers; `CN=Users` and `CN=Builtin` are released
   for changes only after a warning that has to be confirmed (with an audit entry). A separate OU for the accounts
   the first level is to maintain is the better choice.
4. **Protection** (Administration › Active Directory): maintain the protection list, see "What the protection
   recognizes and what it does not". Below it **Logon names and mail addresses:** the mail domains of the
   connection; OpenExclusa writes addresses to accounts only from these. The default is the logon domains of the
   connection.
5. **Templates per OU:** groups, job title, department, UPN suffix (only suffixes the directory knows for the domain
   or the OU), description, password change and "active at once". A template applies to its OU and everything below; deeper templates inherit the groups of higher ones and
   can leave some out. With "valid from" you can prepare a change for a key date; until then the previous version
   applies.
6. **Unit heads** (Organisation › OU): who heads the unit, from when? Heads see their units when filing requests and
   are named as responsible under "accounts without request".
7. **Logon names:** a pattern such as `{vorname}.{nachname}` or `{v}{nachname}{nr}` with a number range. Umlauts are
   transliterated, taken names are skipped.
8. **Four eyes and throttling:** which actions a second person must confirm, and how many changes one person may make
   per minute and per hour. A sub-tenant can only make the parent's settings stricter.
9. **Service providers:** who automatically receives an order by mail on joiner, leaver or move (for example "set up
   phone extension")?
10. **Shared mailboxes:** name, address and the AD group that controls access. OpenExclusa grants access through the
   group; the mailbox itself is created by the provider (no Exchange access).
11. **Rights check:** everything "fits", nothing "too much". "Unchecked" for password reset is normal (AD does not
    reveal this right), as is an OU without accounts.
12. **Connections** (Administration › Active Directory, admins only): enter the DMS and ticket system
    (OpenPforte) and test them with "Test connection". See "Records, DMS and ticket system".
    OpenPforte, OpenInventar and OpenChronik can be connected without typing under Administration › Connections, see
    "Connections without typing".
13. **Create groups** (admins only): create a new, empty security group or distribution list in an OU released for
    "change". The name starts with a configurable prefix (default `OE-`). The service account needs the right to
    create groups in that OU: `tools/ad/rechte-delegieren.ps1 -Modus GruppenAnlegen`; the rights check shows whether
    it is present. OpenExclusa cannot delete groups.
14. **Groups with a role** (admins only): map a directory group to a built-in or custom role. Members get the role at
    their next sign-in. **From the moment of mapping OpenExclusa no longer changes the members of this group**, and
    its members are protected accounts: whoever should get the role is added in AD itself. Otherwise someone with
    the right "change groups" could give themselves rights.

## Everyday work

- **Today:** what is due: requests waiting for a second person, planned operations, open requests and orders, locked
  accounts, accounts expiring within 30 days, passwords expiring within 14 days, accounts without a request.
- **Accounts:** search (also with the search field at the top, Ctrl+K), click an account, details and actions on the
  right. A reason (ticket, call) goes into the audit log.
- **Set password:** leave the field empty and OpenExclusa suggests a password of three words. It is shown exactly
  once; copy it and pass it on securely. When managers set a password or create an account, it must be changed at
  next logon; only admins can waive that.
- **Disable** asks for confirmation. Enable does not.
- **New account:** choose the OU and enter the name. The logon name follows the rule, groups and defaults come from
  the effective template. Where a request differs from the template, the comparison shows only the differences: `=`
  as template, `+` additional, `!` not granted. "Groups like colleague" copies the groups of another account (only
  from releases, never privileged ones). Without a password you get a suggestion, shown once. On request the logon
  name is mailed to the person or the manager, never the password.
- **Maintain:** "edit details", "set expiry date" (last valid day), add or remove groups.
- **Time-limited membership** (managers and admins): when adding a group, enter the last day under "until". On the
  day after, the background run removes the group again, on behalf of the person who set the limit, and only if that
  person is still a manager or admin and the protection allows it (otherwise the operation shows "error" with the
  reason and the group stays). The limit is listed under "Operations" on the account and on "Today" and can be
  cancelled there; removing the group by hand before then cancels it too. With four eyes the date only applies once
  the second person has confirmed.
- **Groups with owners:** under "Groups" an admin adds owners to a group, including unit heads without directory
  access (at most 10). Anyone who is not an owner and adds an account to such a group makes a request; nothing
  changes in AD yet. Owners see it on "Today" or under "Requests" and approve or decline it (with a note). On
  approval OpenExclusa adds the account on behalf of the requester, with that person's rights and only if the
  protection allows it; the approval replaces four eyes. Nobody decides on their own request. Requests expire after
  14 days and can be withdrawn. Removing needs no approval. Groups from templates when creating accounts and on moves
  come without a request because an admin set the template.
- **Recertification:** under Administration › Active Directory an admin starts a round with a name and a deadline
  (at most one year), optionally for only some of the OUs released for changes. OpenExclusa records which assignable
  groups each account has directly (leaving out protected accounts and privileged groups) and presents them to the
  responsible unit head (as with requests: the nearest OU upwards with a unit head). Accounts without a responsible
  unit head are only counted. Unit heads see their list on "Today" or under "Requests" and choose "Keep" or "Remove"
  for each membership, or "Keep all open"; if mail to unit heads is switched on, they get a mail. Nothing changes in
  AD at this point. Managers and admins see the progress per unit head (on "Today" while the round is running) and
  run the removals with their own rights and the protection checks, at most 500 per run. If two unit heads of the
  same unit disagree, the membership stays. Whatever nobody answers stays as it is. Only an admin can close a round;
  after that nobody can decide any more. Every decision and every removal is in the log.
- **Permissions for existing accounts:** under "Requests" a unit head requests one or more catalogue entries for an
  account in their units (search the account, tick, optionally a reason); managers and admins can do this for every
  account in their released OUs. Where the account is already a member, no request is made; protected accounts are not
  possible. If the group has an owner, one of them approves first (on "Today" or under "Requests"). The request then
  goes to IT: managers and admins approve it, which adds the account straight away with their own rights and the
  protection checks, or decline it. Someone else always decides on your own request; it can be withdrawn until a
  decision is made. Every step is in the log.
- **Groups** (own entry in the sidebar, for everyone with directory access): all groups of the released OUs with type,
  number of members and the marks "protected", "role in OpenExclusa", "empty" and "unused" (empty, in no template,
  catalogue entry or shared mailbox, no role and not protected; OpenExclusa cannot see whether file or application
  permissions rely on the group). A click shows **"Who has access?"**: all members including nested groups, each with
  its path ("through Project North"). Members and groups outside the released OUs are only counted, not named. For
  distribution lists the mail address is shown. **Maintaining members:** anyone allowed to change groups can search an
  account in a group of an OU released for changes and add it, or remove direct members (not for privileged groups and
  groups with a role). This takes the same path as on the account: if the group has owners, adding becomes a request;
  four eyes, throttling and protection apply unchanged. Nested groups and contacts as members are maintained in AD
  itself.
- **Why does this person have it?** Expand "All groups with path" on the account: every group the account is an
  effective member of, with the shortest path through nested groups. The primary group (usually "Domain Users") is
  missing because the directory does not record it as a membership.
- **Move:** move the account to another OU, now or on a day. With "align groups" the groups of the old template are
  removed and those of the new one added; anything outside the releases stays untouched and is listed in the result.
- **Leaver:** last working day, optionally remove groups. OpenExclusa sets the expiry date and the note "Austritt
  DD.MM.YYYY" at once; if the day is in the future, the background job removes the groups and disables the account
  on that day. Nothing is deleted.
- **Planned operations** (move, leaver) are listed on "Today" and in the account; they can be cancelled until the
  day. Cancelling also cancels the orders sent to service providers for it. Planned operations only run while the
  person who planned them is still active and admin or manager, and the connection is enabled.
- **Four eyes:** if an action is configured that way, it waits for a second person. That person sees all details of
  the request on "Today" (OU and groups by name, old → new for details) and confirms or rejects. It runs in the name
  of the confirming person, with all checks. A password is never stored: the second person gets a new one, shown
  once. Requests expire after seven days.
- **Requests:** managers file joiners, leavers or changes and only see their own. First level sees the submitted
  ones under "Requests". A joiner is **accepted** first; only then does "create account" open "New account" prefilled
  from the request; once created, the request is done. Queries and rejections need a text. Requesters get a mail when
  their request is done or rejected. For a joiner the manager ticks what their unit grants (catalogue and shared
  mailboxes, as with a new employee notice); anything else goes into the free text below. "Same rights as" suggests
  accounts while typing (from two characters, only below the units the manager heads today; IT searches all released
  OUs). With ticked items, IT opens the case and decides per item. Joiners from a new employee notice: see below.
- **Accounts without request:** accounts created in the last 90 days without a completed joiner request, with the
  responsible unit head to ask.
- **Orders:** what went to service providers is listed on "Today" and in the account; tick it off when done. Manual
  orders (for example a new shared mailbox) via Administration › Active Directory.
- **History** in the account shows what was changed through OpenExclusa, by whom and why (not changes made directly
  in AD).
- **Export:** "Export as CSV" in the account list (semicolon, for Excel); the export is in the audit log.
- **Protected accounts** (diamond) are shown but never changed: adminCount=1, Administrator, krbtgt, members of
  privileged groups (also nested), the service account itself and the AD accounts of people who are admin, manager
  or operator in OpenExclusa and sign in through the directory or company login (otherwise a manager could set an
  admin's password and sign in as admin).
- **Privileged groups** are never granted, not even when a group in a released OU is itself (nested) a member of,
  for example, Domain Admins; such groups are not offered.

## New employee notice

HR reports new employees; OpenExclusa passes the notice to the responsible unit head, the head ticks the permissions,
and IT explicitly accepts every request before an account is created. A notice alone never grants anything.

**Flow**

1. **Enter** (Notices › New notice): name, first working day, fixed term, job title, personnel number, unit. IT can
   enter on behalf of HR (for example from an email) and notes the source.
2. **Checks:** required fields, date rules (first day at most 60 days back, two years ahead; fixed term after it), no
   addresses in names. Possible **duplicates** (same personnel number, or same name with start dates at most 31 days
   apart) are held.
3. **Assignment:** from the unit upwards, the first level that has a head with an active account today is responsible
   (if none today, the one on the first working day). All heads of that level get an email with a link.
4. **Head's form** (Requests › Choose permissions): HR's details are fixed. Below are the template's standard set and
   the **selectable permissions** of the head's own units as tick boxes, plus **special requests** with a reason. The
   head does not see the personnel number. Submit, pass up, or return to IT ("not responsible", "details wrong").
5. **IT** (Requests › request): per item `=` already in the template, `+` beyond it, `!` special request or problem
   (group missing, outside the releases, privileged). Accept each item or remove it with a note; special requests need
   a note of approval and can be given a group. Then **Accept**, **Query** or **Decline**; internal notes are IT only.
6. **Create account:** from an accepted request, prefilled with template and accepted items. The request closes with
   the account, also when creation waits for a second person (four eyes). The joiner record names the notice, its
   source, who entered, submitted and accepted, the accepted and removed items and the personnel number.

**To clarify** (Notices, IT queue): unit unknown, no head entered, possible duplicate (both side by side: "same person,
discard" or "different person, assign"), release by IT switched on, returned by the head. Assign, discard (with a
reason) or cancel. If the unit has no head, IT can also **forward the notice to a person** (see below).

**From a file** (Notices › From file): whoever may use the form can report several joiners at once.

1. **File:** CSV with one row per person, from a spreadsheet via "Save as" › CSV. Delimiter semicolon, comma or tab,
   character set UTF-8 or Windows-1252; OpenExclusa recognizes both and shows them, both can be changed. At most 1 MB,
   500 rows, 40 columns, 500 characters per cell. OpenExclusa does not read Excel files (`.xlsx`). "Download template"
   provides a file with the usual headings.
2. **Assign columns:** one column per field; first name, last name and first working day are required. OpenExclusa
   suggests the assignment from the headings and remembers the one last used per tenant. Dates as `DD.MM.YYYY` or
   `YYYY-MM-DD`; two-digit years and the day numbers of spreadsheet programs are an error of the row.
3. **Preview:** every row states with a sign and a word what will happen: will be created and assigned to the head;
   will be created and goes to "To clarify" (with the reason); error (with the field). Rows with errors cannot be
   imported, the others can be selected one by one.
4. **Import:** every row is checked and created like an entry in the form, with the same duplicate check and the same
   assignment to the head; "release of every notice by IT" applies here too. If one row fails, the others still
   stand; the result names the notice number or the reason for every row. IT sees "File …, row …" as the source of
   the notice.

OpenExclusa recognizes the **unit** of a row first by a **code** (Notices › Codes for units: what HR writes in its
lists, such as "40" or a cost centre; admins and managers maintain them), then by the name of the unit if it occurs
exactly once. Otherwise the text stays as it is and the notice goes to "To clarify" with "unit unknown".

The file itself is **not stored**, not in the audit log either; per import the log holds only the cleaned file name,
the checksum and the counts. If the same file is chosen again, OpenExclusa warns with the date of the last import;
what is already recorded then ends up as a possible duplicate under "To clarify". The content of the cells is text and
stays text.

**Paste text** (in the form): lines of the form "Field: value", for example from an email, pre-fill the form
(`First name: Lena`, `Start date: 2027-03-01`, `Department: 40` …, German or English). OpenExclusa shows what it used
and what it skipped. Nothing is saved until "Enter notice".

**Forward to a person** (IT): in a request that is with the head ("Forward" › "a person") and under "To clarify: no
head", IT searches among the accounts with a role in the tenant (name or email) and gives a reason. The person receives
the same email as a head, sees and handles exactly this one request under "Requests" and gains no other right. The
head of the unit remains responsible alongside.

**Deadlines:** the head has five days from assignment, at most until seven days before the first working day
(otherwise until tomorrow, "urgent"). Then at most two reminders three days apart, then the request goes once per
level to the next head up (copy to IT). Without a higher head it stays overdue on "Today".

**Setting up (admin):** map the HR group to the role "HR"; enter the heads of the units (deputies as a second head with
a period); under Notices create the **selectable permissions per unit** (each entry a group from an OU released for
changes, never privileged) and give shared mailboxes a unit; review the **settings**: release of every notice by IT,
joiners without a notice, deadlines, passing up, retention. Emails to heads can be switched off under
Administration › Mail.

**Link in the email:** leads to the request in the right tenant and requires the normal sign-in; it is not a key.
Anyone not responsible sees "not found".

**Retention:** notices lose their content 90 days after completion (discarded and cancelled ones after 30), requests
lose names and free texts after 12 months; number, status, unit and account ID remain, the evidence is in the record.
This also applies to requests from before 0.10.0.

**Limits:** entry via the form and from a CSV file (no mailbox import, no interface for the DMS, no Excel files); approval of
other units only as a note by IT; deputies are maintained by the admin; "take a head over from the directory" is still
missing; responsible levels depend on stored DNs (after a rename in AD, save the head again).

## Records, DMS and ticket system

Every onboarding, move and offboarding produces a **record** as a PDF: who, what, when, in which OU, which groups
were added or removed, which orders went to service providers, the reason, both people under four eyes, and the
request number if there was one. Planned operations get their record when they run. Passwords never appear. Each
PDF carries a checksum (SHA-256) of its content.

- **Records** (left bar): search by name, logon name, personnel number, ticket or number, filter by operation and
  state, download the PDF. The account page lists that account's records. Admins, managers and readers of the
  tenant may read them.
- **Adding details:** ticket and personnel number can be changed until the record is in the DMS. That is why
  filing waits ten minutes; "Send to DMS now" sends at once.
- **DMS:** filed through the DMS App API: first the file, then the
  document with category and properties. The DMS admins create a technical user with an API key, name the
  repository ID and map the source (default `/openexclusa/protokolle`) to a category and properties. In
  OpenExclusa, "Property mapping" sets which field (personnel number, logon name, operation, date, ticket …) goes
  into which property.
- **Ticket system (OpenPforte):** in OpenPforte under Administration › Interfaces, create an API key with the right
  "create tickets". OpenExclusa creates a ticket for the chosen operations at once, with a summary and a link to the
  record, and writes the ticket number into the record (and thus into the DMS).
- **Keys and network:** API keys are stored encrypted and never shown; changing the address drops the key. Both
  targets must be in the operator's network allowlist (Administration › Installation). A custom CA as PEM is
  possible; OpenExclusa does not follow redirects.
- **Devices on offboarding (OpenInventar):** if OpenInventar is connected, OpenExclusa asks on offboarding which
  devices the person still has and writes them into the record and the ticket ("not returned yet: NB-0042 …"). If
  OpenInventar is unreachable, offboarding still runs; the record says why the devices are missing.
- **Errors:** if delivery fails, OpenExclusa retries with growing intervals, up to twelve times; after that the state
  is "given up", and "Send to DMS anyway" or "Retry ticket" starts again. The state shows in the list and in the record.

## Connections without typing

Under **Administration › Connections** admins connect OpenExclusa to OpenPforte, OpenInventar and OpenChronik without
typing addresses, certificates or keys. OpenExclusa makes the request; it is confirmed in both programs with a fresh code
from the app. Procedure, file format and command are described in `docs/verbund.md` (German).

| Kind | Asks | What OpenExclusa may do afterwards |
| --- | --- | --- |
| `tickets-person` | OpenPforte | what is confirmed individually there: see tickets about a person, create tickets |
| `geraete-person` | OpenInventar | see the devices of a person |
| `wissen-lesen` | OpenChronik | search and read knowledge, as far as the level chosen there reaches |

- The result appears under Administration › Active Directory › Connections and can be adjusted there (for example which
  operations create tickets). Existing connections are never overwritten.
- The operator confirms the network allowlist with a checkbox; only the addresses of this one program are added.
- **Check** asks the other program. **Disconnect** removes address and key here immediately; please disconnect there too.
- OpenExclusa itself offers no interface: no other program gets a key here.

## Person record

On the account page, **Person record** shows on request what the other programs know about the person, queried live
by objectGUID; nothing of it is stored.

- **Devices (OpenInventar):** what the person has and had, still checked out first. Key in OpenInventar with "May
  query people".
- **Tickets (OpenPforte):** tickets about the person (OpenExclusa sets the reference on onboarding and offboarding; in
  OpenPforte it can be set by hand). **Not** the tickets the person reported themselves: they show how often and why
  someone contacts IT and do not belong in a record. Key in OpenPforte with "Create tickets" and "Read tickets about a
  person".
- **Guides (OpenChronik):** pages for the search text (default `{einheit}`, also `{abteilung}`). No names go to the
  wiki.
- **Who:** admins and managers only, not readers. **Every opening** is in the audit log (`ad.personenakte.angesehen`);
  without the entry OpenExclusa does not show the record.
- **Retention:** after someone leaves, their records lose name, logon name, personnel number and content after the set
  period (default 12 months); number, process, date, unit and the references into DMS and ticket system remain. People
  who re-joined are spared. The DMS keeps its copy; the audit log stays unchanged.
- Whether such a view concerns employee co-determination or data protection is for the organisation to settle before switching
  it on.

## Mail

The operator enters the mail server (Administration › Installation; only TLS or STARTTLS with a valid certificate)
and sends a test mail. Admins set sender name and reply address per tenant and can adapt the templates (German and
English). Placeholders such as `{name}` or `{anmeldename}` are fixed per template; unknown ones are rejected. Mails go
through an outbox: if the server cannot be reached, OpenExclusa retries later (up to eight times). The outbox is
shown under Administration › Mail. Passwords never appear in a mail.

## Branding

Administration › Branding: name, logo (SVG or PNG), brand colour, sidebar, font (also your own as WOFF2), seal,
notice and image on the sign-in page, favicon, footer text, name in mails, button colour. In **fine-tuning** every
value can be set individually: every colour for light and dark (including the status colours), font sizes, spacing
and corner radii. OpenExclusa derives the colours, measures all contrasts and rejects anything hard to read or that
makes states (green, yellow, red) easy to confuse. There is no free CSS. The link "About OpenExclusa" with licence and
source code always stays. The operator sets a default for the installation and can lock single
fields; saving, importing, restoring and resetting that default need the current code from the app. Every change is in the audit log; the last ten versions can be restored. Export and import as
`erscheinungsbild.json` with checksum.

## Installation (operator)

Administration › Installation: mail server, network release, two-factor rule, address and HTTPS certificate (own
root, renewed automatically, or upload your own), **operating mode** (HTTPS by OpenExclusa or behind a reverse proxy
with trusted proxies), audit chain anchor. Sensitive changes need the current code from the app. After a new address
or operating mode the service restarts.

**Backup (Docker only):** daily at the set time, keeping as many as set, optionally with the master key; "Back up
now"; list of recent backups with state, file and size. Before every update with new migrations OpenExclusa backs up
on its own. A notice appears if the database container has not responded for three minutes. Restore on the Docker
host (the commands are shown on the page). Under systemd the page is not shown;
back up as in `installation.md`, step 4.

## What the protection recognizes and what it does not

OpenExclusa does not change protected accounts: no password, no unlocking, no details, no move, no leaver process,
whatever the role. It does not grant protected groups. The check sits in one place, immediately before every write
to the directory, and applies to every path: creating, maintaining, templates, catalogue and items of a notice,
moves, leavers, shared mailboxes, planned operations and the execution after a four-eyes approval. What is refused
appears with its reason in the message and in the audit log.

**OpenExclusa recognizes on its own** (the page Administration › Active Directory › Protection counts the accounts
in the released OUs per feature):

- accounts that AD itself protects (`adminCount`), Administrator and krbtgt;
- members (nested and through the primary group too) of the groups with a fixed identifier: Domain, Schema and
  Enterprise Admins, Administrators, Account, Server, Print and Backup Operators, Group Policy Creator Owners, Key
  Admins, Domain Controllers, Hyper-V Administrators;
- members of DnsAdmins and of the Exchange groups "Organization Management", "Exchange Trusted Subsystem" and
  "Exchange Windows Permissions" (recognized by the logon name of the group);
- service accounts (`servicePrincipalName` set) and accounts with delegation (`userAccountControl`,
  `msDS-AllowedToDelegateTo`);
- accounts that hold the right `DS-Replication-Get-Changes-All` on the domain head, directly or through a group. If
  the service account cannot read the access control list of the domain head, the rights check says so; the other
  features still apply;
- groups that grant a role in OpenExclusa (Administration › Directory) and whatever is nested in them: they are
  neither granted nor removed, and their members are protected even if they have never signed in to OpenExclusa;
- accounts of people who manage accounts in OpenExclusa or are operators, and the service account itself.

**The protection list** adds what only your organization knows: groups, single accounts and whole organizational
units, searched in the directory and stored by objectGUID (renaming and moving change nothing) with a reason. An
account is protected if it is listed itself, lies in a listed OU or is a member of a listed group. Listed groups,
groups nested in them and groups in listed OUs are neither granted nor removed; OpenExclusa creates nothing in a
listed OU and moves nothing into it. Only admins maintain the list. A sub-tenant inherits the entries from above and
can only add its own.

**Removing is not harmless by itself:** OpenExclusa removes nobody from "Protected Users", from groups with rights
in OpenExclusa or from groups on the protection list, not even in the leaver process with "remove groups" (the
membership stays and is reported in the result). Membership in "Protected Users" alone does not make an account a
protected account.

**OpenExclusa does not recognize on its own:**

- rights through individual entries in access control lists, other than the replication right on the domain head
  (for example "reset password" on an OU with admin accounts, write access to group policies, rights on
  AdminSDHolder);
- your own admin groups (local administrators on servers, group policy editors, admins of a business application)
  as long as they are not on the protection list;
- renamed groups without a fixed identifier (OpenExclusa recognizes DnsAdmins and the Exchange groups by name only)
  and groups of other products with far-reaching rights.

**Recommendation:** keep the role groups of OpenExclusa, service accounts and admin groups out of every released OU.
Whatever has to stay there belongs on the protection list. The protection is the second line; the first is what the
service account may do in the directory (rights check, `tools/ad/rechte-delegieren.ps1`).

**Logon name and mail address:** other programs match accounts by them. As UPN suffix OpenExclusa accepts only the
name of the domain, the suffixes of the forest and those of the target OU (when creating, when moving and in
templates); a template with a suffix the directory no longer knows stays stored, is marked and can only be applied
after it has been corrected. It writes mail addresses only from the mail domains of the connection.

## Security

- **Throttling:** too many changes in a short time are refused (default 20 per minute, 200 per hour, adjustable).
  Requests, orders and logon name suggestions have fixed limits.
- **Audit chain anchor:** the operator downloads an anchor under Administration › Installation (number and hash of
  the last entry, with checksum and signature) and keeps it elsewhere. Later the check (in the interface or with
  `openexclusa audit-pruefen -anker file -schluessel /etc/openexclusa/schluessel`) shows whether the audit log is
  unchanged up to that point. Someone who can change the database as owner could recompute the chain; the anchor kept
  elsewhere reveals that.

## What the audit log contains

`ad.konto.entsperrt`, `ad.konto.kennwort_gesetzt`, `ad.konto.deaktiviert`, `ad.konto.aktiviert`, `ad.konto.angelegt`,
`ad.konto.geaendert` (old and new values), `ad.konto.ablauf_gesetzt`, `ad.konto.gruppe_hinzu|gruppe_weg`,
`ad.konto.wechsel`, `ad.konto.austritt` (also automatic, in the name of the planning person), `ad.konto.gruppe_weg` with `befristet_bis` (end of a time limit),
`ad.vorgang.geplant|abgebrochen`, `ad.konto.fehlgeschlagen.*` (with the reason, also when the protection refuses),
`ad.schutz.eingetragen|entfernt`, `ad.maildomaene.eingetragen|entfernt`, `ad.freigabe.warnung_bestaetigt`,
`ad.rolle.angelegt|geaendert|entfernt|zugewiesen|entzogen`, `ad.gruppe.besitzer_eingetragen|besitzer_entfernt`, `ad.gruppe.anfrage_gestellt|genehmigt|erledigt|fehler|abgelehnt|zurueckgezogen|abgelaufen`, `ad.gruppe.angelegt|fehlgeschlagen|berechtigt|entzogen|praefix`,
`ad.vier_augen.beantragt|ausgefuehrt|abgelehnt|abgelaufen|fehler`,
`ad.drosselung`, `ad.sicherheit.geaendert`, `ad.namensregel.geaendert`, `ad.leitung.*`, `ad.vorlage.*`,
`ad.dienstleister.*`, `ad.auftrag.*`, `ad.postfach.*`, `ad.konten.export`,
`antrag.gestellt|bei_leitung|offen|rueckfrage|angenommen|erledigt|abgelehnt|zurueckgezogen|weitergeleitet|eskaliert`,
`mitteilung.erfasst|zu_klaeren|zugeordnet|berichtigt|verworfen|storniert|anonymisiert|einstellungen`, `mitteilung.import`,
`mitteilung.kennung.eingetragen|entfernt`, `ad.katalog.*`, `mail.*`, `erscheinungsbild.*`,
`ad.konto.fehlgeschlagen.<action>` (with error), `ad.freigabe.angelegt|geaendert|entfernt`, `ad.anbindung.gesetzt`,
`verbund.*` (request, confirmation, disconnecting), `ad.anbindung.geaendert` (DMS and ticket system, without keys), `ad.protokoll.angelegt|dms|ticket|anonymisiert`, `ad.personenakte.angesehen`;
each with person, account (DN, logon name, objectGUID) and reason. Passwords never appear.
