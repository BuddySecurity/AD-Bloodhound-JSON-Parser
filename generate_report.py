#!/usr/bin/env python3
"""
ad-bloodhound-html-report
==========================
Turns a BloodHound / BloodHound CE-style JSON export (domains, users, computers,
groups, ous, gpos, containers) into a single, self-contained, offline HTML report:
a clickable object browser (with full ACL / membership / delegation detail on every
object), an automated security-findings page, and an advanced property-level query
builder — all in one .html file with no external dependencies.

Design goals (why this exists as one script):
  - Zero third-party dependencies. Standard library only.
  - Zero network access. Nothing is fetched, nothing is phoned home.
  - Zero stray artifacts. One input pass -> one output file. No temp files,
    no cache directories, no logs written to disk unless you ask for them.
  - Deterministic. Same input -> same output, byte for byte (aside from the
    "generated at" timestamp).

Usage:
    python3 generate_report.py -i /path/to/bloodhound_json_dir -o report.html
    python3 generate_report.py --files domains.json users.json computers.json ... -o report.html
    python3 generate_report.py -i ./sample_data -o demo_report.html

Input files are recognized either by their BloodHound "meta.type" field (robust,
works regardless of filename) or, if that's missing, by a filename heuristic
(e.g. "*_users.json", "users.json"). Any object types you don't have (e.g. no
gpos.json) are simply skipped - the report renders with whatever you provide.

This tool is intended for analyzing data you are authorized to collect and
review (e.g. your own environment, or an engagement you are contracted for).
It performs no collection itself - point it at files produced by SharpHound /
BloodHound CE / AzureHound-style collectors (or anything shaped the same way).
"""

import argparse
import datetime
import json
import os
import re
import sys

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_TEMPLATE = os.path.join(SCRIPT_DIR, "report_template.html")

# ---------------------------------------------------------------------------
# File discovery / type detection
# ---------------------------------------------------------------------------

KNOWN_TYPES = ["domains", "gpos", "containers", "groups", "ous", "computers", "users"]

FILENAME_HINTS = {
    "domains": re.compile(r"domain", re.I),
    "gpos": re.compile(r"\bgpo", re.I),
    "containers": re.compile(r"container", re.I),
    "groups": re.compile(r"\bgroup", re.I),
    "ous": re.compile(r"\bous?\b", re.I),
    "computers": re.compile(r"computer", re.I),
    "users": re.compile(r"\busers?\b", re.I),
}


def detect_type(path, payload):
    """Return one of KNOWN_TYPES for a loaded JSON payload, or None if unrecognized."""
    meta = payload.get("meta") if isinstance(payload, dict) else None
    if isinstance(meta, dict):
        t = meta.get("type")
        if t in KNOWN_TYPES:
            return t
    base = os.path.basename(path)
    for t, pattern in FILENAME_HINTS.items():
        if pattern.search(base):
            return t
    return None


def load_input_files(paths, log):
    """Load a list of JSON file paths, classify each, return {type: [objects...]}."""
    raw = {t: [] for t in KNOWN_TYPES}
    seen_types = set()
    for p in paths:
        if not os.path.isfile(p):
            log(f"  ! skipping (not a file): {p}")
            continue
        try:
            with open(p, "r", encoding="utf-8-sig") as f:
                payload = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            log(f"  ! skipping {os.path.basename(p)}: could not parse JSON ({e})")
            continue
        t = detect_type(p, payload)
        if not t:
            log(f"  ! skipping {os.path.basename(p)}: could not determine object type "
                f"(no recognizable meta.type and no filename hint)")
            continue
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, list):
            log(f"  ! skipping {os.path.basename(p)}: no 'data' array found")
            continue
        raw[t].extend(data)
        seen_types.add(t)
        log(f"  + {os.path.basename(p):<40s} -> {t:<10s} ({len(data)} objects)")
    missing = [t for t in KNOWN_TYPES if t not in seen_types]
    if missing:
        log(f"  (no file provided for: {', '.join(missing)} - report will show 0 of these)")
    return raw


def collect_input_paths(input_dir, explicit_files):
    paths = []
    if input_dir:
        for name in sorted(os.listdir(input_dir)):
            if name.lower().endswith(".json"):
                paths.append(os.path.join(input_dir, name))
    if explicit_files:
        paths.extend(explicit_files)
    return paths


# ---------------------------------------------------------------------------
# Well-known SID resolution
# ---------------------------------------------------------------------------

WELLKNOWN_RID = {
    "500": ("Administrator", "User"), "501": ("Guest", "User"), "502": ("krbtgt", "User"),
    "512": ("Domain Admins", "Group"), "513": ("Domain Users", "Group"), "514": ("Domain Guests", "Group"),
    "515": ("Domain Computers", "Group"), "516": ("Domain Controllers", "Group"), "517": ("Cert Publishers", "Group"),
    "518": ("Schema Admins", "Group"), "519": ("Enterprise Admins", "Group"), "520": ("Group Policy Creator Owners", "Group"),
    "521": ("Read-only Domain Controllers", "Group"), "522": ("Cloneable Domain Controllers", "Group"),
    "525": ("Protected Users", "Group"), "526": ("Key Admins", "Group"), "527": ("Enterprise Key Admins", "Group"),
    "553": ("RAS and IAS Servers", "Group"), "498": ("Enterprise Read-only Domain Controllers", "Group"),
}
WELLKNOWN_BUILTIN = {
    "S-1-5-32-544": ("Administrators (Builtin)", "Group"), "S-1-5-32-545": ("Users (Builtin)", "Group"),
    "S-1-5-32-546": ("Guests (Builtin)", "Group"), "S-1-5-32-547": ("Power Users (Builtin)", "Group"),
    "S-1-5-32-548": ("Account Operators (Builtin)", "Group"), "S-1-5-32-549": ("Server Operators (Builtin)", "Group"),
    "S-1-5-32-550": ("Print Operators (Builtin)", "Group"), "S-1-5-32-551": ("Backup Operators (Builtin)", "Group"),
    "S-1-5-32-552": ("Replicator (Builtin)", "Group"), "S-1-5-32-554": ("Pre-Windows 2000 Compatible Access (Builtin)", "Group"),
    "S-1-5-32-555": ("Remote Desktop Users (Builtin)", "Group"), "S-1-5-32-556": ("Network Configuration Operators (Builtin)", "Group"),
    "S-1-5-32-557": ("Incoming Forest Trust Builders (Builtin)", "Group"), "S-1-5-32-558": ("Performance Monitor Users (Builtin)", "Group"),
    "S-1-5-32-559": ("Performance Log Users (Builtin)", "Group"), "S-1-5-32-560": ("Windows Authorization Access Group (Builtin)", "Group"),
    "S-1-5-32-561": ("Terminal Server License Servers (Builtin)", "Group"), "S-1-5-32-562": ("Distributed COM Users (Builtin)", "Group"),
    "S-1-5-32-568": ("IIS_IUSRS (Builtin)", "Group"), "S-1-5-32-569": ("Cryptographic Operators (Builtin)", "Group"),
    "S-1-5-32-573": ("Event Log Readers (Builtin)", "Group"), "S-1-5-32-574": ("Certificate Service DCOM Access (Builtin)", "Group"),
    "S-1-5-32-575": ("RDS Remote Access Servers (Builtin)", "Group"), "S-1-5-32-576": ("RDS Endpoint Servers (Builtin)", "Group"),
    "S-1-5-32-577": ("RDS Management Servers (Builtin)", "Group"), "S-1-5-32-578": ("Hyper-V Administrators (Builtin)", "Group"),
    "S-1-5-32-579": ("Access Control Assistance Operators (Builtin)", "Group"), "S-1-5-32-580": ("Remote Management Users (Builtin)", "Group"),
    "S-1-5-9": ("Enterprise Domain Controllers", "Group"), "S-1-5-11": ("Authenticated Users", "Group"),
    "S-1-5-18": ("SYSTEM / Local System", "User"), "S-1-1-0": ("Everyone", "Group"),
    "S-1-5-4": ("Interactive", "Group"), "S-1-5-2": ("Network", "Group"),
}
DEFAULT_ADMIN_RIDS = {"512", "519", "500", "516", "518", "544", "498", "9"}
DEFAULT_ADMIN_SIDS = {"S-1-5-18", "S-1-5-32-544"}
DEFAULT_ADMIN_NAME_SUBSTR = ("ENTERPRISE DOMAIN CONTROLLERS",)

DANGEROUS_RIGHTS = {
    "GenericAll", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights", "GenericWrite",
    "ForceChangePassword", "AddMember", "WriteGPLink", "AddSelf", "WriteSPN",
    "WriteAccountRestrictions", "ReadLAPSPassword", "ReadGMSAPassword", "AdminTo", "DCSync",
    "GetChanges", "GetChangesAll",
}


# ---------------------------------------------------------------------------
# Core dataset builder (ports the original analysis pipeline)
# ---------------------------------------------------------------------------

class ReportBuilder:
    def __init__(self, raw, now=None):
        self.raw = raw
        self.now = now or int(datetime.datetime.now(datetime.timezone.utc).timestamp())
        self.day = 86400
        self.nodes = {}
        self.findings = []
        self._fid = 0

    # -- helpers -----------------------------------------------------------
    def resolve_wellknown(self, sid):
        if sid in WELLKNOWN_BUILTIN:
            return WELLKNOWN_BUILTIN[sid]
        if "-" in sid:
            rid = sid.rsplit("-", 1)[-1]
            if rid in WELLKNOWN_RID:
                return WELLKNOWN_RID[rid]
        return None

    def node_name(self, oid):
        n = self.nodes.get(oid)
        if n:
            return n["name"]
        wk = self.resolve_wellknown(oid)
        return wk[0] if wk else oid

    def node_type(self, oid):
        n = self.nodes.get(oid)
        if n:
            return n["type"]
        wk = self.resolve_wellknown(oid)
        return wk[1] if wk else "Unknown"

    def is_default_admin_principal(self, sid):
        if sid in DEFAULT_ADMIN_SIDS:
            return True
        if sid and "-" in sid:
            rid = sid.rsplit("-", 1)[-1]
            if rid in DEFAULT_ADMIN_RIDS:
                return True
        nm = (self.node_name(sid) or "").upper()
        return any(s in nm for s in DEFAULT_ADMIN_NAME_SUBSTR)

    def fmt_days(self, epoch):
        if not epoch or epoch <= 0:
            return None
        return round((self.now - epoch) / self.day, 1)

    def add_finding(self, severity, category, title, description, affected):
        self._fid += 1
        self.findings.append({
            "id": f"F{self._fid:04d}",
            "severity": severity,
            "category": category,
            "title": title,
            "description": description,
            "affected": affected,
        })

    # -- node table ----------------------------------------------------------
    def add_node(self, oid, otype, name, properties, extra=None):
        self.nodes[oid] = {"id": oid, "type": otype, "name": name or oid,
                            "properties": properties or {}, "extra": extra or {}}

    def build_nodes(self):
        raw = self.raw
        for d in raw["domains"]:
            p = d.get("Properties", {})
            self.add_node(d["ObjectIdentifier"], "Domain", p.get("name"), p, {
                "childObjects": d.get("ChildObjects", []), "links": d.get("Links", [])})
        for g in raw["gpos"]:
            p = g.get("Properties", {})
            self.add_node(g["ObjectIdentifier"], "GPO", p.get("name"), p)
        for c in raw["containers"]:
            p = c.get("Properties", {})
            self.add_node(c["ObjectIdentifier"], "Container", p.get("name"), p,
                           {"childObjects": c.get("ChildObjects", [])})
        for ou in raw["ous"]:
            p = ou.get("Properties", {})
            self.add_node(ou["ObjectIdentifier"], "OU", p.get("name"), p, {
                "childObjects": ou.get("ChildObjects", []), "links": ou.get("Links", [])})
        for grp in raw["groups"]:
            p = grp.get("Properties", {})
            self.add_node(grp["ObjectIdentifier"], "Group", p.get("name"), p,
                           {"members": grp.get("Members", [])})
        for comp in raw["computers"]:
            p = comp.get("Properties", {})
            self.add_node(comp["ObjectIdentifier"], "Computer", p.get("name"), p, {
                "primaryGroupSid": comp.get("PrimaryGroupSID"),
                "allowedToAct": comp.get("AllowedToAct", []),
                "allowedToDelegate": comp.get("AllowedToDelegate", []),
                "localAdmins": comp.get("LocalAdmins", {}),
                "sessions": comp.get("Sessions", {}),
                "sidHistory": comp.get("HasSIDHistory", []),
                "status": comp.get("Status"),
            })
        for u in raw["users"]:
            p = u.get("Properties", {})
            self.add_node(u["ObjectIdentifier"], "User", p.get("name"), p, {
                "primaryGroupSid": u.get("PrimaryGroupSID"),
                "allowedToDelegate": u.get("AllowedToDelegate", []),
                "spnTargets": u.get("SPNTargets", []),
                "sidHistory": u.get("HasSIDHistory", []),
            })

    def build_edges(self):
        raw = self.raw
        membership_edges, acl_edges, containment_edges, gplink_edges, delegation_edges = [], [], [], [], []

        for grp in raw["groups"]:
            gid = grp["ObjectIdentifier"]
            for m in grp.get("Members", []):
                membership_edges.append({"group": gid, "member": m["ObjectIdentifier"], "memberType": m.get("ObjectType")})

        for key in ("domains", "gpos", "containers", "ous", "groups", "computers", "users"):
            for obj in raw[key]:
                tid = obj["ObjectIdentifier"]
                for ace in obj.get("Aces", []):
                    acl_edges.append({"target": tid, "principal": ace.get("PrincipalSID"),
                                       "right": ace.get("RightName"), "inherited": ace.get("IsInherited", False)})

        for key in ("domains", "containers", "ous"):
            for obj in raw[key]:
                pid = obj["ObjectIdentifier"]
                for child in obj.get("ChildObjects", []):
                    containment_edges.append({"parent": pid, "child": child["ObjectIdentifier"], "childType": child.get("ObjectType")})

        for key in ("domains", "ous"):
            for obj in raw[key]:
                pid = obj["ObjectIdentifier"]
                for link in obj.get("Links", []):
                    gplink_edges.append({"container": pid, "gpo": link.get("GUID"), "enforced": link.get("IsEnforced", False)})

        for comp in raw["computers"]:
            sid = comp["ObjectIdentifier"]
            for t in comp.get("AllowedToAct", []):
                tid = t.get("ObjectIdentifier") if isinstance(t, dict) else t
                delegation_edges.append({"source": tid, "target": sid, "kind": "AllowedToAct"})
            for t in comp.get("AllowedToDelegate", []):
                tid = t if isinstance(t, str) else t.get("ObjectIdentifier")
                delegation_edges.append({"source": sid, "target": tid, "kind": "AllowedToDelegate"})
        for u in raw["users"]:
            sid = u["ObjectIdentifier"]
            for t in u.get("AllowedToDelegate", []):
                tid = t if isinstance(t, str) else t.get("ObjectIdentifier")
                delegation_edges.append({"source": sid, "target": tid, "kind": "AllowedToDelegate"})

        self.membership_edges = membership_edges
        self.acl_edges = acl_edges
        self.containment_edges = containment_edges
        self.gplink_edges = gplink_edges
        self.delegation_edges = delegation_edges

        self.member_of, self.members_of_group = {}, {}
        for e in membership_edges:
            self.member_of.setdefault(e["member"], []).append(e["group"])
            self.members_of_group.setdefault(e["group"], []).append(e["member"])

    def transitive_member_of(self, oid, depth=10):
        seen, frontier = set(), [oid]
        for _ in range(depth):
            nxt = []
            for f in frontier:
                for g in self.member_of.get(f, []):
                    if g not in seen:
                        seen.add(g)
                        nxt.append(g)
            if not nxt:
                break
            frontier = nxt
        return seen

    # -- findings (mirrors the original curated analysis) -------------------
    def compute_high_value(self):
        raw = self.raw
        self.high_value_group_ids = {g["ObjectIdentifier"] for g in raw["groups"] if g.get("Properties", {}).get("highvalue")}
        self.high_value_ids = set(self.high_value_group_ids)
        for d in raw["domains"]:
            if d.get("Properties", {}).get("highvalue"):
                self.high_value_ids.add(d["ObjectIdentifier"])
        for ou in raw["ous"]:
            if ou.get("Properties", {}).get("highvalue"):
                self.high_value_ids.add(ou["ObjectIdentifier"])

        self.effective_high_value = set(self.high_value_ids)
        for oid, n in self.nodes.items():
            if n["type"] in ("User", "Computer"):
                tm = self.transitive_member_of(oid)
                if tm & self.high_value_group_ids:
                    self.effective_high_value.add(oid)

    def compute_findings(self):
        raw = self.raw
        fmt_days = self.fmt_days

        # Kerberoastable
        kerb = []
        for u in raw["users"]:
            p = u["Properties"]
            sam = (p.get("samaccountname") or "")
            if p.get("hasspn") and p.get("enabled") and "krbtgt" not in sam.lower():
                kerb.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                             "detail": f"SPNs: {', '.join(p.get('serviceprincipalnames', [])[:3])}; "
                                       f"pwd age: {fmt_days(p.get('pwdlastset'))}d; admincount={p.get('admincount', False)}"})
        if kerb:
            self.add_finding("high", "Kerberoasting", "Kerberoastable user accounts (SPN set)",
                              "These enabled user accounts have a Service Principal Name (SPN) set, meaning any "
                              "authenticated domain user can request a Kerberos service ticket for them and attempt "
                              "to crack the ticket offline to recover the account's plaintext password.", kerb)

        # AS-REP roastable
        asrep = []
        for u in raw["users"]:
            p = u["Properties"]
            if p.get("dontreqpreauth") and p.get("enabled"):
                asrep.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                              "detail": f"admincount={p.get('admincount', False)}; pwd age: {fmt_days(p.get('pwdlastset'))}d"})
        if asrep:
            self.add_finding("high", "AS-REP Roasting", "Accounts with Kerberos pre-authentication disabled",
                              "These enabled accounts have 'Do not require Kerberos preauthentication' set, allowing "
                              "an attacker to request an AS-REP without knowing the password and crack it offline.", asrep)

        # Unconstrained delegation
        unconst = []
        for u in raw["users"]:
            p = u["Properties"]
            if p.get("unconstraineddelegation") and p.get("enabled"):
                unconst.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                                "detail": "User trusted for unconstrained delegation"})
        for c in raw["computers"]:
            p = c["Properties"]
            if p.get("unconstraineddelegation") and p.get("enabled", True):
                is_dc = any(self.node_name(g).upper().startswith("DOMAIN CONTROLLERS")
                            for g in self.member_of.get(c["ObjectIdentifier"], []))
                unconst.append({"id": c["ObjectIdentifier"], "name": p.get("name"), "type": "Computer",
                                "detail": "Domain Controller (expected)" if is_dc else
                                          "NON-DC computer trusted for unconstrained delegation - critical"})
        if unconst:
            self.add_finding("critical", "Unconstrained Delegation",
                              "Principals trusted for unconstrained Kerberos delegation",
                              "If compromised, cached TGTs can be extracted and replayed to impersonate any user, "
                              "including Domain Admins. Non-DC computers with this flag are especially high risk.", unconst)

        # Password never expires
        pwd_never_priv, pwd_never_all = [], []
        for u in raw["users"]:
            p = u["Properties"]
            if p.get("pwdneverexpires") and p.get("enabled"):
                entry = {"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                         "detail": f"admincount={p.get('admincount', False)}; pwd age: {fmt_days(p.get('pwdlastset'))}d"}
                pwd_never_all.append(entry)
                if p.get("admincount") or u["ObjectIdentifier"] in self.effective_high_value:
                    pwd_never_priv.append(entry)
        if pwd_never_priv:
            self.add_finding("high", "Password Policy", "Privileged accounts with 'password never expires'",
                              "High-value / admincount accounts that never require a password change.", pwd_never_priv)
        if len(pwd_never_all) > len(pwd_never_priv):
            self.add_finding("low", "Password Policy", "Standard accounts with 'password never expires'",
                              f"{len(pwd_never_all)} enabled accounts total have non-expiring passwords.", pwd_never_all)

        # Password not required
        pwd_notreq = [{"id": u["ObjectIdentifier"], "name": u["Properties"].get("name"), "type": "User",
                       "detail": "PASSWD_NOTREQD flag set"}
                      for u in raw["users"] if u["Properties"].get("passwordnotreqd") and u["Properties"].get("enabled")]
        if pwd_notreq:
            self.add_finding("high", "Password Policy", "Accounts that do not require a password",
                              "These enabled accounts can legally have a blank password.", pwd_notreq)

        # Privileged (admincount) overview
        priv_users = []
        for u in raw["users"]:
            p = u["Properties"]
            if p.get("admincount"):
                priv_users.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                                   "detail": f"enabled={p.get('enabled')}; pwd never expires={p.get('pwdneverexpires')}; "
                                             f"last logon age={fmt_days(p.get('lastlogon'))}d"})
        if priv_users:
            self.add_finding("info", "Privileged Accounts", "Accounts with adminCount=1 (protected by AdminSDHolder)",
                              "Review for accounts that no longer need elevated protection or that are stale.", priv_users)
        disabled_priv = [x for x in priv_users if "enabled=False" in x["detail"]]
        if disabled_priv:
            self.add_finding("low", "Privileged Accounts", "Disabled accounts still flagged adminCount=1",
                              "Usually indicates the account was once privileged - worth cleaning up.", disabled_priv)

        # Stale / never logon
        stale, never_logon = [], []
        for u in raw["users"]:
            p = u["Properties"]
            if not p.get("enabled"):
                continue
            last = max(p.get("lastlogon") or 0, p.get("lastlogontimestamp") or 0)
            if last <= 0:
                never_logon.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                                    "detail": f"created {fmt_days(p.get('whencreated'))}d ago, never logged on"})
            else:
                age = fmt_days(last)
                if age and age > 180:
                    stale.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User", "detail": f"last logon {age}d ago"})
        if stale:
            self.add_finding("medium", "Account Hygiene", "Enabled user accounts stale for 180+ days",
                              "Stale accounts expand the attack surface without providing business value.", stale)
        if never_logon:
            self.add_finding("low", "Account Hygiene", "Enabled accounts that have never logged on",
                              "Confirm these are still needed.", never_logon)

        # Cleartext / reversible password attributes
        cleartext = []
        for u in raw["users"]:
            p = u["Properties"]
            for attr in ("userpassword", "unixpassword", "unicodepassword", "sfupassword"):
                if p.get(attr):
                    cleartext.append({"id": u["ObjectIdentifier"], "name": p.get("name"), "type": "User",
                                      "detail": f"attribute '{attr}' is populated"})
                    break
        if cleartext:
            self.add_finding("critical", "Credential Exposure",
                              "Accounts with a password value stored in an LDAP attribute",
                              "A legacy password attribute is populated and readable via LDAP by anyone with "
                              "read rights to it - this frequently exposes a cleartext or reversible password.", cleartext)

        # SID History
        sidhist = []
        for key, otype in (("users", "User"), ("computers", "Computer")):
            for obj in raw[key]:
                sh = obj.get("HasSIDHistory", [])
                if sh:
                    sidhist.append({"id": obj["ObjectIdentifier"], "name": obj["Properties"].get("name"), "type": otype,
                                    "detail": f"SID history: {sh}"})
        if sidhist:
            self.add_finding("medium", "SID History", "Principals with SIDHistory populated",
                              "Can be abused for privilege escalation across trusts if migration cleanup wasn't done.", sidhist)

        # LAPS coverage
        no_laps = [{"id": c["ObjectIdentifier"], "name": c["Properties"].get("name"), "type": "Computer",
                    "detail": c["Properties"].get("operatingsystem") or ""}
                   for c in raw["computers"] if c["Properties"].get("enabled", True) and c["Properties"].get("haslaps") is False]
        if no_laps:
            self.add_finding("medium", "Local Admin Password Management", "Computers without LAPS enabled",
                              "Increases risk of local admin password reuse across the estate.", no_laps)

        # Dangerous ACEs on high-value targets
        dangerous_on_hv = []
        for e in self.acl_edges:
            if e["right"] not in DANGEROUS_RIGHTS:
                continue
            if e["target"] not in self.high_value_ids and e["target"] not in self.high_value_group_ids:
                continue
            principal = e["principal"]
            if not principal or self.is_default_admin_principal(principal):
                continue
            dangerous_on_hv.append({"id": principal, "name": self.node_name(principal), "type": self.node_type(principal),
                                    "detail": f"has {e['right']}{' (inherited)' if e['inherited'] else ''} on "
                                              f"{self.node_type(e['target'])} '{self.node_name(e['target'])}'"})
        if dangerous_on_hv:
            self.add_finding("critical", "ACL Abuse Path", "Non-default principals hold dangerous rights over high-value objects",
                              "Each entry is a potential one-step privilege-escalation path to Domain Admin.", dangerous_on_hv)

        # Weak GPO delegation
        gpo_weak = []
        for g in raw["gpos"]:
            gid = g["ObjectIdentifier"]
            for ace in g.get("Aces", []):
                if ace["RightName"] in {"GenericAll", "GenericWrite", "WriteDacl", "WriteOwner", "Owns", "AllExtendedRights"} \
                        and not self.is_default_admin_principal(ace["PrincipalSID"]):
                    gpo_weak.append({"id": ace["PrincipalSID"], "name": self.node_name(ace["PrincipalSID"]),
                                     "type": self.node_type(ace["PrincipalSID"]),
                                     "detail": f"has {ace['RightName']} on GPO '{self.node_name(gid)}'"})
        if gpo_weak:
            self.add_finding("high", "GPO Abuse Path", "Non-admin principals can modify a Group Policy Object",
                              "Anyone who can edit a GPO can push malicious settings to every computer/user in scope.", gpo_weak)

        # Privileged group membership
        for gid in self.high_value_group_ids:
            n = self.nodes.get(gid)
            if not n:
                continue
            members = self.members_of_group.get(gid, [])
            if members:
                self.add_finding("info", "Privileged Groups", f"Membership of high-value group '{n['name']}'",
                                  f"Direct members of {n['name']} ({len(members)} total).",
                                  [{"id": m, "name": self.node_name(m), "type": self.node_type(m), "detail": ""} for m in members])

        # Risky direct OU control
        risky_ou = []
        for ou in raw["ous"]:
            weird = [a for a in ou.get("Aces", []) if a["RightName"] in {"GenericAll", "WriteDacl", "WriteOwner", "Owns"}
                     and not self.is_default_admin_principal(a["PrincipalSID"]) and not a.get("IsInherited")]
            for a in weird:
                risky_ou.append({"id": a["PrincipalSID"], "name": self.node_name(a["PrincipalSID"]),
                                 "type": self.node_type(a["PrincipalSID"]),
                                 "detail": f"has direct {a['RightName']} on OU '{ou['Properties'].get('name')}'"})
        if risky_ou:
            self.add_finding("medium", "ACL Abuse Path", "Non-admin principals with direct control rights over an OU",
                              "Can be used to push a malicious GPO link or modify objects within that OU's scope.", risky_ou)

        # Data completeness
        not_collected = [c["ObjectIdentifier"] for c in raw["computers"] if c.get("LocalAdmins", {}).get("Collected") is False]
        if not_collected:
            self.add_finding("info", "Data Collection", "Local admin / session data not collected for some computers",
                              f"{len(not_collected)} computer(s) have no collected LocalAdmins/Sessions data.",
                              [{"id": i, "name": self.node_name(i), "type": "Computer", "detail": ""} for i in not_collected[:50]])

    # -- assemble ------------------------------------------------------------
    def build(self):
        for t in KNOWN_TYPES:
            self.raw.setdefault(t, [])
        self.build_nodes()
        self.build_edges()
        self.compute_high_value()
        self.compute_findings()

        output_nodes = {}
        for oid, n in self.nodes.items():
            rec = {"id": oid, "type": n["type"], "name": n["name"], "properties": n["properties"]}
            if n["type"] == "Group":
                rec["members"] = n["extra"].get("members", [])
            if n["type"] in ("OU", "Domain", "Container"):
                rec["childObjects"] = n["extra"].get("childObjects", [])
            if n["type"] in ("OU", "Domain"):
                rec["links"] = n["extra"].get("links", [])
            if n["type"] == "Computer":
                ex = n["extra"]
                rec["primaryGroupSid"] = ex.get("primaryGroupSid")
                rec["allowedToAct"] = ex.get("allowedToAct")
                rec["allowedToDelegate"] = ex.get("allowedToDelegate")
                rec["sidHistory"] = ex.get("sidHistory")
                rec["localAdminsCollected"] = (ex.get("localAdmins") or {}).get("Collected", False)
                rec["localAdmins"] = (ex.get("localAdmins") or {}).get("Results", [])
                rec["sessionsCollected"] = (ex.get("sessions") or {}).get("Collected", False)
            if n["type"] == "User":
                ex = n["extra"]
                rec["primaryGroupSid"] = ex.get("primaryGroupSid")
                rec["allowedToDelegate"] = ex.get("allowedToDelegate")
                rec["spnTargets"] = ex.get("spnTargets")
                rec["sidHistory"] = ex.get("sidHistory")
            rec["highValue"] = oid in self.high_value_ids
            rec["effectiveHighValue"] = oid in self.effective_high_value
            output_nodes[oid] = rec

        return {
            "generatedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "stats": {k: len(v) for k, v in self.raw.items()},
            "nodes": output_nodes,
            "edges": {
                "membership": self.membership_edges,
                "acl": self.acl_edges,
                "containment": self.containment_edges,
                "gplink": self.gplink_edges,
                "delegation": self.delegation_edges,
            },
            "reverse": {"memberOf": self.member_of, "membersOfGroup": self.members_of_group},
            "findings": self.findings,
            "highValueIds": sorted(self.high_value_ids),
            "effectiveHighValueIds": sorted(self.effective_high_value),
        }


# ---------------------------------------------------------------------------
# HTML rendering
# ---------------------------------------------------------------------------

def render_html(dataset, template_path, title=None):
    with open(template_path, "r", encoding="utf-8") as f:
        template = f.read()
    if "__DATASET_JSON__" not in template:
        raise ValueError(f"Template {template_path!r} is missing the __DATASET_JSON__ placeholder")

    dataset_text = json.dumps(dataset, separators=(",", ":"), default=str)
    # Escape any literal "</script" so the HTML parser doesn't terminate the <script> tag early.
    # Safe inside a JSON string because \/ is a valid JSON escape for '/'.
    safe_text = dataset_text.replace("</script", "<\\/script").replace("</SCRIPT", "<\\/SCRIPT")
    html = template.replace("__DATASET_JSON__", safe_text)

    if title:
        html = re.sub(r"<title>.*?</title>", f"<title>{title}</title>", html, count=1, flags=re.S)

    return html


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="generate_report.py",
        description="Generate a self-contained, offline HTML security report from BloodHound-style JSON exports.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  %(prog)s -i ./bloodhound_export -o report.html
  %(prog)s --files domains.json users.json computers.json groups.json ous.json -o report.html
  %(prog)s -i ./sample_data -o demo.html --title "ACME Corp - AD Assessment"
""",
    )
    parser.add_argument("-i", "--input-dir", help="Directory containing BloodHound-style .json export files")
    parser.add_argument("--files", nargs="+", default=[], metavar="FILE",
                         help="Explicit list of .json files to load (combinable with -i)")
    parser.add_argument("-o", "--output", default="ad_report.html", help="Output HTML file path (default: ad_report.html)")
    parser.add_argument("-t", "--template", default=DEFAULT_TEMPLATE,
                         help="Path to report_template.html (default: alongside this script)")
    parser.add_argument("--title", default=None, help="Custom <title> for the generated report")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress progress output")
    args = parser.parse_args(argv)

    def log(msg):
        if not args.quiet:
            print(msg, file=sys.stderr)

    if not args.input_dir and not args.files:
        parser.error("provide -i/--input-dir and/or --files")

    paths = collect_input_paths(args.input_dir, args.files)
    if not paths:
        parser.error("no .json files found")

    log(f"[*] Loading {len(paths)} file(s)...")
    raw = load_input_files(paths, log)

    total = sum(len(v) for v in raw.values())
    if total == 0:
        log("[!] No recognizable BloodHound objects were loaded - nothing to report on.")
        return 1

    log("[*] Building object graph, resolving ACLs/memberships, running analysis...")
    builder = ReportBuilder(raw)
    dataset = builder.build()
    log(f"[*] {len(dataset['nodes'])} objects, {len(dataset['edges']['acl'])} ACL edges, "
        f"{len(dataset['findings'])} findings identified.")

    if not os.path.isfile(args.template):
        log(f"[!] Template not found: {args.template}")
        return 1

    log(f"[*] Rendering HTML -> {args.output}")
    html = render_html(dataset, args.template, title=args.title)
    with open(args.output, "w", encoding="utf-8") as f:
        f.write(html)

    size_mb = os.path.getsize(args.output) / (1024 * 1024)
    log(f"[+] Done. {args.output} ({size_mb:.2f} MB). Open it directly in any browser - no server needed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
