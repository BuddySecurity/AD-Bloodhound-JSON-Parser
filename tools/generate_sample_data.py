#!/usr/bin/env python3
"""
generate_sample_data.py
------------------------
Generates a small, entirely FICTITIOUS BloodHound-style JSON export set used
for the demo in sample_data/. Nothing in this file, or in the JSON it
produces, corresponds to a real organization, domain, or person - every
name, SID and hostname below is made up for illustration only.

This script is included for transparency (so anyone can see exactly how the
demo data was constructed and regenerate or extend it) - it is not needed to
use generate_report.py itself.

Run:
    python3 tools/generate_sample_data.py
Writes seven *.json files into sample_data/, in BloodHound's
{"data": [...], "meta": {"type": ..., "count": ..., "version": 5}} shape.
"""
import json
import os
import time

OUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_data")

DOMAIN = "CORP.EXAMPLE"
DOMAIN_SID = "S-1-5-21-1111111111-2222222222-3333333333"

# Anchored to the moment this is run (not a hardcoded date) so the "stale account" /
# "never logged on" / "password age" findings stay accurate whenever someone
# regenerates the demo data, instead of silently drifting out of date.
NOW = int(time.time())
DAY = 86400


def sid(rid):
    return f"{DOMAIN_SID}-{rid}"


def days_ago(n):
    return NOW - n * DAY


# --------------------------------------------------------------------------
# Users
# --------------------------------------------------------------------------
users = []


def add_user(rid, sam, name=None, *, enabled=True, admincount=False, hasspn=False,
             spns=None, dontreqpreauth=False, pwdneverexpires=False, passwordnotreqd=False,
             unconstraineddelegation=False, lastlogon=None, pwdlastset=None, whencreated=None,
             haslaps=None, description="", aces=None):
    display = name or sam
    users.append({
        "ObjectIdentifier": sid(rid),
        "Properties": {
            "domain": DOMAIN, "name": f"{display.upper()}@{DOMAIN}", "samaccountname": sam,
            "distinguishedname": f"CN={display},CN=Users,DC=CORP,DC=EXAMPLE",
            "domainsid": DOMAIN_SID, "enabled": enabled, "admincount": admincount,
            "hasspn": hasspn, "serviceprincipalnames": spns or [],
            "dontreqpreauth": dontreqpreauth, "pwdneverexpires": pwdneverexpires,
            "passwordnotreqd": passwordnotreqd, "unconstraineddelegation": unconstraineddelegation,
            "lastlogon": lastlogon if lastlogon is not None else days_ago(3),
            "lastlogontimestamp": lastlogon if lastlogon is not None else days_ago(3),
            "pwdlastset": pwdlastset if pwdlastset is not None else days_ago(60),
            "whencreated": whencreated if whencreated is not None else days_ago(900),
            "description": description, "highvalue": admincount,
        },
        "PrimaryGroupSID": sid(513),
        "AllowedToDelegate": [],
        "SPNTargets": [],
        "HasSIDHistory": [],
        "Aces": aces or [],
    })
    return sid(rid)


SVC_WEB = add_user(1101, "svc_web", "svc_web", hasspn=True, spns=["HTTP/webapp01.corp.example:443"],
                    description="Service account for internal web app")
SVC_SQL = add_user(1102, "svc_sql_backup", "svc_sql_backup", dontreqpreauth=True,
                    description="Legacy SQL backup service account")
A_SMITH = add_user(1103, "asmith", "Alice Smith", admincount=True, pwdneverexpires=True,
                    lastlogon=days_ago(2))
J_DOE = add_user(1104, "jdoe", "John Doe", admincount=True, lastlogon=days_ago(1))
HELPDESK1 = add_user(1105, "mhelpdesk", "Maria Helpdesk", lastlogon=days_ago(5))
HELPDESK2 = add_user(1106, "khelpdesk", "Karim Helpdesk", lastlogon=days_ago(4))
R_TEMP = add_user(1107, "rtemp", "Raj Temporary", passwordnotreqd=True, lastlogon=days_ago(220))
STALE1 = add_user(1108, "bformer", "Bilal Former", lastlogon=days_ago(410))
STALE2 = add_user(1109, "sold", "Sana Oldaccount", lastlogon=days_ago(365))
STALE3 = add_user(1110, "cgone", "Chen Gone", lastlogon=days_ago(300))
NEVER1 = add_user(1111, "newhire1", "New Hire One", lastlogon=0, whencreated=days_ago(40))
NEVER2 = add_user(1112, "svc_unused", "svc_unused", lastlogon=0, whencreated=days_ago(500))
F_USER1 = add_user(1113, "lfinance", "Lena Finance")
F_USER2 = add_user(1114, "ofinance", "Omar Finance")
IT_USER1 = add_user(1115, "pit", "Priya IT")
IT_USER2 = add_user(1116, "tit", "Tariq IT")
HR_USER = add_user(1117, "hhr", "Hana HR")
GEN_USERS = [add_user(1120 + i, f"user{i:02d}", f"Generic User{i:02d}", lastlogon=days_ago(i + 1))
             for i in range(8)]
DA_USER = add_user(1130, "d.admin", "Domain Admin Primary", admincount=True, lastlogon=days_ago(1))

# --------------------------------------------------------------------------
# Groups
# --------------------------------------------------------------------------
groups = []


def add_group(rid, name, members, *, highvalue=False, aces=None, builtin_sid=None):
    gid = builtin_sid or sid(rid)
    groups.append({
        "ObjectIdentifier": gid,
        "Properties": {
            "domain": DOMAIN, "name": f"{name.upper()}@{DOMAIN}",
            "distinguishedname": f"CN={name},CN=Users,DC=CORP,DC=EXAMPLE",
            "domainsid": DOMAIN_SID, "highvalue": highvalue, "admincount": highvalue,
            "description": "",
        },
        "Members": [{"ObjectIdentifier": m, "ObjectType": "User"} for m in members],
        "Aces": aces or [],
    })
    return gid


GRP_DOMAIN_ADMINS = add_group(512, "Domain Admins", [DA_USER, J_DOE], highvalue=True)
GRP_ENTERPRISE_ADMINS = add_group(519, "Enterprise Admins", [DA_USER], highvalue=True)
GRP_DOMAIN_USERS = add_group(513, "Domain Users",
                              [SVC_WEB, SVC_SQL, A_SMITH, J_DOE, HELPDESK1, HELPDESK2, R_TEMP,
                               STALE1, STALE2, STALE3, NEVER1, NEVER2, F_USER1, F_USER2,
                               IT_USER1, IT_USER2, HR_USER, *GEN_USERS, DA_USER])
GRP_ADMINISTRATORS = add_group(544, "Administrators", [DA_USER], highvalue=True,
                                builtin_sid="S-1-5-32-544")
GRP_HELPDESK = add_group(2001, "Helpdesk Operators", [HELPDESK1, HELPDESK2],
                          # Deliberate escalation path for the demo: a non-default group
                          # holds GenericAll over Domain Admins (classic ACL-abuse finding).
                          aces=None)
GRP_FINANCE = add_group(2002, "Finance Team", [F_USER1, F_USER2])
GRP_IT = add_group(2003, "IT Staff", [IT_USER1, IT_USER2])
GRP_SERVER_OPERATORS = add_group(549, "Server Operators", [IT_USER1], highvalue=True,
                                  builtin_sid="S-1-5-32-549")

# Attach the dangerous ACE now that both SIDs exist: Helpdesk Operators -> GenericAll -> Domain Admins
for g in groups:
    if g["ObjectIdentifier"] == GRP_DOMAIN_ADMINS:
        g["Aces"].append({"RightName": "GenericAll", "PrincipalSID": GRP_HELPDESK,
                           "PrincipalType": "Group", "IsInherited": False})
        break

# --------------------------------------------------------------------------
# Computers
# --------------------------------------------------------------------------
computers = []


def add_computer(rid, hostname, os_name, *, enabled=True, unconstraineddelegation=False,
                  haslaps=True, is_dc=False, aces=None, member_of=None):
    cid = sid(rid)
    computers.append({
        "ObjectIdentifier": cid,
        "Properties": {
            "domain": DOMAIN, "name": f"{hostname.upper()}.{DOMAIN}",
            "distinguishedname": f"CN={hostname},OU=Servers,DC=CORP,DC=EXAMPLE",
            "domainsid": DOMAIN_SID, "enabled": enabled, "operatingsystem": os_name,
            "unconstraineddelegation": unconstraineddelegation, "haslaps": haslaps,
            "highvalue": is_dc, "lastlogontimestamp": days_ago(1), "whencreated": days_ago(800),
        },
        "PrimaryGroupSID": sid(515),
        "AllowedToAct": [], "AllowedToDelegate": [], "HasSIDHistory": [],
        "LocalAdmins": {"Collected": True, "Results": []},
        "Sessions": {"Collected": True, "Results": []},
        "Aces": aces or [],
    })
    if member_of:
        for g in groups:
            if g["ObjectIdentifier"] in member_of:
                g["Members"].append({"ObjectIdentifier": cid, "ObjectType": "Computer"})
    return cid


DC1 = add_computer(2101, "dc01", "Windows Server 2022", is_dc=True, member_of=[sid(516)])
DC2 = add_computer(2102, "dc02", "Windows Server 2022", is_dc=True, member_of=[sid(516)])
APP01 = add_computer(2103, "appsrv01", "Windows Server 2019",
                      unconstraineddelegation=True)  # <- deliberate finding: non-DC w/ unconstrained delegation
FILE01 = add_computer(2104, "filesrv01", "Windows Server 2019", haslaps=False)
SQL01 = add_computer(2105, "sqlsrv01", "Windows Server 2019", haslaps=False)
WKS = [add_computer(2110 + i, f"wks-{i:03d}", "Windows 11 Enterprise", haslaps=(i % 3 != 0))
       for i in range(6)]

GRP_DOMAIN_COMPUTERS = add_group(515, "Domain Computers",
                                  [DC1, DC2, APP01, FILE01, SQL01, *WKS])
GRP_DOMAIN_CONTROLLERS = add_group(516, "Domain Controllers", [DC1, DC2], highvalue=True)

# --------------------------------------------------------------------------
# OUs / Containers / GPOs / Domain
# --------------------------------------------------------------------------
ous = [
    {"ObjectIdentifier": "OU-SERVERS-0001", "Properties": {
        "domain": DOMAIN, "name": f"SERVERS@{DOMAIN}",
        "distinguishedname": "OU=Servers,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "blocksinheritance": False, "description": "", "whencreated": days_ago(900)},
     "ChildObjects": [{"ObjectIdentifier": c, "ObjectType": "Computer"} for c in [APP01, FILE01, SQL01]],
     "Links": [], "Aces": []},
    {"ObjectIdentifier": "OU-WORKSTATIONS-0001", "Properties": {
        "domain": DOMAIN, "name": f"WORKSTATIONS@{DOMAIN}",
        "distinguishedname": "OU=Workstations,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "blocksinheritance": False, "description": "", "whencreated": days_ago(900)},
     "ChildObjects": [{"ObjectIdentifier": c, "ObjectType": "Computer"} for c in WKS],
     "Links": [], "Aces": []},
    {"ObjectIdentifier": "OU-FINANCE-0001", "Properties": {
        "domain": DOMAIN, "name": f"FINANCE@{DOMAIN}",
        "distinguishedname": "OU=Finance,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "blocksinheritance": False, "description": "", "whencreated": days_ago(700)},
     "ChildObjects": [{"ObjectIdentifier": u, "ObjectType": "User"} for u in [F_USER1, F_USER2]],
     "Links": [],
     # Deliberate finding: a non-admin group (IT Staff) has direct WriteDacl on this OU.
     "Aces": [{"RightName": "WriteDacl", "PrincipalSID": GRP_IT, "PrincipalType": "Group", "IsInherited": False}]},
    {"ObjectIdentifier": "OU-ITSTAFF-0001", "Properties": {
        "domain": DOMAIN, "name": f"IT STAFF@{DOMAIN}",
        "distinguishedname": "OU=IT,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "blocksinheritance": False, "description": "", "whencreated": days_ago(700)},
     "ChildObjects": [{"ObjectIdentifier": u, "ObjectType": "User"} for u in [IT_USER1, IT_USER2]],
     "Links": [], "Aces": []},
    {"ObjectIdentifier": "OU-SERVICEACCTS-0001", "Properties": {
        "domain": DOMAIN, "name": f"SERVICE ACCOUNTS@{DOMAIN}",
        "distinguishedname": "OU=Service Accounts,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "blocksinheritance": False, "description": "", "whencreated": days_ago(700)},
     "ChildObjects": [{"ObjectIdentifier": u, "ObjectType": "User"} for u in [SVC_WEB, SVC_SQL, NEVER2]],
     "Links": [], "Aces": []},
]

containers = [
    {"ObjectIdentifier": "CONTAINER-USERS-0001", "Properties": {
        "domain": DOMAIN, "name": f"USERS@{DOMAIN}",
        "distinguishedname": "CN=Users,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "description": "", "whencreated": days_ago(1000)},
     "ChildObjects": [], "Aces": []},
    {"ObjectIdentifier": "CONTAINER-COMPUTERS-0001", "Properties": {
        "domain": DOMAIN, "name": f"COMPUTERS@{DOMAIN}",
        "distinguishedname": "CN=Computers,DC=CORP,DC=EXAMPLE", "domainsid": DOMAIN_SID,
        "highvalue": False, "description": "", "whencreated": days_ago(1000)},
     "ChildObjects": [], "Aces": []},
]

gpos = [
    {"ObjectIdentifier": "GPO-DEFAULT-DOMAIN-0001", "Properties": {
        "domain": DOMAIN, "name": f"DEFAULT DOMAIN POLICY@{DOMAIN}",
        "distinguishedname": "CN={31B2F340-016D-11D2-945F-00C04FB984F9},CN=Policies,CN=System,DC=CORP,DC=EXAMPLE",
        "domainsid": DOMAIN_SID, "highvalue": False, "gpcpath": "\\\\CORP.EXAMPLE\\SYSVOL\\...",
        "description": "", "whencreated": days_ago(1000)},
     "Aces": []},
    {"ObjectIdentifier": "GPO-WORKSTATION-BASELINE-0001", "Properties": {
        "domain": DOMAIN, "name": f"WORKSTATION BASELINE@{DOMAIN}",
        "distinguishedname": "CN={AAAA1111-0000-0000-0000-000000000001},CN=Policies,CN=System,DC=CORP,DC=EXAMPLE",
        "domainsid": DOMAIN_SID, "highvalue": False, "gpcpath": "\\\\CORP.EXAMPLE\\SYSVOL\\...",
        "description": "", "whencreated": days_ago(500)},
     # Deliberate finding: a non-admin group can edit this GPO.
     "Aces": [{"RightName": "GenericWrite", "PrincipalSID": GRP_IT, "PrincipalType": "Group", "IsInherited": False}]},
    {"ObjectIdentifier": "GPO-SERVER-HARDENING-0001", "Properties": {
        "domain": DOMAIN, "name": f"SERVER HARDENING@{DOMAIN}",
        "distinguishedname": "CN={AAAA2222-0000-0000-0000-000000000002},CN=Policies,CN=System,DC=CORP,DC=EXAMPLE",
        "domainsid": DOMAIN_SID, "highvalue": False, "gpcpath": "\\\\CORP.EXAMPLE\\SYSVOL\\...",
        "description": "", "whencreated": days_ago(500)},
     "Aces": []},
]

domains = [
    {"ObjectIdentifier": DOMAIN_SID, "Properties": {
        "name": DOMAIN, "domain": DOMAIN, "domainsid": DOMAIN_SID,
        "distinguishedname": "DC=CORP,DC=EXAMPLE", "description": "", "functionallevel": "2016",
        "highvalue": True, "whencreated": days_ago(1200)},
     "ChildObjects": [{"ObjectIdentifier": o["ObjectIdentifier"], "ObjectType": "OU"} for o in ous] +
                     [{"ObjectIdentifier": c["ObjectIdentifier"], "ObjectType": "Container"} for c in containers],
     "Links": [{"GUID": gpos[0]["ObjectIdentifier"], "IsEnforced": True}],
     "Aces": [{"RightName": "GetChanges", "PrincipalSID": "S-1-5-9", "PrincipalType": "Group", "IsInherited": False},
              {"RightName": "GetChangesAll", "PrincipalSID": sid(512), "PrincipalType": "Group", "IsInherited": False}]},
]


# --------------------------------------------------------------------------
# Write out BloodHound-shaped files
# --------------------------------------------------------------------------
def write_file(name, obj_type, data):
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, name)
    payload = {"data": data, "meta": {"type": obj_type, "count": len(data), "version": 5}}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=1)
    print(f"wrote {path} ({len(data)} objects)")


if __name__ == "__main__":
    write_file("domains.json", "domains", domains)
    write_file("gpos.json", "gpos", gpos)
    write_file("containers.json", "containers", containers)
    write_file("groups.json", "groups", groups)
    write_file("ous.json", "ous", ous)
    write_file("computers.json", "computers", computers)
    write_file("users.json", "users", users)
