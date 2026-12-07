"""The fictional demo: Northwind Traders, a food distributor with its head office in Madrid and warehouses in Valencia
and Zaragoza, reviewing its Exchange Online mail flow on Monday 7 December 2026: 382 mailboxes with their forwarding,
size and quota, the delegated permissions, the inbox rules, 11 transport rules, 7 connectors and the outbound spam
policies. Every company, person, address and figure is made up (the domains end in .example); the problems are placed
on purpose. The output is deterministic: the same files every run."""
from __future__ import annotations

import csv
import json
import random
import unicodedata
from datetime import datetime
from pathlib import Path

REVIEW = datetime(2026, 12, 7, 18, 0)
DOM = "northwindtraders.example"

SETTINGS = {
    "organisation": "Northwind Traders",
    "review": REVIEW.strftime("%Y-%m-%d %H:%M:%S"),
    "internal_domains": [DOM],
    "allowed_forward_domains": ["tailspin-logistics.example"],
    "quota_amber_pct": 85.0,
    "quota_red_pct": 95.0,
    "shared_free_gb": 50.0,
    "stale_rule_days": 180,
    "unused_connector_days": 90,
    "wide_range_bits": 24,
    "score_amber": 95.0,
    "score_red": 90.0,
    "previous_score": 91.3,
    "owners": {"security": "Security team", "messaging": "Messaging team", "desk": "Service desk lead"},
}

FIRST = ["Ana", "Luis", "Carmen", "Javier", "Lucía", "Pablo", "Elena", "Sergio", "Marta", "Diego", "Laura", "Andrés", "Paula", "Raúl", "Sara", "Iván",
         "Clara", "Óscar", "Irene", "Rubén", "Nuria", "Alberto", "Rocío", "Héctor", "Beatriz", "Mario", "Silvia", "Adrián", "Eva", "Jorge", "Alicia", "Víctor",
         "Cristina", "Hugo", "Patricia", "Álvaro", "Noelia", "Gonzalo", "Inés", "Tomás"]
LAST = ["García", "Martín", "López", "Sánchez", "Romero", "Navarro", "Torres", "Domínguez", "Vázquez", "Ramos", "Gil", "Serrano", "Molina", "Morales",
        "Ortega", "Delgado", "Castro", "Ortiz", "Rubio", "Marín", "Sanz", "Iglesias", "Núñez", "Medina", "Garrido", "Cortés", "Castillo", "Lozano", "Guerrero",
        "Cano", "Prieto", "Méndez", "Calvo", "Gallego", "Vidal", "León", "Herrera", "Peña", "Flores", "Cabrera", "Campos", "Vega", "Fuentes", "Carrasco",
        "Diez", "Reyes", "Caballero", "Nieto", "Aguilar", "Pascual"]
# department, people, licence (quota GB)
DEPTS = [("Sales", 66, 100), ("Customer Service", 38, 100), ("Finance", 22, 100), ("Purchasing", 18, 100), ("Operations", 150, 2), ("Marketing", 14, 100),
         ("HR", 10, 100), ("IT", 14, 100), ("Management", 8, 100)]
# address, department, owner key (None: no owner; "left": owned by someone who has left), sign-in enabled, licensed, quota, size
SHARED = [
    ("facturas", "Finance", "fin", False, False, None, 48.9), ("tesoreria", "Finance", "fin", False, True, 100, 31.4), ("proveedores", "Purchasing", "pur", True, False, None, 12.2),
    ("compras", "Purchasing", "pur", False, False, None, 18.7), ("ventas", "Sales", "sal", True, False, None, 22.5), ("pedidos-madrid", "Sales", "sal", False, False, None, 9.8),
    ("pedidos-valencia", "Operations", "ops", False, False, None, 14.1), ("pedidos-zaragoza", "Operations", "ops", True, False, None, 11.6),
    ("logistica", "Operations", "ops", False, False, None, 25.3), ("devoluciones", "Customer Service", "cs", False, False, None, 7.4),
    ("atencion", "Customer Service", "cs", True, False, None, 29.9), ("rrhh", "HR", "hr", False, False, None, 6.2), ("nominas", "HR", "left", False, False, None, 4.8),
    ("seleccion", "HR", "hr", False, False, None, 3.1), ("it", "IT", "it", False, False, None, 2.6), ("alertas-sistemas", "IT", "it", True, False, None, 15.8),
    ("marketing", "Marketing", "mkt", False, False, None, 5.5), ("prensa", "Marketing", None, False, False, None, 1.2), ("calidad", "Operations", None, False, False, None, 3.9),
    ("seguridad-alimentaria", "Operations", "ops", False, False, None, 2.2), ("recepcion", "Management", "man", True, False, None, 1.9),
    ("direccion", "Management", "man", False, False, None, 6.6), ("eventos2019", "Marketing", None, False, False, None, 0.8),
    ("campana-navidad-2023", "Marketing", None, False, False, None, 0.4), ("feria-alimentaria-2024", "Sales", None, False, False, None, 1.1),
    ("licitaciones", "Sales", "left", False, False, None, 3.3), ("transportistas", "Operations", None, False, False, None, 5.0),
    ("clientes-hosteleria", "Sales", "sal", False, False, None, 8.1), ("clientes-retail", "Sales", "sal", False, False, None, 6.9),
    ("auditoria-2022", "Finance", None, False, False, None, 2.0), ("formacion", "HR", None, False, False, None, 0.9), ("mantenimiento", "Operations", "ops", False, False, None, 4.4),
]
ROOMS = [("sala-retiro", True), ("sala-prado", False), ("sala-cibeles", False), ("sala-valencia-1", False), ("sala-valencia-2", False), ("sala-zaragoza", False),
         ("sala-formacion", False), ("sala-consejo", False), ("furgoneta-01", False), ("proyector-portatil", False)]

TRANSPORT = [
    # priority, name, state, mode, SCL, sender domains, sender IPs, copies, comments, changed
    (0, "Disclaimer on external mail", "Enabled", "Enforce", "", "", "", "", "Legal disclaimer, requested by Legal (CHG-1022)", "2024-04-15"),
    (1, "Bank notifications - skip spam", "Enabled", "Enforce", "-1", "bancoejemplo.example", "", "", "", "2021-03-09"),
    (2, "Allow newsletter platform", "Enabled", "Enforce", "-1", "", "203.0.113.0/27", "", "Marketing newsletter tool sending as us, CHG-2214", "2025-05-20"),
    (3, "Copy to old archive", "Enabled", "Enforce", "", "", "", "journal@archiver-legacy.example", "Archive vendor, contract ended in 2024", "2020-10-02"),
    (4, "Block executable attachments", "Enabled", "Enforce", "", "", "", "", "Security baseline, CHG-1876", "2025-01-13"),
    (5, "Tag external senders", "Enabled", "Enforce", "", "", "", "", "Security baseline, CHG-1876", "2025-01-13"),
    (6, "Encrypt mail to HR", "Enabled", "Enforce", "", "", "", "", "", "2023-02-27"),
    (7, "CEO name used by an external sender", "Enabled", "Enforce", "", "", "", "", "", "2023-09-18"),
    (8, "Test - IBAN in outgoing mail", "Enabled", "AuditAndNotify", "", "", "", "", "DLP test for Finance", "2025-06-03"),
    (9, "Old disclaimer 2022", "Disabled", "Enforce", "", "", "", "", "Replaced by rule 0", "2022-11-21"),
    (10, "Temporary block of .zip (incident)", "Disabled", "Enforce", "", "", "", "", "Incident INC-30412", "2025-02-11"),
]
CONNECTORS = [
    # name, direction, type, enabled, sender domains, sender IPs, require TLS, restrict to IPs, restrict to cert, TLS settings, smart hosts, recipient domains, last used, comment
    ("Scanners and ERP relay", "Inbound", "OnPremises", "True", "", "10.20.0.0/16", "False", "False", "False", "", "", "", "2026-12-07", "Multifunction printers and the ERP"),
    ("Fabrikam Freight (EDI notices)", "Inbound", "Partner", "True", "*", "", "False", "False", "False", "", "", "", "2026-12-04", "Set up for the EDI pilot"),
    ("Contoso Bank", "Inbound", "Partner", "True", "contosobank.example", "198.51.100.10;198.51.100.11", "True", "True", "False", "", "", "", "2026-12-07", "Bank statements"),
    ("Old SMTP relay (2019)", "Inbound", "OnPremises", "True", "", "192.168.10.25/32", "False", "False", "False", "", "", "", "2026-03-02", ""),
    ("To Tailspin Logistics", "Outbound", "Partner", "True", "", "", "", "", "", "", "mx.tailspin-logistics.example", "tailspin-logistics.example", "2026-12-07", "Delivery notes"),
    ("To Contoso Bank", "Outbound", "Partner", "True", "", "", "", "", "", "DomainValidation", "mail.contosobank.example", "contosobank.example", "2026-12-05", "Payment files"),
    ("Mail filtering trial", "Outbound", "Partner", "False", "", "", "", "", "", "CertificateValidation", "outbound.filter-trial.example", "*", "2025-09-30", "Trial ended"),
]


def _ascii(s: str) -> str:
    return unicodedata.normalize("NFKD", s).encode("ascii", "ignore").decode().lower()


def _csv(path: Path, header: list[str], rows: list[list]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(header)
        w.writerows(rows)


def build():
    rnd = random.Random(74)
    used, people = set(), []
    for dept, n, quota in DEPTS:
        for _ in range(n):
            while True:
                f, l = rnd.choice(FIRST), rnd.choice(LAST)
                addr = f"{_ascii(f)}.{_ascii(l)}@{DOM}"
                if addr not in used:
                    used.add(addr)
                    break
            size = round(rnd.uniform(0.3, 1.5), 2) if quota == 2 else round(rnd.uniform(1.0, 58.0), 1)
            people.append({"addr": addr, "name": f"{f} {l}", "dept": dept, "enabled": True, "quota": quota, "size": size, "fwd": "", "keep": False})
    by = {d: [p for p in people if p["dept"] == d] for d, _, _ in DEPTS}

    def pick(dept, i):
        return by[dept][i]

    # leavers: accounts disabled, mailboxes kept for 30 days
    leavers = [pick("Sales", 3), pick("Sales", 11), pick("Finance", 4), pick("HR", 2), pick("Purchasing", 5), pick("Operations", 20), pick("Operations", 41),
               pick("Customer Service", 7), pick("IT", 6), pick("Marketing", 3), pick("Sales", 25), pick("Operations", 77)]
    for p in leavers:
        p["enabled"] = False
    # forwarding on the mailbox
    a, b, c, dd = pick("Sales", 3), pick("Sales", 18), pick("Purchasing", 2), pick("Operations", 0)
    a["fwd"], a["keep"] = f"{a['addr'].split('@')[0]}.ventas@gmail.com", False
    b["fwd"], b["keep"] = f"{b['addr'].split('@')[0]}@hotmail.es", True
    c["fwd"], c["keep"] = "compras@tailspin-logistics.example", True        # an approved partner: no finding
    dd["fwd"], dd["keep"] = "jefe.almacen@contoso-consulting.example", True
    # quotas: warehouse F3 mailboxes (2 GB) and the CEO
    for i, sz in zip(range(100, 112), (1.99, 1.95, 1.92, 1.88, 1.85, 1.81, 1.79, 1.77, 1.75, 1.74, 1.72, 1.71)):
        pick("Operations", i)["size"] = sz
    pick("Management", 0)["size"] = 93.1

    owners = {"fin": pick("Finance", 0), "pur": pick("Purchasing", 0), "sal": pick("Sales", 0), "ops": pick("Operations", 1), "cs": pick("Customer Service", 0),
              "hr": pick("HR", 0), "it": pick("IT", 0), "mkt": pick("Marketing", 0), "man": pick("Management", 1), "left": None}
    mrows = []
    for p in people:
        mrows.append([p["addr"], p["name"], "UserMailbox", p["dept"], str(p["enabled"]), "True", p["fwd"], str(p["keep"]), p["size"], p["quota"], ""])
    shared_dept = {}
    left_owner = {"nominas": pick("HR", 2), "licitaciones": pick("Sales", 25)}
    for name, dept, ok, signin, lic, quota, size in SHARED:
        owner = left_owner[name]["addr"] if ok == "left" else owners[ok]["addr"] if ok else ""
        mrows.append([f"{name}@{DOM}", name.replace("-", " ").title(), "SharedMailbox", dept, str(signin), str(lic), "", "False", size, quota or "", owner])
        shared_dept[name] = dept
    for name, signin in ROOMS:
        mrows.append([f"{name}@{DOM}", name.replace("-", " ").title(), "EquipmentMailbox" if name[0] in "fp" else "RoomMailbox", "Facilities", str(signin), "False", "",
                      "False", round(rnd.uniform(0.1, 0.6), 2), "", owners["man"]["addr"]])

    # delegated permissions: people from the department of each shared mailbox
    prows = []
    for name, dept, *_ in SHARED:
        staff = [p for p in by[dept] if p["enabled"]]
        for p in rnd.sample(staff, min(len(staff), rnd.randint(2, 5))):
            prows.append([f"{name}@{DOM}", p["addr"], "FullAccess"])
        if name in ("facturas", "tesoreria", "ventas", "atencion", "compras", "rrhh"):
            prows.append([f"{name}@{DOM}", staff[0]["addr"], "SendAs"])
    gone = [("facturas", pick("Finance", 4), "FullAccess"), ("tesoreria", pick("Finance", 4), "FullAccess"), ("tesoreria", pick("Finance", 4), "SendAs"),
            ("nominas", pick("HR", 2), "FullAccess"), ("nominas", pick("HR", 2), "SendAs"), ("rrhh", pick("HR", 2), "FullAccess"),
            ("compras", pick("Purchasing", 5), "FullAccess"), ("proveedores", pick("Purchasing", 5), "FullAccess"), ("proveedores", pick("Purchasing", 5), "SendAs"),
            ("ventas", pick("Sales", 11), "FullAccess"), ("clientes-retail", pick("Sales", 11), "FullAccess"), ("licitaciones", pick("Sales", 25), "FullAccess"),
            ("atencion", pick("Customer Service", 7), "FullAccess"), ("devoluciones", pick("Customer Service", 7), "FullAccess"),
            ("alertas-sistemas", pick("IT", 6), "FullAccess"), ("it", pick("IT", 6), "FullAccess")]
    prows += [[f"{m}@{DOM}", p["addr"], r] for m, p, r in gone]
    prows.sort()

    # inbox rules
    irows = []
    folders = ["Newsletters", "Proveedores", "Pedidos", "Clientes", "Informes", "Facturas", "Transportistas", "Notificaciones ERP"]
    for p in rnd.sample([p for p in people if p["enabled"]], 70):
        irows.append([p["addr"], rnd.choice(["Newsletters", "Mover pedidos", "Informes diarios", "ERP", "Proveedores", "Clientes"]), "True", "", "", "", "False",
                      rnd.choice(folders), ""])
    for p in rnd.sample([p for p in people if p["enabled"] and p["dept"] in ("Sales", "Customer Service")], 6):
        colleague = rnd.choice([q for q in by[p["dept"]] if q is not p and q["enabled"]])
        irows.append([p["addr"], "Vacaciones - reenviar", "True", colleague["addr"], "", "", "False", "", ""])
    lucia, javier = pick("Finance", 9), pick("Finance", 14)
    irows.append([lucia["addr"], ".", "True", "proveedores.northwind@outlook.com", "", "", "False", "RSS Feeds", "invoice;factura;pago;IBAN"])
    irows.append([javier["addr"], "x", "True", "", "", "", "True", "", "transferencia;banco;cambio de cuenta"])
    s1, s2, cs1 = pick("Sales", 30), pick("Sales", 44), pick("Customer Service", 15)
    irows.append([s1["addr"], "Todo a casa", "True", f"{s1['addr'].split('@')[0].replace('.', '')}@gmail.com", "", "", "False", "", ""])
    irows.append([s2["addr"], "Copia pedidos", "True", "", f"{s2['addr'].split('@')[0]}.pedidos@gmail.com", "", "False", "", "pedido;order"])
    irows.append([cs1["addr"], "Reclamaciones a transporte", "True", "incidencias@fabrikam-freight.example", "", "", "False", "", "reclamación;rotura"])
    irows.append([pick("Marketing", 6)["addr"], "Antigua agencia", "False", "cuentas@agencia-antigua.example", "", "", "False", "", ""])   # disabled: no finding
    irows.sort()

    trows = [list(t) for t in TRANSPORT]
    crows = [list(c) for c in CONNECTORS]
    pol = [["Default", "Automatic", ""], ["Sales - external forwarding", "On", "the Sales team group"]]
    return mrows, prows, irows, trows, crows, pol


def write(folder: Path) -> Path:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    mrows, prows, irows, trows, crows, pol = build()
    _csv(folder / "mailboxes.csv", ["Mailbox", "DisplayName", "RecipientTypeDetails", "Department", "AccountEnabled", "Licensed", "ForwardingSmtpAddress",
                                    "DeliverToMailboxAndForward", "SizeGB", "QuotaGB", "Owner"], mrows)
    _csv(folder / "permissions.csv", ["Mailbox", "User", "AccessRights"], prows)
    _csv(folder / "inbox_rules.csv", ["Mailbox", "Name", "Enabled", "ForwardTo", "RedirectTo", "ForwardAsAttachmentTo", "DeleteMessage", "MoveToFolder",
                                      "SubjectOrBodyContainsWords"], irows)
    _csv(folder / "transport_rules.csv", ["Priority", "Name", "State", "Mode", "SetSCL", "SenderDomainIs", "SenderIpRanges", "BlindCopyTo", "Comments", "WhenChanged"], trows)
    _csv(folder / "connectors.csv", ["Name", "Direction", "ConnectorType", "Enabled", "SenderDomains", "SenderIPAddresses", "RequireTls",
                                     "RestrictDomainsToIPAddresses", "RestrictDomainsToCertificate", "TlsSettings", "SmartHosts", "RecipientDomains", "LastUsed", "Comment"], crows)
    _csv(folder / "policies.csv", ["Name", "AutoForwardingMode", "AppliesTo"], pol)
    (folder / "settings.json").write_text(json.dumps(SETTINGS, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return folder
