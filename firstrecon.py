#!/usr/bin/env python3
"""
FirstRecon - reconocimiento inicial automatizado con Nmap.

Lanza un escaneo en dos fases sobre un objetivo:
  1. Rápido a todos los puertos TCP para ver cuáles están abiertos.
  2. Detallado (-sC -sV) solo sobre esos puertos.

Después busca exploits públicos para cada servicio y versión con searchsploit
(Exploit-DB), opcionalmente consulta los CVE en NVD, saca pistas de los
resultados, prepara una checklist de enumeración por servicio, muestra un
resumen en la terminal y genera un informe en Markdown.

FirstRecon solo reconoce y sugiere: no lanza exploits ni ataques por sí misma.

Los exploits encontrados son INDICIOS basados en la versión detectada: hay que
verificarlos siempre a mano (puede haber parches o configuraciones distintas).

Uso exclusivo en sistemas propios, laboratorios (HTB, THM...) o con
autorización expresa del propietario.
"""

import argparse
import json
import ipaddress
import time
import urllib.error
import urllib.parse
import urllib.request
import os
import re
import shutil
import subprocess
import sys
import textwrap
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

__version__ = "0.3.3"

try:
    from rich.console import Console
    from rich.table import Table
    from rich import box
    from rich.markup import escape

    console = Console()
    HAS_RICH = True
except ImportError:  # funciona también sin rich, con salida en texto plano
    console = None
    HAS_RICH = False


# --------------------------------------------------------------------------- #
# Modelo de datos
# --------------------------------------------------------------------------- #
@dataclass
class Port:
    number: int
    protocol: str
    state: str
    service: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    scripts: dict = field(default_factory=dict)
    exploits: list = field(default_factory=list)
    exploit_query: str = ""
    exploit_note: str = ""
    exploit_discarded: int = 0
    cpes: list = field(default_factory=list)
    checklist: list = field(default_factory=list)   # pasos de enumeración sugeridos
    cves: list = field(default_factory=list)
    cve_note: str = ""
    cve_discarded: int = 0

    @property
    def is_web(self) -> bool:
        return "http" in self.service

    @property
    def url(self) -> str:
        scheme = "https" if self.tunnel == "ssl" or self.service == "https" else "http"
        default = 443 if scheme == "https" else 80
        return f"{scheme}://{{host}}" + ("" if self.number == default else f":{self.number}")

    @property
    def relevant_exploits(self) -> list:
        return [e for e in self.exploits if e.relevance in ("alta", "media")]

    @property
    def service_label(self) -> str:
        name = self.service or "desconocido"
        return f"ssl/{name}" if self.tunnel == "ssl" else name

    @property
    def version_label(self) -> str:
        parts = [self.product, self.version]
        label = " ".join(p for p in parts if p)
        if self.extrainfo:
            label = f"{label} ({self.extrainfo})" if label else self.extrainfo
        return label or "-"


@dataclass
class ScanResult:
    target: str
    hostnames: list = field(default_factory=list)
    ports: list = field(default_factory=list)
    nmap_command: str = ""
    hints: list = field(default_factory=list)       # (prioridad, texto)
    domains: list = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Utilidades de salida
# --------------------------------------------------------------------------- #
def info(msg: str) -> None:
    if HAS_RICH:
        console.print(f"[bold cyan][*][/] {msg}")
    else:
        print(f"[*] {msg}")


def ok(msg: str) -> None:
    if HAS_RICH:
        console.print(f"[bold green][+][/] {msg}")
    else:
        print(f"[+] {msg}")


def warn(msg: str) -> None:
    if HAS_RICH:
        console.print(f"[bold yellow][!][/] {msg}")
    else:
        print(f"[!] {msg}")


def fail(msg: str) -> None:
    if HAS_RICH:
        console.print(f"[bold red][-][/] {msg}")
    else:
        print(f"[-] {msg}", file=sys.stderr)
    sys.exit(1)


# --------------------------------------------------------------------------- #
# Validación
# --------------------------------------------------------------------------- #
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


def validate_target(target: str) -> str:
    """Acepta una IP (v4/v6) o un nombre de host. Rechaza cualquier otra cosa."""
    target = target.strip()
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    if HOSTNAME_RE.match(target):
        return target
    fail(f"Objetivo no válido: '{target}'. Usa una IP o un nombre de host.")
    return ""  # no se alcanza


# --------------------------------------------------------------------------- #
# Ejecución de Nmap
# --------------------------------------------------------------------------- #
def run_nmap(args: list, xml_out: Path) -> None:
    cmd = ["nmap", *args, "-oX", str(xml_out)]
    info("Ejecutando: " + " ".join(cmd))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError:
        fail("No se encontró nmap. Instálalo con: sudo apt install nmap")
    if proc.returncode != 0:
        fail(f"Nmap terminó con error:\n{proc.stderr.strip()}")


def phase_one(target: str, min_rate: int, workdir: Path) -> list:
    """Escaneo rápido de los 65535 puertos TCP. Devuelve los puertos abiertos."""
    xml_out = workdir / "fase1_puertos.xml"
    run_nmap(["-p-", "--open", "-n", "-Pn", "-T4", f"--min-rate={min_rate}", target], xml_out)
    result = parse_nmap_xml(xml_out, target)
    return sorted(p.number for p in result.ports if p.state == "open")


def phase_two(target: str, ports: list, workdir: Path) -> Path:
    """Escaneo detallado (scripts por defecto + versiones) de los puertos abiertos."""
    xml_out = workdir / "fase2_servicios.xml"
    port_list = ",".join(str(p) for p in ports)
    run_nmap(["-sC", "-sV", "-n", "-Pn", "-p", port_list, target], xml_out)
    return xml_out


# --------------------------------------------------------------------------- #
# Parseo del XML de Nmap
# --------------------------------------------------------------------------- #
def parse_nmap_xml(path: Path, target: str = "") -> ScanResult:
    try:
        root = ET.parse(path).getroot()
    except (ET.ParseError, FileNotFoundError) as exc:
        fail(f"No se pudo leer el XML de Nmap ({path}): {exc}")

    result = ScanResult(target=target, nmap_command=root.get("args", ""))
    host = root.find("host")
    if host is None:
        return result

    if not result.target:
        addr = host.find("address")
        result.target = addr.get("addr", "") if addr is not None else ""

    for hn in host.findall("hostnames/hostname"):
        name = hn.get("name")
        if name and name not in result.hostnames:
            result.hostnames.append(name)

    for p in host.findall("ports/port"):
        state_el = p.find("state")
        svc = p.find("service")
        port = Port(
            number=int(p.get("portid")),
            protocol=p.get("protocol", "tcp"),
            state=state_el.get("state", "") if state_el is not None else "",
        )
        if svc is not None:
            port.service = svc.get("name", "")
            port.product = svc.get("product", "")
            port.version = svc.get("version", "")
            port.extrainfo = svc.get("extrainfo", "")
            port.tunnel = svc.get("tunnel", "")
            port.cpes = [c.text.strip() for c in svc.findall("cpe") if c.text]
        for script in p.findall("script"):
            raw = (script.get("output") or "").strip("\n")
            port.scripts[script.get("id", "")] = textwrap.dedent(raw).rstrip()
        result.ports.append(port)

    result.ports.sort(key=lambda x: x.number)
    return result


@dataclass
class Exploit:
    edb_id: str
    title: str
    kind: str = ""
    platform: str = ""
    path: str = ""
    relevance: str = ""   # alta | media | baja

    @property
    def url(self) -> str:
        return f"https://www.exploit-db.com/exploits/{self.edb_id}"


# --------------------------------------------------------------------------- #
# Búsqueda de exploits con searchsploit
# --------------------------------------------------------------------------- #
# Nmap y Exploit-DB no siempre llaman igual a los productos.
PRODUCT_ALIASES = {
    "apache httpd": "Apache",
    "apache tomcat": "Apache Tomcat",
    "apache tomcat/coyote jsp engine": "Apache Tomcat",
    "samba smbd": "Samba",
    "microsoft iis httpd": "Microsoft IIS",
    "openssh": "OpenSSH",
    "proftpd": "ProFTPD",
    "vsftpd": "vsftpd",
    "nginx": "nginx",
    "mysql": "MySQL",
    "postfix smtpd": "Postfix",
    "exim smtpd": "Exim",
    "dovecot imapd": "Dovecot",
    "dovecot pop3d": "Dovecot",
    "isc bind": "BIND",
    "unrealircd": "UnrealIRCd",
    "distccd": "distcc",
    "webmin httpd": "Webmin",
    "miniserv": "Webmin",
    "jetty": "Jetty",
    "werkzeug httpd": "Werkzeug",
    "node.js express framework": "Express",
}

# Productos genéricos que solo dan ruido en Exploit-DB
SKIP_PRODUCTS = {"microsoft windows rpc", "microsoft windows netbios-ssn",
                 "microsoft windows rpc over http", "tcpwrapped"}

TYPE_PRIORITY = {"remote": 0, "webapps": 1, "local": 2, "dos": 3}


def normalize_product(product: str) -> str:
    key = product.strip().lower()
    if key in PRODUCT_ALIASES:
        return PRODUCT_ALIASES[key]
    # quita palabras de demonio que Exploit-DB no suele usar en los títulos
    words = [w for w in product.split() if w.lower() not in {"httpd", "smbd", "ftpd", "sshd", "daemon", "server"}]
    return " ".join(words).strip()


def clean_version(version: str) -> tuple:
    """Devuelve (versión completa, mayor.menor) o ('', '') si no es precisa.

    '7.2p2 Ubuntu 4ubuntu2.8' -> ('7.2p2', '7.2')
    '2.4.18'                  -> ('2.4.18', '2.4')
    '3.X - 4.X'               -> ('', '')   demasiado imprecisa
    """
    match = re.match(r"^(\d+\.\d+(?:\.\d+)*[a-z]?\d*)", version.strip())
    if not match:
        return "", ""
    full = match.group(1)
    short = re.match(r"^\d+\.\d+", full).group(0)
    return full, short


RELEVANCE_ORDER = {"alta": 0, "media": 1, "baja": 2}


def version_tuple(text: str) -> tuple:
    """'7.2p2' -> (7, 2, 2, 0); '2.4.18' -> (2, 4, 18, 0)."""
    nums = [int(n) for n in re.findall(r"\d+", text)[:4]]
    return tuple(nums + [0] * (4 - len(nums)))


def version_prefix(text: str) -> tuple:
    """Números de una versión sin rellenar: '2.4.x' -> (2, 4)."""
    return tuple(int(n) for n in re.findall(r"\d+", text.split("x")[0])[:4])


def check_constraint(alt: str, mine: tuple):
    """Comprueba una condición de versión del título de Exploit-DB.

    Devuelve True (aplica), False (no aplica) o None (no se entiende).
    Formatos: '2.3 < 7.7', '< 7.4', '7.2p2', '2.4.x'.
    """
    alt = alt.strip()
    m = re.match(r"^(?:(\d[\w.]*)\s*)?<\s*(\d[\w.]*)", alt)
    if m:
        lower, upper = m.group(1), m.group(2)
        if lower and mine < version_tuple(lower):
            return False
        return mine < version_tuple(upper)
    m = re.match(r"^(\d[\w.]*)", alt)
    if m:
        prefix = version_prefix(m.group(1))
        return bool(prefix) and mine[:len(prefix)] == prefix
    return None


def title_prefixes(product: str, nmap_product: str) -> list:
    """Formas en que Exploit-DB puede nombrar al producto al principio del título."""
    options = {product, nmap_product, f"{product} HTTP Server", f"{product} httpd"}
    return sorted((o.lower() for o in options if o), key=len, reverse=True)


def classify_exploit(exp: "Exploit", product: str, nmap_product: str, version: str) -> str:
    """alta: el rango de versiones del título incluye la nuestra.
    media: el título es del producto pero no se puede comprobar la versión.
    baja: el título habla de otro componente (p. ej. 'Apache + PHP', 'Apache mod_ssl').
    fuera: el rango de versiones del título NO incluye la nuestra (se descarta).
    """
    head = exp.title.split(" - ")[0].strip().lower()
    rest = None
    for prefix in title_prefixes(product, nmap_product):
        if head.startswith(prefix + " ") or head == prefix:
            rest = head[len(prefix):].strip()
            break
    if rest is None or not rest or not (rest[0].isdigit() or rest[0] == "<"):
        return "baja"
    mine = version_tuple(version)
    verdicts = [check_constraint(alt, mine) for alt in rest.split("/")]
    if any(v is True for v in verdicts):
        return "alta"
    if all(v is False for v in verdicts):
        return "fuera"
    return "media"


def run_searchsploit(terms: list) -> list:
    try:
        proc = subprocess.run(["searchsploit", "-j", *terms], capture_output=True, text=True, timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return []
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return []
    found = []
    for item in data.get("RESULTS_EXPLOIT", []):
        edb_id = str(item.get("EDB-ID", "")).strip()
        if not edb_id:
            continue
        found.append(Exploit(
            edb_id=edb_id,
            title=item.get("Title", "").strip(),
            kind=item.get("Type", "").strip().lower(),
            platform=item.get("Platform", "").strip(),
            path=item.get("Path", "").strip(),
        ))
    return found


def find_exploits(port: Port) -> None:
    """Rellena port.exploits con los resultados de searchsploit."""
    if not port.product:
        port.exploit_note = "Nmap no identificó el producto."
        return
    if port.product.strip().lower() in SKIP_PRODUCTS:
        port.exploit_note = "Producto genérico: no se busca."
        return
    full, short = clean_version(port.version)
    if not full:
        port.exploit_note = "Versión imprecisa o desconocida: revisa a mano."
        return

    product = normalize_product(port.product)
    queries = [f"{product} {full}"]
    if short != full:
        queries.append(f"{product} {short}")

    # Primero la versión exacta; solo si no hay nada, se prueba con mayor.menor
    # (más amplia y con más falsos positivos).
    results, used = [], queries[0]
    for query in queries:
        used = query
        seen = set()
        results = []
        for exp in run_searchsploit(query.split()):
            if exp.edb_id not in seen:
                seen.add(exp.edb_id)
                results.append(exp)
        if results:
            break
    kept = []
    for exp in results:
        exp.relevance = classify_exploit(exp, product, port.product, full)
        if exp.relevance != "fuera":
            kept.append(exp)
    kept.sort(key=lambda e: (RELEVANCE_ORDER.get(e.relevance, 9), TYPE_PRIORITY.get(e.kind, 9), e.title.lower()))
    port.exploits = kept
    port.exploit_query = used
    port.exploit_discarded = len(results) - len(kept)


def search_all_exploits(result: "ScanResult") -> None:
    if shutil.which("searchsploit") is None:
        warn("No se encontró searchsploit: se omite la búsqueda de exploits. "
             "Instálalo con: sudo apt install exploitdb")
        return
    info("Buscando exploits públicos con searchsploit")
    for port in result.ports:
        if port.state == "open":
            find_exploits(port)
    relevant = sum(len(p.relevant_exploits) for p in result.ports)
    with_hits = sum(1 for p in result.ports if p.relevant_exploits)
    low = sum(len(p.exploits) - len(p.relevant_exploits) for p in result.ports)
    discarded = sum(p.exploit_discarded for p in result.ports)
    if relevant:
        warn(f"{relevant} posibles exploits en {with_hits} servicio(s). Son indicios: verifícalos a mano.")
    else:
        ok("No se encontraron exploits públicos que encajen con las versiones detectadas.")
    if low or discarded:
        info(f"Filtrados: {discarded} fuera de rango de versión y {low} de otros componentes "
             "(estos últimos, en el informe).")


# --------------------------------------------------------------------------- #
# Análisis: pistas en los resultados y checklist de enumeración
# --------------------------------------------------------------------------- #
# Puertos en los que se espera encontrar cada servicio
STANDARD_PORTS = {
    "ftp": {21}, "ssh": {22}, "telnet": {23}, "smtp": {25, 465, 587}, "domain": {53},
    "http": {80, 8000, 8008, 8080, 8888}, "https": {443, 8443}, "kerberos-sec": {88},
    "pop3": {110, 995}, "msrpc": {135}, "netbios-ssn": {139, 445}, "imap": {143, 993},
    "ldap": {389, 636, 3268, 3269}, "microsoft-ds": {445}, "ms-sql-s": {1433},
    "mysql": {3306}, "ms-wbt-server": {3389}, "postgresql": {5432}, "vnc": {5900},
    "redis": {6379}, "nfs": {2049}, "rpcbind": {111}, "snmp": {161},
}

CMS_SIGNATURES = {
    "wordpress": ("WordPress", "wpscan --url {url} --enumerate p,t,u"),
    "joomla": ("Joomla", "joomscan -u {url}"),
    "drupal": ("Drupal", "droopescan scan drupal -u {url}"),
    "moodle": ("Moodle", "revisa /admin/environment.php y la versión en /lib/upgrade.txt"),
}

DOMAIN_RE = re.compile(r"\b((?:[a-z0-9-]+\.)+(?:htb|thm|local|lab|com|net|org|es|io|corp|internal))\b", re.I)
REDIRECT_RE = re.compile(r"redirect to (https?://[^\s/]+)", re.I)


def add_hint(result: ScanResult, priority: int, text: str) -> None:
    if (priority, text) not in result.hints:
        result.hints.append((priority, text))


def find_domains(result: ScanResult) -> None:
    """Busca nombres de dominio en redirecciones, certificados y scripts de SMB/LDAP/RDP."""
    found = []
    for p in result.ports:
        for script_id, output in p.scripts.items():
            candidates = []
            if script_id == "http-title":
                candidates += [urllib.parse.urlparse(u).hostname or "" for u in REDIRECT_RE.findall(output)]
            if script_id in ("ssl-cert", "smb-os-discovery", "rdp-ntlm-info", "ldap-rootdse"):
                candidates += DOMAIN_RE.findall(output)
            for name in candidates:
                name = name.lower().strip(".")
                if name and name not in found and not re.match(r"^\d+(\.\d+)+$", name) and name != "localhost":
                    found.append(name)
    result.domains = found
    if found:
        names = " ".join(found)
        add_hint(result, 0, f"Dominio(s) detectado(s): {names}. Añádelos a /etc/hosts: "
                            f"echo \"{result.target} {names}\" | sudo tee -a /etc/hosts")


def analyze(result: ScanResult) -> None:
    """Saca pistas de los resultados de Nmap y prepara la checklist de cada servicio."""
    find_domains(result)
    host = result.domains[0] if result.domains else result.target

    for p in result.ports:
        if p.state != "open":
            continue
        out = {k: v.lower() for k, v in p.scripts.items()}
        svc = p.service

        # Servicio en un puerto poco habitual
        expected = STANDARD_PORTS.get(svc)
        if expected and p.number not in expected and not (p.tunnel == "ssl" and p.number in STANDARD_PORTS["https"]):
            add_hint(result, 1, f"{svc.upper()} en el puerto {p.number}, que no es el habitual "
                                f"({', '.join(map(str, sorted(expected)))}).")

        # Hallazgos de los scripts por defecto
        if "anonymous ftp login allowed" in out.get("ftp-anon", ""):
            add_hint(result, 0, f"FTP anónimo permitido en el puerto {p.number}.")
        risky = re.search(r"potentially risky methods:\s*(.+)", out.get("http-methods", ""))
        if risky:
            add_hint(result, 0, f"Métodos HTTP potencialmente peligrosos en {p.number}: {risky.group(1).upper().strip()}.")
        if out.get("http-git"):
            add_hint(result, 0, f"Repositorio .git expuesto en el puerto {p.number}.")
        if out.get("http-robots.txt"):
            add_hint(result, 1, f"robots.txt con entradas ocultas en el puerto {p.number}: revísalo.")
        if "message signing enabled but not required" in out.get("smb2-security-mode", "") \
                or "message_signing: disabled" in out.get("smb-security-mode", ""):
            add_hint(result, 2, "Firma SMB no obligatoria.")
        if "account_used: guest" in out.get("smb-security-mode", ""):
            add_hint(result, 0, "SMB acepta la cuenta de invitado (guest).")

        # Gestores de contenido
        web_text = " ".join(out.get(k, "") for k in ("http-generator", "http-title"))
        cms_found = []
        for key, (name, command) in CMS_SIGNATURES.items():
            if key in web_text:
                cms_found.append((name, command))
                add_hint(result, 0, f"{name} detectado en el puerto {p.number}.")

        # Checklist de enumeración por servicio
        ip, port = result.target, p.number
        url = p.url.format(host=host)
        steps = []
        if p.is_web:
            steps += [
                f"Abrir {url} en el navegador y revisar el código fuente",
                f"Identificar tecnologías: `whatweb {url}`",
                f"Revisar `{url}/robots.txt` y `{url}/sitemap.xml`",
                f"Buscar directorios: `gobuster dir -u {url} -w /usr/share/wordlists/dirb/common.txt`",
            ]
            if result.domains:
                steps.append(f"Buscar subdominios (virtual hosts): `gobuster vhost -u {url} "
                             f"-w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt --append-domain`")
            if p.tunnel == "ssl" or svc == "https":
                steps.append(f"Revisar el certificado (nombres y dominios): `openssl s_client -connect {ip}:{port} </dev/null`")
            for name, command in cms_found:
                steps.append(f"Enumerar {name}: `{command.format(url=url)}`")
        elif svc == "ftp":
            steps += [f"Comprobar acceso anónimo: `ftp {ip} {port}` (usuario `anonymous`)",
                      "Si hay acceso, listar y descargar lo que haya: `ls -la`, `get`"]
        elif svc == "ssh":
            steps += ["Anotar la versión: si es antigua, revisar la enumeración de usuarios",
                      "Guardar para más tarde: probar las credenciales que encuentres en otros servicios"]
        elif svc in ("netbios-ssn", "microsoft-ds"):
            steps += [f"Listar recursos compartidos sin credenciales: `smbclient -L //{ip} -N`",
                      f"Enumeración general: `enum4linux -a {ip}`",
                      f"Ver permisos de cada recurso: `smbmap -H {ip}`"]
        elif svc in ("ldap",):
            steps += [f"Contextos de nombres: `ldapsearch -x -H ldap://{ip} -s base namingcontexts`"]
        elif svc == "domain":
            steps.append(f"Intentar transferencia de zona: `dig axfr @{ip} {result.domains[0] if result.domains else '<dominio>'}`")
        elif svc == "smtp":
            steps.append(f"Ver banner y comandos admitidos: `nc -nv {ip} {port}` y después `EHLO test`")
        elif svc == "mysql":
            steps.append(f"Comprobar acceso sin contraseña: `mysql -h {ip} -P {port} -u root`")
        elif svc == "postgresql":
            steps.append(f"Comprobar acceso: `psql -h {ip} -p {port} -U postgres`")
        elif svc == "redis":
            steps.append(f"Comprobar acceso sin autenticación: `redis-cli -h {ip} -p {port} info`")
        elif svc in ("nfs", "rpcbind"):
            steps.append(f"Ver exportaciones NFS: `showmount -e {ip}`")
        elif svc == "snmp":
            steps.append(f"Consultar con la comunidad pública: `snmpwalk -v2c -c public {ip}`")
        elif svc in ("ms-wbt-server", "vnc", "winrm", "wsman"):
            steps.append("Guardar para más tarde: acceso remoto si consigues credenciales")
        else:
            steps.append(f"Identificar el servicio a mano: `nc -nv {ip} {port}`")
        if p.relevant_exploits:
            steps.append(f"Revisar los {len(p.relevant_exploits)} posibles exploits y comprobar si aplican "
                         f"(`searchsploit -x <EDB-ID>` para leer cada uno)")
        p.checklist = steps

    result.hints.sort(key=lambda h: h[0])


# --------------------------------------------------------------------------- #
# CVE y gravedad desde la API pública de NVD (opcional, --cve)
# --------------------------------------------------------------------------- #
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "": 4}
SEVERITY_ES = {"CRITICAL": "crítica", "HIGH": "alta", "MEDIUM": "media", "LOW": "baja", "": "-"}


@dataclass
class CVE:
    cve_id: str
    score: float
    severity: str
    description: str

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.cve_id}"


def nmap_cpe_to_23(cpe: str, version: str) -> str:
    """'cpe:/a:openbsd:openssh:7.2p2' -> 'cpe:2.3:a:openbsd:openssh:7.2p2'.
    Si Nmap no incluye la versión, se añade la detectada."""
    if not cpe.startswith("cpe:/"):
        return ""
    parts = cpe[5:].split(":")
    if len(parts) < 3 or parts[0] != "a":
        return ""
    vendor, product = parts[1], parts[2]
    ver = parts[3] if len(parts) > 3 and parts[3] else version
    if not ver:
        return ""
    # NVD separa los parches de OpenSSH y similares (7.2p2 -> 7.2 + update p2).
    # Se consulta solo con la versión base, para que entren los CVE definidos por
    # rango ("antes de 7.3"), y después se filtra en local con la versión completa.
    m = re.match(r"^(\d+(?:\.\d+)+)(p\d+)$", ver)
    base = m.group(1) if m else ver
    return f"cpe:2.3:a:{vendor}:{product}:{base}"


def cve_applies(cve: dict, vendor: str, product: str, mine: tuple) -> bool:
    """Comprueba en la configuración del CVE si nuestra versión está afectada.

    Solo cuenta las entradas del mismo fabricante y producto que indiquen una
    versión concreta o un rango. Las genéricas ("cualquier versión" sin rango)
    se ignoran porque suelen depender de otro producto o sistema.
    """
    for config in cve.get("configurations", []):
        for node in config.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", True):
                    continue
                parts = match.get("criteria", "").split(":")
                if len(parts) < 6 or parts[3] != vendor or parts[4] != product:
                    continue
                ver = parts[5]
                upd = parts[6] if len(parts) > 6 else "*"
                if ver not in ("*", "-"):
                    if upd in ("*", "-"):
                        prefix = version_prefix(ver)
                        if prefix and mine[:len(prefix)] == prefix:
                            return True
                    elif version_tuple(ver + upd) == mine:
                        return True
                    continue
                bounds = {k: match.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                                    "versionEndIncluding", "versionEndExcluding") if match.get(k)}
                if not bounds:
                    continue
                ok_range = True
                if "versionStartIncluding" in bounds and mine < version_tuple(bounds["versionStartIncluding"]):
                    ok_range = False
                if "versionStartExcluding" in bounds and mine <= version_tuple(bounds["versionStartExcluding"]):
                    ok_range = False
                if "versionEndIncluding" in bounds and mine > version_tuple(bounds["versionEndIncluding"]):
                    ok_range = False
                if "versionEndExcluding" in bounds and mine >= version_tuple(bounds["versionEndExcluding"]):
                    ok_range = False
                if ok_range:
                    return True
    return False


NVD_PAGE_SIZE = 2000
NVD_MAX_PAGES = 5


def nvd_request(params: dict, api_key: str) -> dict:
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    req = urllib.request.Request(url, headers={"User-Agent": f"FirstRecon/{__version__}"})
    if api_key:
        req.add_header("apiKey", api_key)
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def query_nvd(cpe23: str, api_key: str, full_version: str = "", pause: float = 6.5) -> tuple:
    """Devuelve (CVE que aplican, número de descartados).

    Se piden a NVD todos los CVE del PRODUCTO, sin versión: si se pregunta por la
    versión exacta, NVD no devuelve los CVE definidos por rango ("de 2.4.17 a
    2.4.38"), que son la mayoría de los modernos. El filtro por versión se hace
    después en local con cve_applies().
    """
    _, _, _, vendor, product, base = cpe23.split(":")[:6]
    product_cpe = f"cpe:2.3:a:{vendor}:{product}"
    mine = version_tuple(full_version or base)

    items, start, total = [], 0, None
    for page in range(NVD_MAX_PAGES):
        if page:
            time.sleep(pause)
        data = nvd_request({"virtualMatchString": product_cpe, "resultsPerPage": NVD_PAGE_SIZE,
                            "startIndex": start}, api_key)
        batch = data.get("vulnerabilities", [])
        items += batch
        total = data.get("totalResults", len(items))
        start += len(batch)
        if not batch or start >= total:
            break

    cves, discarded = [], 0
    for item in items:
        cve = item.get("cve", {})
        if not cve_applies(cve, vendor, product, mine):
            discarded += 1
            continue
        score, severity = 0.0, ""
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                m = metrics[key][0]
                score = float(m.get("cvssData", {}).get("baseScore", 0.0))
                severity = (m.get("cvssData", {}).get("baseSeverity") or m.get("baseSeverity") or "").upper()
                break
        desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        cves.append(CVE(cve.get("id", ""), score, severity, desc.strip()))
    cves.sort(key=lambda c: (SEVERITY_ORDER.get(c.severity, 4), -c.score))
    return cves, discarded


def search_all_cves(result: ScanResult, api_key: str) -> None:
    info("Consultando CVE en NVD (puede tardar: la API limita las peticiones)")
    pause = 0.7 if api_key else 6.5   # límites públicos de NVD: 5 peticiones/30 s sin clave
    first = True
    for p in result.ports:
        if p.state != "open":
            continue
        full, _ = clean_version(p.version)
        cpe23 = next((c for c in (nmap_cpe_to_23(c, full) for c in p.cpes) if c), "")
        if not cpe23:
            p.cve_note = "Nmap no dio un CPE con producto y versión."
            continue
        if not first:
            time.sleep(pause)
        first = False
        try:
            p.cves, discarded = query_nvd(cpe23, api_key, full, pause)
            p.cve_note = f"Producto consultado: `{':'.join(cpe23.split(':')[:5])}`, filtrado para la versión {full}"
            if discarded:
                p.cve_note += f" ({discarded} CVE del producto descartados por no afectar a esta versión)"
            p.cve_discarded = discarded
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as exc:
            p.cve_note = f"No se pudo consultar NVD ({exc})."
            warn(f"NVD no respondió para {p.number}/{p.protocol}: {exc}")
    total = sum(len(p.cves) for p in result.ports)
    critical = sum(1 for p in result.ports for c in p.cves if c.severity in ("CRITICAL", "HIGH"))
    dropped = sum(p.cve_discarded for p in result.ports)
    if total:
        warn(f"{total} CVE afectan a las versiones detectadas ({critical} de gravedad alta o crítica).")
    if dropped:
        info(f"Revisados además {dropped} CVE de esos productos que no afectan a las versiones detectadas.")
    else:
        ok("NVD no devolvió CVE para las versiones detectadas.")


# --------------------------------------------------------------------------- #
# Presentación
# --------------------------------------------------------------------------- #
def print_summary(result: ScanResult) -> None:
    open_ports = [p for p in result.ports if p.state == "open"]
    title = f"Puertos abiertos en {result.target}"
    if result.hostnames:
        title += f" ({', '.join(result.hostnames)})"

    if HAS_RICH:
        table = Table(title=title, box=box.SIMPLE_HEAVY, header_style="bold")
        table.add_column("Puerto", style="bold green", justify="right")
        table.add_column("Servicio", style="cyan")
        table.add_column("Versión")
        table.add_column("Scripts", style="dim", justify="right")
        table.add_column("Exploits", justify="right")
        for p in open_ports:
            exploits = f"[bold yellow]{len(p.relevant_exploits)}[/]" if p.relevant_exploits else "[dim]-[/]"
            table.add_row(f"{p.number}/{p.protocol}", p.service_label, p.version_label,
                          str(len(p.scripts)) if p.scripts else "-", exploits)
        console.print()
        console.print(table)
    else:
        print(f"\n{title}\n" + "-" * len(title))
        print(f"{'PUERTO':<10} {'SERVICIO':<16} VERSIÓN")
        for p in open_ports:
            port_id = f"{p.number}/{p.protocol}"
            print(f"{port_id:<10} {p.service_label:<16} {p.version_label}")
        print()
    print_hints(result)
    print_exploits(open_ports)
    print_cves(open_ports)


def print_exploits(ports: list, limit: int = 5) -> None:
    """Muestra, por servicio, los posibles exploits más relevantes."""
    with_hits = [p for p in ports if p.relevant_exploits]
    if not with_hits:
        return
    header = "Posibles exploits (indicios a verificar)"
    if HAS_RICH:
        console.print(f"[bold yellow]{header}[/]")
    else:
        print(header + "\n" + "-" * len(header))
    for p in with_hits:
        title = f"{p.number}/{p.protocol} {p.service_label}: {normalize_product(p.product)} {p.version}".strip()
        if HAS_RICH:
            console.print(f"\n  [bold]{escape(title)}[/]")
        else:
            print(f"\n  {title}")
        shown = p.relevant_exploits[:limit]
        for exp in shown:
            kind = f"[{exp.kind}]" if exp.kind else ""
            mark = "+" if exp.relevance == "alta" else "?"
            if HAS_RICH:
                color = "green" if exp.relevance == "alta" else "yellow"
                console.print(f"    [{color}]{mark}[/] [yellow]EDB-{exp.edb_id:<6}[/] "
                              f"[dim]{escape(kind):<10}[/] {escape(exp.title)}", highlight=False)
            else:
                print(f"    {mark} EDB-{exp.edb_id:<6} {kind:<10} {exp.title}")
        rest = len(p.relevant_exploits) - len(shown)
        if rest > 0:
            extra = f"      ... y {rest} más en el informe"
            console.print(f"[dim]{extra}[/]") if HAS_RICH else print(extra)
    legend = "  + la versión entra en el rango del exploit   ? no se pudo comprobar la versión"
    if HAS_RICH:
        console.print(f"\n[dim]{legend}[/]")
    else:
        print("\n" + legend)
    print()


def print_cves(ports: list, limit: int = 3) -> None:
    with_cves = [p for p in ports if p.cves]
    if not with_cves:
        return
    header = "CVE según NVD (por gravedad)"
    if HAS_RICH:
        console.print(f"[bold magenta]{header}[/]")
    else:
        print(header + "\n" + "-" * len(header))
    colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "dim"}
    for p in with_cves:
        line = f"{p.number}/{p.protocol} {p.service_label}: {len(p.cves)} CVE"
        console.print(f"\n  [bold]{escape(line)}[/]") if HAS_RICH else print(f"\n  {line}")
        for c in p.cves[:limit]:
            sev = SEVERITY_ES.get(c.severity, c.severity.lower())
            desc = (c.description[:90] + "…") if len(c.description) > 90 else c.description
            if HAS_RICH:
                console.print(f"    [{colors.get(c.severity, 'white')}]{c.score:>4} {sev:<8}[/] "
                              f"{c.cve_id:<16} [dim]{escape(desc)}[/]", highlight=False)
            else:
                print(f"    {c.score:>4} {sev:<8} {c.cve_id:<16} {desc}")
    print()


def print_hints(result: ScanResult) -> None:
    if not result.hints:
        return
    header = "Pistas"
    if HAS_RICH:
        console.print(f"[bold cyan]{header}[/]")
    else:
        print(header + "\n" + "-" * len(header))
    for priority, text in result.hints:
        mark = "!" if priority == 0 else "*"
        if HAS_RICH:
            color = "bold yellow" if priority == 0 else "cyan"
            console.print(f"  [{color}]{mark}[/] {escape(text)}", highlight=False)
        else:
            print(f"  {mark} {text}")
    print()


def build_markdown(result: ScanResult) -> str:
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    open_ports = [p for p in result.ports if p.state == "open"]
    lines = [
        f"# Reconocimiento: {result.target}",
        "",
        f"- **Fecha:** {now}",
        f"- **Generado con:** FirstRecon v{__version__}",
    ]
    if result.hostnames:
        lines.append(f"- **Hostnames:** {', '.join(result.hostnames)}")
    if result.nmap_command:
        lines.append(f"- **Comando:** `{result.nmap_command}`")
    lines += ["", "## Resumen de puertos", "", "| Puerto | Servicio | Versión | Posibles exploits |", "|---|---|---|---|"]
    for p in open_ports:
        version = p.version_label.replace("|", "\\|")
        hits = f"**{len(p.relevant_exploits)}**" if p.relevant_exploits else "-"
        lines.append(f"| {p.number}/{p.protocol} | {p.service_label} | {version} | {hits} |")
    if any(p.relevant_exploits for p in open_ports):
        lines += ["", "> Los posibles exploits salen de buscar en Exploit-DB (searchsploit) el producto y la "
                      "versión que detecta Nmap. Son **indicios a verificar**, no vulnerabilidades confirmadas."]

    if result.hints:
        lines += ["", "## Pistas", ""]
        for priority, text in result.hints:
            lines.append(f"- {'**Importante:** ' if priority == 0 else ''}{text}")

    lines += ["", "## Detalle por servicio", ""]
    for p in open_ports:
        lines.append(f"### {p.number}/{p.protocol}: {p.service_label}")
        lines.append("")
        lines.append(f"**Versión detectada:** {p.version_label}")
        lines.append("")
        if p.scripts:
            for script_id, output in p.scripts.items():
                lines.append(f"<details><summary><code>{script_id}</code></summary>")
                lines.append("")
                lines.append("```")
                lines.append(output)
                lines.append("```")
                lines.append("</details>")
                lines.append("")
        if p.exploits:
            relevant, low = p.relevant_exploits, [e for e in p.exploits if e.relevance == "baja"]
            if relevant:
                lines.append(f"**Posibles exploits ({len(relevant)})** · búsqueda: `{p.exploit_query}`")
                lines.append("")
                lines.append("| Encaje | EDB-ID | Título | Tipo | Ruta local |")
                lines.append("|---|---|---|---|---|")
                for exp in relevant[:15]:
                    title = exp.title.replace("|", "\\|")
                    fit = "versión en rango" if exp.relevance == "alta" else "sin comprobar"
                    lines.append(f"| {fit} | [{exp.edb_id}]({exp.url}) | {title} | {exp.kind or '-'} | `{exp.path or '-'}` |")
                lines.append("")
                if len(relevant) > 15:
                    lines.append(f"<details><summary>Ver los otros {len(relevant) - 15} posibles exploits</summary>")
                    lines.append("")
                    for exp in relevant[15:]:
                        lines.append(f"- [{exp.edb_id}]({exp.url}) {exp.title}")
                    lines.append("</details>")
                    lines.append("")
            if low:
                lines.append(f"<details><summary>Otros resultados menos fiables ({len(low)}): "
                             "mencionan otro componente</summary>")
                lines.append("")
                for exp in low:
                    lines.append(f"- [{exp.edb_id}]({exp.url}) {exp.title}")
                lines.append("</details>")
                lines.append("")
            if p.exploit_discarded:
                lines.append(f"*{p.exploit_discarded} resultado(s) descartado(s) por quedar fuera del rango de versión.*")
                lines.append("")
        elif p.exploit_note:
            lines.append(f"*Exploits: {p.exploit_note}*")
            lines.append("")
        if p.cves:
            lines.append(f"**CVE según NVD ({len(p.cves)})** · {p.cve_note}")
            lines.append("")
            lines.append("| CVE | CVSS | Gravedad | Descripción |")
            lines.append("|---|---|---|---|")
            for c in p.cves[:15]:
                desc = c.description.replace("|", "\\|").replace("\n", " ")
                desc = desc[:160] + "…" if len(desc) > 160 else desc
                lines.append(f"| [{c.cve_id}]({c.url}) | {c.score} | {SEVERITY_ES.get(c.severity, c.severity)} | {desc} |")
            lines.append("")
            if len(p.cves) > 15:
                lines.append(f"<details><summary>Ver los otros {len(p.cves) - 15} CVE</summary>")
                lines.append("")
                for c in p.cves[15:]:
                    sev = SEVERITY_ES.get(c.severity, c.severity)
                    lines.append(f"- [{c.cve_id}]({c.url}) · {c.score} {sev}")
                lines.append("</details>")
                lines.append("")
        elif p.cve_note and not p.cve_note.startswith("Producto"):
            lines.append(f"*CVE: {p.cve_note}*")
            lines.append("")
        lines.append("**Notas:**")
        lines.append("")
        lines.append("- ")
        lines.append("")

    lines += ["## Siguientes pasos", ""]
    if result.domains:
        lines.append(f"- [ ] Añadir a /etc/hosts: `echo \"{result.target} {' '.join(result.domains)}\" | sudo tee -a /etc/hosts`")
        lines.append("")
    for p in open_ports:
        if not p.checklist:
            continue
        lines.append(f"### {p.number}/{p.protocol}: {p.service_label}")
        lines.append("")
        for step in p.checklist:
            lines.append(f"- [ ] {step}")
        lines.append("")
    lines += ["### Otros", "", "- [ ] ", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Programa principal
# --------------------------------------------------------------------------- #
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="firstrecon",
        description="Reconocimiento inicial con Nmap en dos fases, exploits, CVE, pistas e informe en Markdown.",
        epilog="Ejemplo: sudo python3 firstrecon.py 10.10.11.25",
    )
    parser.add_argument("target", nargs="?", help="IP o nombre de host del objetivo")
    parser.add_argument("-o", "--output", default="reports",
                        help="carpeta donde guardar los resultados (por defecto: reports)")
    parser.add_argument("--min-rate", type=int, default=5000,
                        help="paquetes por segundo en la fase rápida (por defecto: 5000)")
    parser.add_argument("--xml", metavar="FICHERO",
                        help="no escanear: analizar un XML de Nmap ya existente")
    parser.add_argument("--no-exploits", action="store_true",
                        help="no buscar exploits con searchsploit")
    parser.add_argument("--cve", action="store_true",
                        help="consultar CVE y gravedad (CVSS) en la API de NVD (necesita internet)")
    parser.add_argument("--nvd-key", metavar="CLAVE", default=os.environ.get("NVD_API_KEY", ""),
                        help="clave de la API de NVD (más rápido). También vale la variable NVD_API_KEY")
    parser.add_argument("-V", "--version", action="version", version=f"FirstRecon {__version__}")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    if not args.target and not args.xml:
        fail("Indica un objetivo (IP o host) o un XML con --xml. Usa -h para ver la ayuda.")

    target = validate_target(args.target) if args.target else ""
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    if args.xml:
        info(f"Analizando XML existente: {args.xml}")
        result = parse_nmap_xml(Path(args.xml), target)
        workdir = Path(args.output) / f"{result.target or 'scan'}_{stamp}"
        workdir.mkdir(parents=True, exist_ok=True)
    else:
        if shutil.which("nmap") is None:
            fail("No se encontró nmap. Instálalo con: sudo apt install nmap")
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            warn("No eres root: Nmap usará TCP connect (-sT), más lento y ruidoso. "
                 "Mejor con sudo.")
        workdir = Path(args.output) / f"{target}_{stamp}"
        workdir.mkdir(parents=True, exist_ok=True)

        info(f"Fase 1: buscando puertos abiertos en {target}")
        ports = phase_one(target, args.min_rate, workdir)
        if not ports:
            warn("No se encontraron puertos TCP abiertos. ¿Estás en la VPN? ¿Está la máquina encendida?")
            sys.exit(0)
        ok(f"Puertos abiertos: {', '.join(map(str, ports))}")

        info("Fase 2: detectando servicios y versiones")
        xml_detail = phase_two(target, ports, workdir)
        result = parse_nmap_xml(xml_detail, target)

    if not args.no_exploits:
        search_all_exploits(result)
    if args.cve:
        search_all_cves(result, args.nvd_key)
    analyze(result)

    print_summary(result)

    report = workdir / "informe.md"
    report.write_text(build_markdown(result), encoding="utf-8")
    ok(f"Informe guardado en {report}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print()
        warn("Escaneo cancelado por el usuario.")
        sys.exit(130)
