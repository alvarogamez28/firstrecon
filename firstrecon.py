#!/usr/bin/env python3
"""
FirstRecon - reconocimiento inicial automatizado con Nmap.

Lanza un escaneo en dos fases sobre un objetivo:
  1. Rápido a todos los puertos TCP para ver cuáles están abiertos.
  2. Detallado (-sC -sV) solo sobre esos puertos.

Después busca exploits públicos para cada servicio y versión con searchsploit
(Exploit-DB), muestra un resumen en la terminal y genera un informe en Markdown.

Los exploits encontrados son INDICIOS basados en la versión detectada: hay que
verificarlos siempre a mano (puede haber parches o configuraciones distintas).

Uso exclusivo en sistemas propios, laboratorios (HTB, THM...) o con
autorización expresa del propietario.
"""

import argparse
import json
import ipaddress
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

__version__ = "0.2.1"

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
    print_exploits(open_ports)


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
                if len(relevant) > 15:
                    lines.append(f"| | | ... y {len(relevant) - 15} más | | |")
                lines.append("")
            if low:
                lines.append(f"<details><summary>Otros resultados menos fiables ({len(low)}): "
                             "mencionan otro componente</summary>")
                lines.append("")
                for exp in low[:20]:
                    lines.append(f"- [{exp.edb_id}]({exp.url}) {exp.title}")
                lines.append("</details>")
                lines.append("")
            if p.exploit_discarded:
                lines.append(f"*{p.exploit_discarded} resultado(s) descartado(s) por quedar fuera del rango de versión.*")
                lines.append("")
        elif p.exploit_note:
            lines.append(f"*Exploits: {p.exploit_note}*")
            lines.append("")
        lines.append("**Notas:**")
        lines.append("")
        lines.append("- ")
        lines.append("")

    lines += ["## Siguientes pasos", "", "- [ ] ", ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# Programa principal
# --------------------------------------------------------------------------- #
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="firstrecon",
        description="Reconocimiento inicial con Nmap en dos fases y informe en Markdown.",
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
