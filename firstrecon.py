#!/usr/bin/env python3
"""
FirstRecon - reconocimiento inicial automatizado con Nmap.

Lanza un escaneo en dos fases sobre un objetivo:
  1. Rápido a todos los puertos TCP para ver cuáles están abiertos.
  2. Detallado (-sC -sV) solo sobre esos puertos.

Después muestra un resumen en la terminal y genera un informe en Markdown.

Uso exclusivo en sistemas propios, laboratorios (HTB, THM...) o con
autorización expresa del propietario.
"""

import argparse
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

__version__ = "0.1.0"

try:
    from rich.console import Console
    from rich.table import Table
    from rich import box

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
        for p in open_ports:
            table.add_row(f"{p.number}/{p.protocol}", p.service_label, p.version_label,
                          str(len(p.scripts)) if p.scripts else "-")
        console.print()
        console.print(table)
    else:
        print(f"\n{title}\n" + "-" * len(title))
        print(f"{'PUERTO':<10} {'SERVICIO':<16} VERSIÓN")
        for p in open_ports:
            port_id = f"{p.number}/{p.protocol}"
            print(f"{port_id:<10} {p.service_label:<16} {p.version_label}")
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
    lines += ["", "## Resumen de puertos", "", "| Puerto | Servicio | Versión |", "|---|---|---|"]
    for p in open_ports:
        version = p.version_label.replace("|", "\\|")
        lines.append(f"| {p.number}/{p.protocol} | {p.service_label} | {version} |")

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
