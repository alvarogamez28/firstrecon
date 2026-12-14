# FirstRecon

Herramienta en Python para automatizar el reconocimiento inicial de una máquina con Nmap.

Cada vez que empiezo una máquina en Hack The Box o TryHackMe, lo primero que hago es lo mismo: un escaneo rápido de todos los puertos y, después, uno detallado sobre los que están abiertos. FirstRecon hace esos dos pasos por mí, me enseña un resumen claro en la terminal y me deja un informe en Markdown listo para tomar notas y empezar el writeup.

![FirstRecon en acción](docs/Captura.PNG)

> **Aviso legal:** úsala solo en sistemas propios, en plataformas de laboratorio (HTB, THM, VulnHub…) o con autorización expresa del propietario. Escanear sistemas ajenos sin permiso es ilegal.

## Qué hace

1. **Fase 1, rápida:** escanea los 65.535 puertos TCP (`-p- --min-rate 5000`) para saber cuáles están abiertos.
2. **Fase 2, detallada:** lanza `-sC -sV` solo sobre esos puertos para sacar servicios, versiones y resultados de los scripts por defecto.
3. **Resumen en la terminal** con puerto, servicio y versión.
4. **Informe en Markdown** con una tabla resumen, el detalle de cada servicio (scripts de Nmap incluidos) y huecos para tus notas y siguientes pasos.
5. **Guarda los XML** originales de Nmap por si los necesitas después.

Escanear en dos fases es mucho más rápido que lanzar `-sC -sV` contra todos los puertos.

## Instalación

Necesitas Python 3.8 o superior y Nmap (en Kali ya vienen los dos).

```bash
git clone https://github.com/alvarogamez28/firstrecon.git
cd firstrecon
pip install -r requirements.txt   # opcional: rich, para una salida con colores
```

## Uso

```bash
sudo python3 firstrecon.py 10.10.11.25
```

Con `sudo` Nmap puede usar el escaneo SYN, que es más rápido. Sin `sudo` también funciona, pero más lento.

| Opción | Descripción |
|---|---|
| `target` | IP o nombre de host del objetivo |
| `-o`, `--output` | Carpeta de resultados (por defecto `reports/`) |
| `--min-rate` | Paquetes por segundo en la fase rápida (por defecto `5000`; bájalo si la conexión es inestable) |
| `--xml FICHERO` | No escanea: analiza un XML de Nmap que ya tengas |
| `-V`, `--version` | Muestra la versión |

Puedes probarla sin escanear nada con el ejemplo incluido:

```bash
python3 firstrecon.py --xml examples/ejemplo_nmap.xml
```

## Ejemplo de salida

```
[*] Fase 1: buscando puertos abiertos en 10.10.10.5
[+] Puertos abiertos: 22, 80, 443, 445
[*] Fase 2: detectando servicios y versiones

Puertos abiertos en 10.10.10.5
PUERTO     SERVICIO         VERSIÓN
22/tcp     ssh              OpenSSH 7.2p2 Ubuntu 4ubuntu2.8 (Ubuntu Linux; protocol 2.0)
80/tcp     http             Apache httpd 2.4.18 ((Ubuntu))
443/tcp    ssl/http         nginx 1.18.0
445/tcp    netbios-ssn      Samba smbd 3.X - 4.X (workgroup: WORKGROUP)

[+] Informe guardado en reports/10.10.10.5_20261214_125513/informe.md
```

Cada ejecución crea su propia carpeta:

```
reports/10.10.10.5_20261214_125513/
├── fase1_puertos.xml
├── fase2_servicios.xml
└── informe.md
```

## Hoja de ruta

- [x] **v0.1:** escaneo en dos fases, resumen en terminal e informe en Markdown
- [ ] **v0.2:** búsqueda de exploits públicos con `searchsploit` para cada servicio y versión
- [ ] **v0.3:** sugerencias de siguientes pasos por servicio (HTTP, SMB, FTP, SSH…) y CVE con su gravedad (CVSS) desde la API de NVD

Los avisos de posibles vulnerabilidades se basan en la versión que detecta Nmap, así que pueden dar falsos positivos (versiones parcheadas, configuraciones distintas). FirstRecon los marcará siempre como **indicios a verificar**, nunca como vulnerabilidades confirmadas.

## Autor

**Álvaro Gámez**, junior pentester
[Portfolio](https://alvarogamez28.github.io) · [LinkedIn](https://www.linkedin.com/in/%C3%A1lvaro-g%C3%A1mez) · [TryHackMe](https://tryhackme.com/p/alvarohack28) · [Hack The Box](https://app.hackthebox.com/profile/1537790)

## Licencia

MIT. Consulta el archivo [LICENSE](LICENSE).
