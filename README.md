# FirstRecon

Herramienta en Python para automatizar el reconocimiento inicial de una máquina con Nmap y detectar posibles exploits públicos para los servicios encontrados.

Cada vez que empiezo una máquina en Hack The Box o TryHackMe, lo primero que hago es lo mismo: un escaneo rápido de todos los puertos y, después, uno detallado sobre los que están abiertos. FirstRecon hace esos dos pasos por mí, busca en Exploit-DB si hay exploits públicos para las versiones detectadas, me enseña un resumen claro en la terminal y me deja un informe en Markdown listo para tomar notas y empezar el writeup.

![FirstRecon en acción](docs/Captura.PNG)

> **Aviso legal:** úsala solo en sistemas propios, en plataformas de laboratorio (HTB, THM, VulnHub…) o con autorización expresa del propietario. Escanear sistemas ajenos sin permiso es ilegal.

## Qué hace

1. **Fase 1, rápida:** escanea los 65.535 puertos TCP (`-p- --min-rate 5000`) para saber cuáles están abiertos.
2. **Fase 2, detallada:** lanza `-sC -sV` solo sobre esos puertos para sacar servicios, versiones y resultados de los scripts por defecto.
3. **Búsqueda de exploits** con `searchsploit` para cada producto y versión. Primero prueba con la versión exacta y, si no hay nada, con la versión mayor.menor.
4. **Filtro de relevancia propio.** searchsploit compara versiones de forma muy amplia y devuelve mucho ruido. FirstRecon lee el rango de versiones de cada título (`2.3 < 7.7`, `< 7.4`, `7.2p2`…) y lo compara con la versión detectada:
   - **`+` versión en rango:** el exploit cubre tu versión.
   - **`?` sin comprobar:** es del producto, pero el título no permite verificar la versión.
   - **Otro componente:** el título habla de otra pieza (`Apache + PHP`, `Apache mod_ssl`, `Apache Tomcat`…). Va aparte en el informe.
   - **Fuera de rango:** se descarta.
5. **Resumen en la terminal** con puerto, servicio, versión y número de posibles exploits.
6. **Informe en Markdown** con una tabla resumen, el detalle de cada servicio (scripts de Nmap incluidos), los posibles exploits con enlace a Exploit-DB y ruta local, y huecos para tus notas y siguientes pasos.
7. **Guarda los XML** originales de Nmap por si los necesitas después.

Escanear en dos fases es mucho más rápido que lanzar `-sC -sV` contra todos los puertos.

## Instalación

Necesitas Python 3.8 o superior, Nmap y searchsploit (en Kali vienen los tres). En otra distribución, searchsploit se instala con el paquete `exploitdb`.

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
| `--no-exploits` | No busca exploits con searchsploit |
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
[*] Buscando exploits públicos con searchsploit
[!] 5 posibles exploits en 2 servicio(s). Son indicios: verifícalos a mano.
[*] Filtrados: 3 fuera de rango de versión y 4 de otros componentes (estos últimos, en el informe).

Puertos abiertos en 10.10.10.5
PUERTO     SERVICIO         VERSIÓN
22/tcp     ssh              OpenSSH 7.2p2 Ubuntu 4ubuntu2.8 (Ubuntu Linux; protocol 2.0)
80/tcp     http             Apache httpd 2.4.18 ((Ubuntu))
443/tcp    ssl/http         nginx 1.18.0
445/tcp    netbios-ssn      Samba smbd 3.X - 4.X (workgroup: WORKGROUP)

Posibles exploits (indicios a verificar)

  22/tcp ssh: OpenSSH 7.2p2 Ubuntu 4ubuntu2.8
    + EDB-45233  [remote]   OpenSSH 2.3 < 7.7 - Username Enumeration
    + EDB-40136  [remote]   OpenSSH 7.2p2 - Username Enumeration
    + EDB-40963  [remote]   OpenSSH < 7.4 - agent Protocol Arbitrary Library Loading

  80/tcp http: Apache 2.4.18
    + EDB-42745  [webapps]  Apache < 2.2.34 / < 2.4.27 - OPTIONS Memory Leak
    + EDB-46676  [local]    Apache 2.4.17 < 2.4.38 - 'apache2ctl graceful' 'logrotate' Local Privilege Escalation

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
- [x] **v0.2:** búsqueda de exploits públicos con `searchsploit` para cada servicio y versión
- [ ] **v0.3:** sugerencias de siguientes pasos por servicio (HTTP, SMB, FTP, SSH…) y CVE con su gravedad (CVSS) desde la API de NVD

## Sobre los posibles exploits

FirstRecon busca por el producto y la versión que detecta Nmap, así que **puede dar falsos positivos**: la versión puede tener parches aplicados (muy habitual en Ubuntu y Debian, que corrigen sin cambiar el número de versión), o el exploit puede necesitar una configuración concreta. Por eso los muestra siempre como **indicios a verificar**, nunca como vulnerabilidades confirmadas. Si la versión que da Nmap es imprecisa (por ejemplo, `3.X - 4.X`), no busca y te avisa para que lo revises a mano.

## Autor

**Álvaro Gámez**, junior pentester
[Portfolio](https://alvarogamez28.github.io) · [LinkedIn](https://www.linkedin.com/in/%C3%A1lvaro-g%C3%A1mez) · [TryHackMe](https://tryhackme.com/p/alvarohack28) · [Hack The Box](https://app.hackthebox.com/profile/1537790)

## Licencia

MIT. Consulta el archivo [LICENSE](LICENSE).
