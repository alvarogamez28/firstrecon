# FirstRecon

Herramienta en Python que automatiza el reconocimiento inicial de una máquina: escanea con Nmap, busca exploits públicos y CVE para lo que encuentra, saca pistas de los resultados y te deja una checklist de por dónde seguir.

Cada vez que empiezo una máquina en Hack The Box o TryHackMe hago lo mismo: un Nmap rápido a todos los puertos, uno detallado a los abiertos, searchsploit a cada versión, revisar los scripts por si hay algo raro… FirstRecon hace todo eso por mí, filtra el ruido y me deja un informe en Markdown listo para tomar notas y empezar el writeup.

![FirstRecon en acción](docs/Captura.PNG)

> **Aviso legal:** úsala solo en sistemas propios, en plataformas de laboratorio (HTB, THM, VulnHub…) o con autorización expresa del propietario. Escanear sistemas ajenos sin permiso es ilegal.
>
> FirstRecon **solo reconoce y sugiere**: no lanza exploits ni ataques por sí misma. Qué hacer con los resultados lo decides tú.

## Qué hace

1. **Escaneo en dos fases.** Primero escanea rápido los 65.535 puertos TCP (`-p- --min-rate 5000`) y después lanza `-sC -sV` solo sobre los abiertos. Es mucho más rápido que un `-sC -sV` a todo.
2. **Búsqueda de exploits** con `searchsploit` (Exploit-DB) para cada producto y versión.
3. **Filtro de relevancia propio.** searchsploit compara versiones de forma muy amplia y devuelve mucho ruido. FirstRecon lee el rango de versiones de cada título (`2.3 < 7.7`, `< 7.4`, `7.2p2`…) y lo compara con la versión detectada:
   - **`+` versión en rango:** el exploit cubre tu versión.
   - **`?` sin comprobar:** es del producto, pero el título no permite verificar la versión.
   - **Otro componente:** el título habla de otra pieza (`Apache + PHP`, `Apache mod_ssl`, `Apache Tomcat`…). Va aparte en el informe.
   - **Fuera de rango:** se descarta.
4. **CVE con su gravedad** (opcional, `--cve`): consulta la API pública de NVD con el CPE de cada servicio y ordena los CVE por gravedad (CVSS). NVD devuelve muchos CVE que no aplican, así que FirstRecon revisa la configuración de cada uno y se queda solo con los que incluyen tu versión, ya sea de forma exacta o dentro de un rango ("de 2.2.0 a 2.4.29", "antes de 7.3"). Descarta los genéricos, del tipo "Apache, cualquier versión, en MacOS X".
5. **Pistas automáticas** a partir de los resultados de Nmap:
   - Dominios en redirecciones y certificados, con el comando para añadirlos a `/etc/hosts`.
   - Servicios en puertos no habituales (SSH en el 2222, HTTP en el 9001…).
   - FTP anónimo, métodos HTTP peligrosos (PUT, DELETE), `.git` expuesto, `robots.txt`, SMB con invitado o sin firma obligatoria.
   - Gestores de contenido: WordPress, Joomla, Drupal, Moodle.
6. **Checklist de enumeración por servicio**, con los comandos ya rellenados con la IP, el puerto y el dominio: web, FTP, SSH, SMB, LDAP, DNS, bases de datos, NFS, SNMP…
7. **Informe en Markdown** con todo lo anterior y huecos para tus notas, además de los XML originales de Nmap.

## Instalación

Necesitas Python 3.8 o superior, Nmap y searchsploit (en Kali vienen los tres). En otra distribución, searchsploit se instala con el paquete `exploitdb`. No hace falta ninguna librería externa; `rich` es opcional y da una salida con colores.

```bash
git clone https://github.com/alvarogamez28/firstrecon.git
cd firstrecon
sudo apt install python3-rich   # opcional
```

## Uso

```bash
sudo python3 firstrecon.py 10.10.11.25
sudo python3 firstrecon.py 10.10.11.25 --cve      # añade los CVE de NVD
```

Con `sudo` Nmap puede usar el escaneo SYN, que es más rápido. Sin `sudo` también funciona, pero más lento.

| Opción | Descripción |
|---|---|
| `target` | IP o nombre de host del objetivo |
| `-o`, `--output` | Carpeta de resultados (por defecto `reports/`) |
| `--min-rate` | Paquetes por segundo en la fase rápida (por defecto `5000`; bájalo si la conexión es inestable) |
| `--xml FICHERO` | No escanea: analiza un XML de Nmap que ya tengas |
| `--no-exploits` | No busca exploits con searchsploit |
| `--cve` | Consulta CVE y gravedad en NVD (necesita internet) |
| `--nvd-key CLAVE` | Clave gratuita de la API de NVD, para ir más rápido. También vale la variable `NVD_API_KEY` |
| `-V`, `--version` | Muestra la versión |

Sin clave, la API de NVD solo permite unas pocas peticiones por minuto, así que FirstRecon espera unos segundos entre servicio y servicio. Con [una clave gratuita](https://nvd.nist.gov/developers/request-an-api-key) va casi al instante.

Puedes probarla sin escanear nada con el ejemplo incluido:

```bash
python3 firstrecon.py --xml examples/ejemplo_nmap.xml
```

## Ejemplo de salida

```
PUERTO     SERVICIO         VERSIÓN
21/tcp     ftp              vsftpd 3.0.3
22/tcp     ssh              OpenSSH 7.2p2 Ubuntu 4ubuntu2.8 (Ubuntu Linux; protocol 2.0)
80/tcp     http             Apache httpd 2.4.18 ((Ubuntu))
443/tcp    ssl/http         nginx 1.18.0
445/tcp    netbios-ssn      Samba smbd 3.X - 4.X (workgroup: WORKGROUP)
8080/tcp   http             Apache httpd 2.4.18

Pistas
  ! Dominio(s) detectado(s): lab.htb dev.lab.htb. Añádelos a /etc/hosts: echo "10.10.10.5 lab.htb dev.lab.htb" | sudo tee -a /etc/hosts
  ! FTP anónimo permitido en el puerto 21.
  ! Métodos HTTP potencialmente peligrosos en 8080: PUT DELETE.
  ! WordPress detectado en el puerto 8080.

Posibles exploits (indicios a verificar)
  22/tcp ssh: OpenSSH 7.2p2 Ubuntu 4ubuntu2.8
    + EDB-45233  [remote]   OpenSSH 2.3 < 7.7 - Username Enumeration
    + EDB-40136  [remote]   OpenSSH 7.2p2 - Username Enumeration
  ...
```

Y en el informe, una checklist por servicio:

```markdown
### 8080/tcp: http
- [ ] Identificar tecnologías: `whatweb http://lab.htb:8080`
- [ ] Buscar directorios: `gobuster dir -u http://lab.htb:8080 -w /usr/share/wordlists/dirb/common.txt`
- [ ] Enumerar WordPress: `wpscan --url http://lab.htb:8080 --enumerate p,t,u`
```

Cada ejecución crea su propia carpeta en `reports/` con los dos XML de Nmap y `informe.md`.

## Sobre los resultados

Los exploits y los CVE se buscan por el producto y la versión que detecta Nmap, así que **pueden dar falsos positivos**. La versión puede tener parches aplicados (muy habitual en Ubuntu y Debian, que corrigen sin cambiar el número de versión), o el exploit puede necesitar una configuración concreta. Por eso FirstRecon los presenta siempre como **indicios a verificar**, nunca como vulnerabilidades confirmadas. Si la versión que da Nmap es imprecisa (por ejemplo, `3.X - 4.X`), no busca y te avisa para que lo revises a mano.

## Hoja de ruta

- [x] **v0.1:** escaneo en dos fases, resumen en terminal e informe en Markdown
- [x] **v0.2:** búsqueda de exploits con searchsploit y filtro de relevancia por versión
- [x] **v0.3:** pistas automáticas, checklist de enumeración por servicio y CVE desde NVD filtrados por versión
- [ ] Escaneo UDP opcional de los puertos más comunes
- [ ] Exportar el informe también en HTML

## Autor

**Álvaro Gámez**, junior pentester
[Portfolio](https://alvarogamez28.github.io) · [LinkedIn](https://www.linkedin.com/in/%C3%A1lvaro-g%C3%A1mez) · [TryHackMe](https://tryhackme.com/p/alvarohack28) · [Hack The Box](https://app.hackthebox.com/profile/1537790)

## Licencia

MIT. Consulta el archivo [LICENSE](LICENSE).
