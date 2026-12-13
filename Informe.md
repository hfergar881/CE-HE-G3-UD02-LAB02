# Laboratorio UD02 (LAB02 · Footprinting de *Drupalia, S. L.*)

**Módulo 5025 · Curso de Especialización en Ciberseguridad**

```mermaid
flowchart LR
    A["2 · Alcance<br/>Sesión 01, al empezar"] --> B["3 · DNS<br/>Sesión 01"]
    B --> C["4 a 7 · Web, archivos,<br/>buscadores, personas<br/>Sesión 02"]
    C --> D["8 · Mapa de activos<br/>y 9 · Hallazgos"]
    D --> E["1 · Resumen<br/>al final"]
    style B fill:#cfe2ff,stroke:#0d6efd
    style C fill:#fff3cd,stroke:#ffc107
    style E fill:#d1e7dd,stroke:#198754
```

> **Regla de las evidencias.** Todo hallazgo lleva el comando que lo reproduce y lo importante de
> su salida. Lo que no se puede reproducir desde fuera (por ejemplo, algo leído en `~/lab-ud02`) no
> cuenta.

---

## 1. Resumen ejecutivo

Hemos hallado múltiples vulnerabilidades críticas para la empresa que puede explotar cualquier usuario desde internet y sin conocimiento de los sistemas de la empresa:  
En los metadatos de múltiples archivos se puede encontrar información de carácter personal y privado tanto de la empresa como de los empleados, siendo esto una considerable violación de la privacidad.  
Hay archivos recuperables desde el servidor que contienen las credenciales de acceso al mismo, con las cuales un atacante puede obtener control completo sobre él.  
Cualquier persona puede obtener los registros del servidor de nombre de la empresa sin necesitar permisos, con lo que podrían identificar numerosos activos, tráfico de red, o su estructura interna; entre otros.

Las recomendaciones de seguridad prioritarias para evitar los máximos daños posibles son:  
1. Cambiar inmediatamente las credenciales de acceso del servidor y otros sistemas delicados; ya que no sabemos si alguien ha podido acceder a ellas antes de este reconocimiento.
2. Corregir la configuración del servidor de nombre para denegar las transferencias de registros (zona) a externos; indicando solo aquellas de confianza.
3. Revisar concienzudamente los archivos presentes en el servidor y: borrar información delicada presente en el código; eliminar aquellos archivos que no sean estrictamente necesarios y modificar o encriptar los datos posibles en los archivos que no puedan eliminarse para mostrar la mínima información al exterior.

---

## 2. Datos y alcance (rellenar al empezar la Sesión 01)

| Campo | Valor |
|---|---|
| Equipo | 3 |
| Roles Sesión 01 (Operador / Investigador / Documentalista /Revisor) | Hugo / Alejandro / Anjela / Rubén |
| Roles Sesión 02 | Hugo / Alejandro / Anjela / Rubén |
| Fechas | 3/12/26 y 12/12/26 |
| Objetivo | Dominio `drupalia.lab`; servidores `172.30.2.53`, `172.30.2.54` y `172.30.2.80` |
| Permitido | Consultas DNS, AXFR, fuerza bruta e inversa en `172.30.2.0/24`; descarga y análisis del contenido web; recon-ng contra `drupalia.lab`; AXFR a `zonetransfer.me` |
| Prohibido | Otras IP o dominios, escaneo de puertos, uso de credenciales encontradas, denegación de servicio |
| ¿Despliegue correcto (cotejo D1–D4)? | Sí |

---

## 3. Información de dominio y DNS (Sesión 01)

> **Pregunta de ayuda para la IA:** «Esta es la salida de `dig` para los registros MX, TXT y SRV de
> un dominio [pego fragmento]. ¿Qué servicios y proveedores puedo deducir de ella?»

### 3.1. Anonimato (fase A)

| Comprobación | Resultado | Captura |
|---|---|---|
| IP pública sin Tor | 192.168.122.245 | n.º 2 |
| IP pública con Tor + proxychains | 23.128.248.169 | n.º 3 y 4 |

**¿Qué tráfico **no** queda protegido por `proxychains` y por qué?**  
UDP (no establece conexión previa anttes de enviar datos por lo que proxychains lo ignora) ICMP (como opera en la capa 3 proxychains no puede interceptar los paquetes.Tampoco puede interceptar binarios con su SUIDs activos por motivos de seguridad de Linux y dependiendo de la versión de proxychains tampoco podrá detectar ipv6).

### 3.2. whois y registros públicos (fase B)

| Comando | Qué esperamos | Qué ha salido (lo importante) | Qué deducimos | Captura |
|---|---|---|---|---|
| whois zonetransfer.me | Obtener la información de registro de zonetransfer.me | La mayoría de la información está oculta (REDACTED) pero podemos ver algunos datos. | Registrador: Mesh Digital Limited, fecha de creación: 2011/12/27 (15:34), de actualización: 2026/08/11(18:57), de expiración: 2028-12-27 (15:34) y los servidores: nsztm1.digi.ninja y nsztm2.digi.ninja | n.º 5 |
| dig  @172.30.2.53 drupalia.lab MX drupalia.lab NS drupalia.lab TXT drupalia.lab A +noall +answer | Obtener distintos registros de drupalia.lab | Espacios de nombre ns1 y ns2, IPs de los espacios, direcciones de correo "mail" con prioridad 10 y "mx-backup" con prioridad 20 y sus IPs; y texto libre | Encontramos 2 servicios de nombre abiertos con los que podemos probar | n.º 6 y 7 |
| dig @172.30.2.53 _sip._tcp.drupalia.lab SRV | Obtener registros SRV de _sip._tcp.drupalia.lab | Vemos que hay un servicio "voip" corriendo en el puerto 5060 | Se ha desplegado un protocolo SIP, protocolo de telefonía IP | n.º 8 |
| dig @172.30.2.53 _dmarc.drupalia.lab TXT | Registro de textos simples en _dmarc.drupalia.lab | Nota de texto con un atributo "mailto" | Correo de soporte/seguridad de la empresa "it-seguridad@drupalia.lab" | n.º 9 |

### 3.3. Transferencia de zona (fase C)

| Servidor | Comando | Resultado (¿transfiere? ¿cuántos registros?) | Captura |
|---|---|---|---|
| `zonetransfer.me` | dig @nsztm1.digi.ninja zonetransfer.me AXFR | Sí transfiere. Obtenemos más de 26 registros de múltiples tipos | n.º 10 |
| `ns2` · `172.30.2.54` | dig @172.30.2.54 drupalia.lab AXFR | No transfiere. Nos debería dar los registros del servidor, pero como en nuestra práctica usamos el ns1 como principal, nos da un error, debe estar caído el servidor para que nos de los registros del servidor | n.º 11 |
| `ns1` · `172.30.2.53` | dig @172.30.2.53 drupalia.lab AXFR | Sí transfiere. Nos da los 23 registros que tiene el servidor ns1, que es el activo en este momento | n.º 11 |
| Otras zonas pedidas | dig @172.30.2.53 corp.drupalia.lab AXFR | Sí transfiere. Obtenemos 9 registros. Es una delegación de una subzona que apunta a ns1 | n.º 12 |
| | dig @172.30.2.53 2.30.172.in-addr.arpa AXFR | Sí transfiere. Obtenemos 12 registros. Es una subzona que apunta a ns1 | n.º 12 |
| | dig @172.30.2.53 0.20.10.in-addr.arpa AXFR | No transfiere. Es una subzona que debería apuntar a una dirección de correo. | |

**¿Por qué un servidor transfiere y el otro no?**  
El servidor que permite transferir (ns1) tiene incorrectamente configurado el permiso de transferencia y no lo limita a ninguna IP, por lo que cualquiera puede realizarla. Mientras tanto, ns2 tiene bloqueadas las transferencias a cualquier IP por lo que nadie podría realizarla.

### 3.4. Sin transferencia: fuerza bruta e inversa contra `ns2` (fase D)  

> Evidencias en capturas 13 y 14

| Técnica | Comando | N.º de nombres | Nombres que **solo** encontró esta técnica |
|---|---|---|---|
| Fuerza bruta (diccionario de 20 palabras) | dnsrecon -d drupalia.lab -D diccionario.txt -t brt -n 172.30.2.54 | 11 | Encuentra resultados como dev, intranet y autodiscover |
| Resolución inversa (`172.30.2.0/24`) | dnsrecon -d drupalia.lab -r 172.30.2.0/24 -t rvl -n 172.30.2.54 | 8 | Encuentra únicamente legacy-crm |
| Transferencia (referencia) | — | 10 | Ninguno, todos aparecen también mediante fuerza bruta |

**Conclusión de la comparación:**  
A la hora de usar fuerza bruta tenemos la capacidad de encontrar servidores que no encontraríamos de normal debido a usar un diccionario con distintas posibilidades, mientras que la resolución inversa nos dará resultados básicos o antiguos

### 3.5. El rastro que hemos dejado (fase E)  

> Comprobación en captura 15

| Técnica | ¿Deja huella en los servidores del cliente? | Línea de log que lo demuestra (si la hay) | Nivel (pasivo / semipasivo / activo) |
|---|---|---|---|
| whois | No | - | Pasivo |
| AXFR a `ns1` | Si | Saldrá con líneas Client transfer started | Activo |
| AXFR rechazada en `ns2` | Si | Saldrá rechazado con líneas Client transfer denied | Activo |
| Fuerza bruta | Si | En los logs saldrá en las líneas con NXDOMAIN | Activo |

---

## 4. Información de la web (Sesión 02, fase F)

| Comando o acción | Qué esperamos | Qué ha salido (lo importante) | Captura |
|---|---|---|---|
| Descarga del sitio, `wget -r http://www.drupalia.lab/` | Esperamos descargar una copia espejo de los archivos del sitio | Hemos obtenido todas las carpetas y archivos del servidor | n.º 16 |
| Búsqueda de comentarios y metadatos HTML, `cat index.html` | Esperamos encontrar información oculta en comentarios | Hemos encontrado un comentario que indica la existencia del dominio dev.drupalia.lab; además de una etiqueta de metadatos que indica el uso del generador Drupal versión 7 (vulnerable) | n.º 17 |
| Inspección de robots.txt; rutas listadas con su código HTTP, `cat robots.txt` | [Obtener el archivo robots.txt ] | [Hemos obtenido la dirección /privado, /copias /admin, copias da error 403, admin 404 y el único accesible es privado ] | n.º 18 |
| Repetición con sitios virtuales descubiertos en el DNS `wget -r http://dev.drupalia.lab/` y `wget -r http://vpn.drupalia.lab/` | Esperamos descargar copias de los servidores virtuales y analizarlos | Hemos obtenido los archivos de dev.drupalia.lab y vpn.drupalia.lab; 'vpn' era una copia exacta del original, mientras que 'dev' apenas tenía contenido, más allá de una flag. | n.º 19 |
| Inspección de `equipo.html` (en navegador) | Encontrar información sobre los miembros de la empresa | Nombre, puesto y correo de 4 miembros | n.º 27 |

**Tecnología y versión identificadas:** Drupal 7 · **¿Dónde?** Etiqueta `meta` del archivo de la página (index.html).  
**¿Por qué `robots.txt` no protege nada?**  
El archivo robots.txt no es una norma o sistema que proteja al servidor de ataques, es un acuerdo voluntario con el sistema para que este no indexe las subcarpetas sensibles de un servidor. Además, el propio hecho de añadir rutas sensibles al archivo puede tener el efecto contrario y darlas a conocer a externos que lo inspeccionen.

---

## 5. Archivos y metadatos (Sesión 02, fase G)

| Fichero | Tipo real (`file`) | Metadatos relevantes | ¿Qué revela sobre la empresa? | Captura |
|---|---|---|---|---|
| `memoria-anual-2025.pdf` | pdf | El autor es jmorales, se escribió usando Word 2013 | Nos da la versión del programa que usa la empresa | n.º 20-21 |
| `procedimiento-teletrabajo.docx` | Es un docx según file, pero en realidad es un zip | El creador es lortega, fue modificado por `admin.sistemas`, usa la versión 15 de office, nos da la dirección de la plantilla del documento | Nos revela infomación sobre los usuarios y sobre la estructura de directorios, entre otros | n.º 20-21; análisis de contenidos zip en capturas n.º 22-23 |
| `foto-oficina.jpg` | jpeg | Coordenadas de ubicación, nombre, dirección, marca y modelo de la cámara, software de edición, persona que hizo la foto ] | Revela software y ubicación aproximada de la empresas, además de usuarios | n.º 20-21 |

**¿Algún metadato confirma un activo que ya teníais del DNS? ¿Cuál?** [ ]

---

## 6. Buscadores y Shodan (Sesión 02, diseño de consultas)

*El dominio es ficticio y no está indexado: diseñad las consultas que **habrían** encontrado lo que
habéis visto si `drupalia.lab` fuera real.*

| # | Consulta (Google o Shodan) | Qué buscaría | ¿Qué hallazgo vuestro habría encontrado? |
|---|---|---|---|
| 1 | [ site: drupalia.lab insite:"drupal" ] | [ Nos encontraría información relacionada con drupal dentro de las páginas indexadas ] | [ Nos habría encontrado información de las t6ecnologías utilizadas en el servidor  ] |
| 2 | [ site: drupalia.lab ext:sql OR ext:bak OR ext:zip] | [ Nos buscaría archivos con extensión mysql o copias de seguridad expuestos a la red ] | [ No nos habría ayudado, ya que los únicos archivos que hemos encontrado tenían extensión txt ] |
| 3 | [ site: drupalia.lab inurl:/user/login] | [ Nos debería encontrar páginas de inicio de sesión indexadas ] | [ No nos habría ayudado a encontrar nada debido a que la página no tiene inicio de sesión ] |
| 4 | [ site: drupalia.lab inurl:CHANGELOG.txt OR inurl:README.txt] | [ Nos debería encontrar archivos por defecto de tecnologías que usa el sistema ] | [ Nos habría ayudado a identificar Drupal  ] |
| 5 | [ site: drupalia.lab inurl:/users/ OR inurl:/sites/all/modules/] | [ Nos debería encontrar si está indexado la carpeta de usuarios o los módulos que usa el sistema ] | [ Nos debería encontrar el módulo de Drupal ] |
| S1 | [Shodan hostname: drupalia.lab] | [ Nos encontraría información acerca de la ubicación y puertos diponibles] | [ Nos hubiese servido para encontrar los sitios virtuales y recger información de manera sencilla ] |
| S2 | [Shodan hostname: drupalia.lab http.component:"Drupal"] | [ Nos encuentra todos los activos del servidor que usan drupal ] | [ Nos hubiese servido para encontrar las tecnologías que usa el servidor además de recolectar información ] |

---

## 7. Personas y filtraciones (Sesión 02, fase H)

### 7.1. Personas e identidades

| Persona | Cargo | Correo (visto o deducido) | Usuario interno | Fuente |
|---|---|---|---|---|
| Juan Morales Diaz | Director técnico | jmorales@drupalia.lab | jmorales | equipo.html |
| Lucia Ortega Ruiz | Responsable de sistemas | lortega@drupalia.lab | lortega ] | equipo.html |
| Ándres Vidal Peña | Desarrollador Web | avidal@drupalia.lab | avidal | equipo.html |
| Carmen Saez Lora | Administración y recursos humanos | csaez@drupalia.lab | csaez | equipo.html |

**Patrón de correo deducido:** Inicial del nombre + primer apellido + @drupalia.lab · **¿En qué os basáis?** Repetición del resto de usuarios

### 7.2. Filtraciones

| Qué se ha filtrado | Dónde | Cómo lo habéis recuperado (comando) | Captura |
|---|---|---|---|
| Credenciales de acceso al servidor y key de la API | Comentario en `config.php`, Archivo recuperado gracias al historial de commits en el directorio `.git` subido accidentalmente al servidor. | `git status` para ver el borrado de varios archivos, `git checkout 2b30` para volver al commit antes del borrado, `cat config.php` para analizar el contenido del archivo php | n.º 24-26 |

**¿Por qué el *commit* que «quitó» el secreto no lo eliminó?**  
Aunque se elimine del sistema de archivos (acción que habría sido válida si no se hubiese subido el directorio .git), ese archivo seguía presente en el historial de commits de git.

### 7.3. Automatización con recon-ng (fase I)

| Paso | Comando | Resultado |
|---|---|---|
| 1.1 | `workspaces create drupalia` | Cambia el prompt al workspace `drupalia` |
| 1.2 | `options set NAMESERVER 172.30.2.54` | Fija `NAMESERVER => 172.30.2.54` |
| 1.3 | `marketplace refresh` | Actualiza el índice del marketplace (`Marketplace index refreshed.`) |
| 1.4 | `marketplace install brute_hosts` | Instala `recon/domains-hosts/brute_hosts` y recarga módulos |
| 1.5 | `db insert domains` (introduciendo texto de comando por error) | Inserta 1 fila (`1 rows affected.`), pero con texto no válido en el campo |
| 1.6 | `options set WORDLIST /ruta/a/diccionario.txt` | Devuelve `Invalid option name.` por no tener el módulo cargado aún |
| 1.7 | `options list` | Muestra las opciones globales y confirma `NAMESERVER => 172.30.2.54` |
| 2.1 | `modules load recon/domains-hosts/brute_hosts` | Carga el módulo y cambia el prompt a `[brute_hosts]` |
| 2.2 | `info` | Muestra información y opciones del módulo (`SOURCE`, `WORDLIST`) |
| 2.3 | `options set SOURCE drupalia.lab` | Fija `SOURCE => drupalia.lab` |
| 2.4 | `options set WORDLIST /home/kali/Desktop/diccionario.txt` | Fija esa ruta en `WORDLIST` |
| 2.5 | `run` | Error `[Errno 2] No such file or directory: '/home/kali/Desktop/diccionario.txt'` |
| 3.1 | `!find /home/kali -maxdepth 4 -iname "*diccionario*" 2>/dev/null` | Localiza `/home/kali/Desktop/diccionario.txt` (y un `.py` en `practica_passwords`) |
| 3.2 | Siguiente ejecución prevista (bloqueada por caída de la VM) | No pudo ejecutarse porque la máquina explotó/dejó de responder tras localizar el diccionario |

**¿Qué aportó recon-ng frente al trabajo manual? ¿Qué no encontró?** [ ]
* **Qué aporta frente al trabajo manual:**
  * **Rapidez y automatización:** Prueba decenas o cientos de subdominios de golpe mediante diccionarios, en lugar de consultarlos uno a uno manualmente.
  * **Orden e informes:** Guarda todos los hosts e IPs en una base de datos dentro del *workspace* y permite generar un informe HTML automático.
* **Qué no encuentra:**
  * **Subdominios que no estén en el diccionario:** Si un subdominio tiene un nombre que no aparece en `diccionario.txt`, no lo detecta.
  * **Rutas web internas ni vulnerabilidades:** Solo descubre nombres de host/subdominios DNS, pero no revisa directorios ocultos de la web (`robots.txt`), metadatos de documentos ni repositorios `.git` expuestos.
---

## 8. Mapa de activos consolidado

Unid todo lo descubierto en las dos sesiones.

| Activo (nombre / ruta / persona) | IP o ubicación | Pública o interna | Qué es | Fuente(s) | Interés para un atacante |
|---|---|---|---|---|---|
| www.drupalia.lab | 172.30.2.80 | Pública | Servidor principal de la empresa | "Público" (dado al inicio del lab) | Media |
| ns1.drupalia.lab | 172.30.2.53 | Interna | Servidor de nombre de la empresa | Análisis DNS | Alta |
| ns2.drupalia.lab | 172.30.2.54 | Interna | Servidor de nombre secundario de la empresa | Análisis DNS | Baja, transferencia no permitida |
| dev.drupalia.lab | 172.30.2.80 | Interna | Servidor virtual alternativo para desarrollo | Análisis DNS, también comentado en varios archivos | Baja, pocos contenidos |
| vpn.drupalia.lab | 172.30.2.90 | Interna | Servidor virtual alternativo para uso con vpn de empresa | Análisis DNS, también comentado en varios archivos | Media |
| voip.drupalia.lab | 172.30.2.95 | Interna | Servidor virtual alternativo de la empresa | Análisis DNS | Baja |
| corp.drupalia.lab | 172.30.2.53 | Interna | Servidor interno de la empresa | Análisis DNS | Media |
| mail.drupalia.lab | 172.30.2.25 | Pública | Servidor de correo de la empresa | Análisis DNS | Media |
| mx-backup.drupalia.lab | 172.30.2.26 | Pública | Servidor de correo secundario de la empresa | Análisis DNS | Media |
| intranet.drupalia.lab | 10.20.0.15 | Interna | Red interna de la empresa | Análisis DNS | Baja |
| `config.php` | `www.drupalia.lab/config.php` | Interna | Credenciales de acceso al servidor | Descarga de los archivos del servidor | Alta |
| Juan Morales Díaz |  | Pública | Director técnico | `equipo.html` | Medio |
| Lucía Ortega Ruiz |  | Pública | Responsable de Sistemas | `equipo.html` | Medio |
| Andrés Vidal Peña |  | Pública | Desarrollador web | `equipo.html` | Medio |
| Carmen Sáez Lora |  | Pública | Administración y RR.HH. | `equipo.html` | Medio |

**Cadena de pistas** (cómo un hallazgo os llevó al siguiente):

```mermaid
flowchart LR
    A["www.drupalia.lab"] --> H["ns2.drupalia.lab"]
    A["www.drupalia.lab"] --> B["ns1.drupalia.lab"]
        B --> C["corp.drupalia.lab"]
        B --> D["dev.drupalia.lab"]
        B --> E["vpn.drupalia.lab"]
        B --> F["mail.drupalia.lab"]
        B --> G["mx-backup.drupalia.lab"]

    A["www.drupalia.lab"] --> I["index.html"]
    A["www.drupalia.lab"] --> J["robots.txt"]
        J["robots.txt"] --> K["www.drupalia.lab/privado"]
        J["robots.txt"] --> L["www.drupalia.lab/copias"]
        J["robots.txt"] --> M["www.drupalia.lab/admin"]

    A["www.drupalia.lab"] --> N["www.drupalia.lab/.git"]
        N["www.drupalia.lab"] --> O["www.drupalia.lab/config.php"]
            O["www.drupalia.lab/config.php"] --> P["*Credenciales de Acceso al Servidor*"]

    A["www.drupalia.lab"] --> Q["equipo.html"]
        Q["equipo.html"] --> I["*Información sobre miembros, cargos, correos...*"]

```

---

## 9. Hallazgos y recomendaciones

| # | Fallo encontrado | Por qué existe (causa) | Gravedad | Cómo corregirlo | Cómo comprobar que está corregido |
|---|---|---|---|---|---|
| 1 | Transferencia de zona permitida a todas las IPs en `ns1` | Configuración incorrecta del DNS | Grave | Cambiar la configuración en `/etc/named.conf` para permitir la transferencia solo desde las direcciones deseadas: `allow-transfer { *servidores* };` | `dig @172.30.2.53 drupalia.lab AXFR` desde una IP no permitda da error |
| 2 | Subida del directorio `.git`, con todo el historial de commits presente | Falta de revisión antes de publicar | Alta| Eliminar el directorio del servidor, mantenerlo solo local | `find .git` en el directorio raíz del servidor no devuelve nada |
| 3 | Comentarios HTML con información privada como la estructura de directorios o servidores virtuales | Falta de revisión antes de publicar | Media | Eliminar los comentarios | `curl -s http://www.drupalia.lab \| grep "<!--"` no devuelve nada |

---

## 10. Conclusiones

Un atacante con acceso a toda esta información tendría múltiples vectores de ataques con fines distintos. Uno de los hallazgos más graves es la presencia de las credenciales del servidor en un archivo '.php' rescatado mediante el repositorio de git. Gracias a esas credenciales un atacante podría manipular a su antojo el servidor, ya sea alterando la información, tirando el servicio, 'secuestrando' la información...  
Otro hallazgo muy destacable es el de la información **personal** sobre los trabajadores en los metadatos de algunos archivos, ya que esto no solo pone en peligro a la empresa sino a los propios trabajadores a nivel individual. Podrían realizarse ataques de *spear phishing* (es decir, phishing personalizado para alguien en concreto) ya sea a motivo personal o empresarial, blackmail con información privada, o hasta ataques físicos, ya que en algunos de los metadatos aparecen incluso ubicaciones físicas, como en los de la imagen JPEG.

---

## 11. Uso de la IA

Cada integrante añade al menos una fila.

| Quién | Qué preguntamos | Qué aprendimos | ¿La IA se equivocó? ¿Cómo lo comprobamos? |
|---|---|---|---|
| [ ] | [ ] | [ ] | [ ] |
| [ ] | [ ] | [ ] | [ ] |
| [ ] | [ ] | [ ] | [ ] |

**¿Qué datos del cliente **no** pegasteis en la IA y por qué?** [ ]

---

## Antes de entregar

- [ ] Todos los apartados tienen al menos una evidencia (comando + salida + captura).
- [ ] El mapa de activos indica la fuente de cada activo.
- [ ] Cada fallo tiene causa, gravedad, corrección y forma de comprobarlo.
- [ ] Las credenciales están enmascaradas en el resumen y no se han probado.
- [ ] Está escrito el resumen ejecutivo y las conclusiones.
- [ ] Cada integrante ha rellenado su fila de IA.
- [ ] Los tres sabemos contar la cadena de pistas (la defensa se sorteó, y puede haber preguntas en la prueba individual).
