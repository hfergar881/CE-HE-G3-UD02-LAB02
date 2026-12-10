# Plantilla del informe · Laboratorio UD02 (LAB02 · Footprinting de *Drupalia, S. L.*)

**Módulo 5025 · Curso de Especialización en Ciberseguridad**

> **Cómo usarla.** El documentalista la rellena **durante las dos sesiones**, a medida que el equipo
> avanza. Sustituid lo que va entre `[corchetes]`. La estructura sigue la del informe de
> footprinting que propone el libro (actividad 2.15): objetivo, información de dominio, web,
> archivos, buscadores, personas y filtraciones, y conclusiones. Un informe por equipo, entregado
> en Moodle.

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

## 1. Resumen ejecutivo (rellenar al final)

*Cinco o seis frases para la dirección de *Drupalia*, sin tecnicismos: qué se ha analizado, qué
información sensible está al alcance de cualquiera, qué riesgo supone y las tres acciones más
urgentes.*

[ ]

> **Ejemplo de tono (no de contenido):** «Hemos comprobado qué puede averiguar sobre la empresa
> cualquier persona desde Internet, sin entrar en ningún sistema. Hemos obtenido el plano de su red
> interna, los nombres y correos de su personal y una contraseña de su base de datos. Con esta
> información, un atacante podría preparar un ataque muy dirigido. Recomendamos, en primer lugar,
> cambiar esa contraseña hoy mismo.»

---

## 2. Datos y alcance (rellenar al empezar la Sesión 01)

| Campo | Valor |
|---|---|
| Equipo | [3 ] |
| Roles Sesión 01 (Operador / Investigador / Documentalista /Revisor) | [Hugo ] / [Alejandro ] / [ Anjela] / [Rubén] |
| Roles Sesión 02 | [Hugo ] / [Alejandro ] / [ Anjela] /  [Rubén ]|
| Fechas | [ 3/12/26] y [ ] |
| Objetivo | Dominio `drupalia.lab`; servidores `172.30.2.53`, `172.30.2.54` y `172.30.2.80` |
| Permitido | Consultas DNS, AXFR, fuerza bruta e inversa en `172.30.2.0/24`; descarga y análisis del contenido web; recon-ng contra `drupalia.lab`; AXFR a `zonetransfer.me` |
| Prohibido | Otras IP o dominios, escaneo de puertos, uso de credenciales encontradas, denegación de servicio |
| ¿Despliegue correcto (cotejo D1–D4)? | [Sí / No] |

---

## 3. Información de dominio y DNS (Sesión 01)

> **Pregunta de ayuda para la IA:** «Esta es la salida de `dig` para los registros MX, TXT y SRV de
> un dominio [pego fragmento]. ¿Qué servicios y proveedores puedo deducir de ella?»

### 3.1. Anonimato (fase A)

| Comprobación | Resultado | Captura |
|---|---|---|
| IP pública sin Tor | [192.168.122.245 ] | [n.º 2] |
| IP pública con Tor + proxychains | [ 23.128.248.169] | [n.º 3 y 4] |

**¿Qué tráfico **no** queda protegido por `proxychains` y por qué?** [UDP (no establece conexión previa anttes de enviar datos por lo que proxychains lo ignora) ICMP (como opera en la capa 3 proxychains no puede interceptar los paquetes.Tampoco puede interceptar binarios con su SUIDs activos por motivos de seguridad de Linux y dependiendo de la versión de proxychains tampoco podrá detectar ipv6)  ]

### 3.2. whois y registros públicos (fase B)

| Comando | Qué esperamos | Qué ha salido (lo importante) | Qué deducimos | Captura |
|---|---|---|---|---|
| [proxychains whois zonetransfer.me  ] | [información de registro  ] | [información del registro,  ] | [deducimos registrador:mESH Digital Limited
,fecha creación 2011/12/27 (15:34), actualización 2026/08/11(18:57), fecha expiracion 2028-12-27 (15:34) nsztm1.digi.ninja nsztm2.digi.ninja son los nombres de los servidores
 ] | [n.º 5] |
| [dig  @172.30.2.53 drupalia.lab MX drupalia.lab NS drupalia.lab TXT drupalia.lab A +noall +answer , dig @172.30.2.53 _sip._tcp.drupalia.lab SRV] | [obtener los resgitros de drupalia ] | [los registros ] | [ ] | [n.º 6 y 7] |

> **Ejemplo de fila bien rellenada:**
>
> | Comando | Qué esperamos | Qué ha salido | Qué deducimos | Captura |
> |---|---|---|---|---|
> | `dig +short @172.30.2.53 drupalia.lab mx` | Los servidores de correo y su prioridad | `10 mail`, `20 mx-backup` | Dos servidores de correo propios; `mail` es el principal (menor prioridad = preferido) | 4 |

### 3.3. Transferencia de zona (fase C)

| Servidor | Comando | Resultado (¿transfiere? ¿cuántos registros?) | Captura |
|---|---|---|---|
| `zonetransfer.me` | [ dig zonetransfer.me NS +short ] | [Nos da el nombre de los servidores ] | [n.º] |
| `ns2` · `172.30.2.54` | [ dig @172.30.2.54 drupalia.lab AXFR ] | [ Nos debería dar los registros del servidor, pero como en nuestra práctica usamos el ns1 como principal, nos da un error, debe estar caído el servidor para que nos de los registros del servidor  ] | [n.º] |
| `ns1` · `172.30.2.53` | [ dig @172.30.2.53 drupalia.lab AXFR ] | [ Nos da los registros que tiene el servidor ns1 que es el activo en este momento] | [n.º] |
| Otras zonas pedidas | [dig @172.30.2.53 corp.drupalia.lab AXFR] | [ Es una delegación de una subzona que apunta a ns1] | []
||[dig @172.30.2.53 2.30.172.in-addr.arpa AXFR] | [Subzona que apuntan a ns1] | []
||[dig @172.30.2.53 0.20.10.in-addr.arpa AXFR ] | [Subzona que apuntan a ns1, este falla debido a que debería apuntar a un email pero falla  ] | [n.º] |

**¿Por qué un servidor transfiere y el otro no?** [ Esto es debido a que un servidor es el que se encarga de trabajar directamente mientras que el otro está de resguardo ]

### 3.4. Sin transferencia: fuerza bruta e inversa contra `ns2` (fase D)

| Técnica | Comando | N.º de nombres | Nombres que **solo** encontró esta técnica |
|---|---|---|---|
| Fuerza bruta (diccionario de [20] palabras) | [ dnsrecon -d drupalia.lab -D diccionario.txt -t brt -n 172.30.2.54 ] | [ 11 ] | [ Encuentra resultados como dev, intranet y autodiscover ] |
| Resolución inversa (`172.30.2.0/24`) | [dnsrecon -d drupalia.lab -r 172.30.2.0/24 -t rvl -n 172.30.2.54  ] | [ 8 ] | [ Encuentra únicamente legacy-crm ] |
| Transferencia (referencia) | — | [ ] | [ ] |

**Conclusión de la comparación:** [ A la hora de usar fuerza bruta tenemos la capacidad de encontrar servidores que no encontraríamos de normal debido a usar un diccionario con distintas posibilidades, mientras que la resolución inversa nos dará resultados básicos o antiguos]

### 3.5. El rastro que hemos dejado (fase E)

| Técnica | ¿Deja huella en los servidores del cliente? | Línea de log que lo demuestra (si la hay) | Nivel (pasivo / semipasivo / activo) |
|---|---|---|---|
| whois | [No ] | [- ] | [Pasivo ] |
| AXFR a `ns1` | [Si ] | [Si, saldrá con líneas Client transfer started ] | [Activo ] |
| AXFR rechazada en `ns2` | [Si] | [Si, saldrá rechazado con líneas Client transfer denied  ] | [Activo ] |
| Fuerza bruta | [Si ] | [En los logs saldrá en las líneas con NXDOMAIN ] | [Activo ] |

---

## 4. Información de la web (Sesión 02, fase F)

> **Pregunta de ayuda para la IA:** «¿Qué es la cabecera `Host` de HTTP y cómo la usa un servidor
> con varios sitios virtuales?»

| Comando o acción | Qué esperamos | Qué ha salido (lo importante) | Captura |
|---|---|---|---|
| [descarga del sitio] | [ ] | [ ] | [n.º] |
| [búsqueda de comentarios y metadatos HTML] | [ ] | [ ] | [n.º] |
| [`robots.txt` y cada ruta listada, con su código HTTP] | [ ] | [ ] | [n.º] |
| [sitios virtuales descubiertos en el DNS] | [ ] | [ ] | [n.º] |

**Tecnología y versión identificadas:** [ ] · **¿Dónde?** [ ]
**¿Por qué `robots.txt` no protege nada?** [ ]

---

## 5. Archivos y metadatos (Sesión 02, fase G)

| Fichero | Tipo real (`file`) | Metadatos relevantes | ¿Qué revela sobre la empresa? | Captura |
|---|---|---|---|---|
| `memoria-anual-2025.pdf` | [ ] | [ ] | [ ] | [n.º] |
| `procedimiento-teletrabajo.docx` | [ ] | [ ] | [ ] | [n.º] |
| `foto-oficina.jpg` | [ ] | [ ] | [ ] | [n.º] |

**¿Algún metadato confirma un activo que ya teníais del DNS? ¿Cuál?** [ ]

---

## 6. Buscadores y Shodan (Sesión 02, diseño de consultas)

*El dominio es ficticio y no está indexado: diseñad las consultas que **habrían** encontrado lo que
habéis visto si `drupalia.lab` fuera real.*

| # | Consulta (Google o Shodan) | Qué buscaría | ¿Qué hallazgo vuestro habría encontrado? |
|---|---|---|---|
| 1 | [ ] | [ ] | [ ] |
| 2 | [ ] | [ ] | [ ] |
| 3 | [ ] | [ ] | [ ] |
| 4 | [ ] | [ ] | [ ] |
| 5 | [ ] | [ ] | [ ] |
| S1 | [Shodan] | [ ] | [ ] |
| S2 | [Shodan] | [ ] | [ ] |

---

## 7. Personas y filtraciones (Sesión 02, fase H)

### 7.1. Personas e identidades

| Persona | Cargo | Correo (visto o deducido) | Usuario interno | Fuente |
|---|---|---|---|---|
| [ ] | [ ] | [ ] | [ ] | [ ] |

**Patrón de correo deducido:** [ ] · **¿En qué os basáis?** [ ]

### 7.2. Filtraciones

| Qué se ha filtrado | Dónde | Cómo lo habéis recuperado (comando) | Captura |
|---|---|---|---|
| [ ] | [ ] | [ ] | [n.º] |

> Las credenciales se documentan **enmascaradas** en el resumen (por ejemplo, `Dr0p********`) y
> completas solo en la evidencia técnica. **No se prueban.**

**¿Por qué el *commit* que «quitó» el secreto no lo eliminó?** [ ]

### 7.3. Automatización con recon-ng (fase I)

| Paso | Comando | Resultado |
|---|---|---|
| [ ] | [ ] | [ ] |

**¿Qué aportó recon-ng frente al trabajo manual? ¿Qué no encontró?** [ ]

---

## 8. Mapa de activos consolidado

Unid todo lo descubierto en las dos sesiones.

| Activo (nombre / ruta / persona) | IP o ubicación | Pública o interna | Qué es | Fuente(s) | Interés para un atacante |
|---|---|---|---|---|---|
| [ ] | [ ] | [ ] | [ ] | [ ] | [Alto / Medio / Bajo] |

**Cadena de pistas** (cómo un hallazgo os llevó al siguiente):

```mermaid
flowchart LR
    A["[hallazgo]"] --> B["[hallazgo]"] --> C["[hallazgo]"] --> D["[hallazgo]"]
```

---

## 9. Hallazgos y recomendaciones

Un hallazgo es **un fallo del cliente**, no lo que habéis hecho vosotros. Una fila por fallo,
ordenadas de mayor a menor gravedad.

| # | Fallo encontrado | Por qué existe (causa) | Gravedad | Cómo corregirlo | Cómo comprobar que está corregido |
|---|---|---|---|---|---|
| 1 | [ ] | [ ] | [Crítica / Alta / Media / Baja] | [ ] | [ ] |
| 2 | [ ] | [ ] | [ ] | [ ] | [ ] |

> **Ejemplo:**
>
> | # | Fallo | Causa | Gravedad | Cómo corregirlo | Cómo comprobarlo |
> |---|---|---|---|---|---|
> | 3 | El servidor web publica comentarios HTML con nombres de sitios internos y rutas | No se revisa el código antes de pasar a producción | Media | Eliminar comentarios en el proceso de publicación; revisar las plantillas | `curl -s http://www.drupalia.lab \| grep "<!--"` no devuelve nada |
>
> ❌ Evitad «Mejorar la seguridad del DNS» o «Hemos encontrado una flag».

---

## 10. Conclusiones

*¿Qué riesgo global supone la información expuesta? ¿Qué podría hacer un atacante con ella en las
siguientes fases (enumeración, ingeniería social, explotación)? ¿Qué os ha sorprendido?*

[ ]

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
