# Gravity-SOC

Lightweight distributed SOC platform in Go. Client-server architecture for real-time security monitoring and incident response.

![Go](https://img.shields.io/badge/Go-%3E%3D1.22-00ADD8?style=flat&logo=go)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20ARM-blue)

Centro de Operaciones de Seguridad (SOC) distribuido, ligero y asimetrico.

**¿Es tu primera vez?** Empieza por la [guia facil](docs/GUIA.md): que es, como se lee y que hacer cuando avisa.

## Arquitectura

```
                          Gravity SOC Server (L2)
                          ========================
                          - SQLite WAL (events + correlations)
                          - Motor de correlacion en memoria
                          - Watchdog de sensores
                          - Plazos de conservacion y tope de tamano
                          - API REST + Reportes PDF
                          - Servicio de Windows, systemd o Docker
                          |
              +-----------+-----------+
              |                       |
     Agent L1 (Windows)        Agent L1 (Linux/Pi)
     ==================        ==================
     - Sysmon EventLog         - DNS log tailer
     - wevtutil polling        - Unbound / DNS-spy
     - EventIDs 1,3,6,8,       - Regex IPv4 + IPv6
       10-13,19-22,25          - Alertas DNS
     - Checkpoint atomico      - Backoff exponencial
     - API key auth            - API key auth
              |                       |
              +-----------+-----------+
                          |
                    HTTPS POST + JSON
                    X-API-Key header
```

## Roles de cada componente

### Agent L1 - Windows (Endpoint Sensor)

| Rol | Descripcion |
|-----|-------------|
| Sensor de host | Lee eventos de Sysmon via `wevtutil` (sin CGO) |
| EventIDs cubiertos | 1 (process create), 3 (network), 6 (drivers sin firma), 8 (remote thread), 10 (acceso a lsass), 11 (file), 12/13 (registry), 19-21 (WMI), 22 (DNS), 25 (tampering) |
| Normalizacion | UTF-16 a UTF-8 (conserva acentos), dominios en lowercase |
| Checkpoint | `gravity-datos/sysmon.checkpoint`; solo avanza cuando los eventos estan en disco. Lee por lotes, sin saltos en rafagas, y detecta si vacian el registro |
| Envio | Cola en disco + HTTP POST con backoff exponencial (1s a 30s), API key header |
| Requiere | Sysmon instalado y poder leer su registro: administrador o, mejor, un usuario del grupo «Lectores del registro de eventos» |

El agente tapa las claves que reconoce en las lineas de comandos (`--password x`, `token=x`, `Bearer x`, `https://usuario:clave@...`) antes de guardarlas o enviarlas. No puede reconocerlas todas, y no mira dentro de las ordenes codificadas: trata la base de datos de Gravity como un dato delicado.

### Agent L1 - Linux/Raspberry Pi (Network Sensor)

| Rol | Descripcion |
|-----|-------------|
| Sensor de borde | Tails log DNS (Unbound, Pi-hole/dnsmasq o formato DNS_ALERT) |
| Deteccion | Regex para IPv4 e IPv6, tipos A/AAAA/TXT/CNAME/PTR/MX/SRV/HTTPS/ANY |
| Alertas | Marca `dns_alert` severity=high en las lineas `DNS_ALERT <ip> <dominio> <tipo>` (tambien `client= domain= type=`). Las escribe otro programa: el agente no decide que dominio es malicioso |
| Envio | Cola en disco + HTTP POST con backoff exponencial, API key header |
| Requiere | Log DNS accesible (Unbound, Pi-hole, dns-spy) |

### Server L2 (Cerebro Correlador)

| Rol | Descripcion |
|-----|-------------|
| Ingesta | Recibe eventos via `/api/v1/events` con una clave por agente + MaxBytesReader (1MB) |
| Persistencia | SQLite WAL con tablas `events` y `correlations` |
| Correlacion | Empareja `dns_alert` (borde) con `network_dns` (endpoint) por dominio en ventana temporal |
| Alertas consolidadas | Agrupa las repetidas (1 h por defecto) en la tabla `correlations` + webhook opcional con reintentos |
| Watchdog | Sensores `online`, `silent` (>60 s) o `down` (>5 min); no se olvidan al reiniciar |
| Conservacion | Modo personal (ligero, con tope de 200 MB) o empresa (guarda el maximo). Ver [Cuanto se guarda](#cuanto-se-guarda) |
| Reportes | Un PDF por dia, en la pantalla Informes; el de hoy, tambien en `/api/v1/reports/daily.pdf` |
| API REST | Stats, correlaciones, eventos recientes para sec-dashboard |

## Correlacion de eventos

Una alerta puede venir de las listas, de un sensor de red, de los dos, o de lo que hace un programa:

### 1. Listas de dominios maliciosos

El servidor descarga varias listas y compara con ellas cada consulta DNS y cada conexion que envian los agentes. No hace falta ningun otro sensor.

| Lista | Dominios (dic. 2026) | Se comprueba cada | Condiciones |
|-------|----------|-------------------|-------------|
| [HaGeZi Threat Intelligence](https://github.com/hagezi/dns-blocklists), version media | 258.000 | 4 h | GPL-3.0 |
| [CERT Polska](https://cert.pl/en/warning-list/) | 129.000 | 30 min | Uso libre |
| [URLhaus](https://github.com/curbengh/urlhaus-filter), por malware-filter | 3.000 | 6 h | CC0 / MIT |

- **Privacidad**: solo se descargan. La comparacion se hace en el servidor.
- **Repaso**: cuando una lista cambia, se revisan los eventos de los ultimos 7 dias. Muchos dominios se publican horas despues de empezar a usarse.
- **Si una fuente falla**, se sigue con la ultima copia, que se guarda en `gravity-listas/`. Una descarga vacia o recortada se descarta. A las 48 h sin exito, la interfaz lo avisa.
- **Tus dominios**: en la pantalla Deteccion puedes permitir uno que da falsas alarmas o vigilar otro. Lo tuyo manda sobre las listas.
- **Mas listas**: `GRAVITY_LISTAS_EXTRA="nombre=https://direccion;otra=https://direccion"`, con un dominio por linea, formato hosts o adblock. Sirve, por ejemplo, para ThreatFox con tu clave gratuita de abuse.ch.

Phishing.Database no se incluye porque marca `bit.ly`, `sites.google.com` o `amazon.ie`.

### 2. Sensores de red (en memoria)

```
1. Pi Zero detecta DNS_ALERT para "botnet-server.ru" (severity=high)
   -> Se almacena en dnsAlertCache con deadline = now + 10s

2. Windows endpoint hace DNS query a "botnet-server.ru" (Sysmon EventID 22)
   -> Se busca en dnsAlertCache

3. Match dentro de la ventana de 10s, llegue antes la alerta o la consulta
   -> ALERTA CONSOLIDADA L2
   -> Se persiste en tabla correlations (si se repite, suma una vez mas)
   -> La primera vez se envia el webhook, si esta configurado
```

### 3. Comportamiento de los programas

Con el agente de Windows, el servidor busca 68 senales en lo que hacen los programas: un documento que abre una consola, una orden de PowerShell escondida, un programa que se hace pasar por otro de Windows, robo de contrasenas, borrado de copias de seguridad, ficheros que se cifran en masa, alguien que intenta parar Sysmon o Gravity... La lista completa, con su tecnica de [MITRE ATT&CK](https://attack.mitre.org), esta en la pantalla Deteccion y en `gravity-server reglas`.

- **Suma indicios.** Cada senal pesa unos puntos y se juntan las de una misma cadena de programas durante 30 minutos. Desde 60 puntos hay alerta media; desde 100, alta; desde 150, critica. Las medias se ven en la interfaz, pero no se mandan al webhook.
- **Descifra** las ordenes de PowerShell en base64, tambien si una lleva otra dentro, y ensena lo que hacen.
- **Cuenta la historia**: quien abrio a quien, que hizo despues y por que preocupa.
- **Aprende de ti**: «Es normal, no avisar mas» calla esa tarea por esos indicios, aunque cambien sus fechas o numeros. Si hace algo mas, o si el programa cambia y esta en una carpeta donde escribe cualquiera, vuelve a avisar.
- **Se puede medir antes**: `gravity-server reglas medir` pasa las reglas por lo ya guardado y dice cuanto habrian avisado, sin crear alertas.

**Gravity avisa, no bloquea.** Complementa al antivirus y al cortafuegos, no los sustituye. Solo ve lo que Sysmon registra: `gravity-sysmon.xml` activa lo necesario para todas las senales. Un ataque nuevo que no se parezca a nada conocido puede pasar sin aviso.

### 4. Historico (SQL)

La tabla `correlations` guarda todas las alertas consolidadas con:
- Timestamp
- Dominio
- Endpoint host + IP
- Proceso culpable + GUID
- Agent ID
- Ultima vez vista y numero de veces

Consultable via `/api/v1/correlations` o usada en el reporte PDF diario.

## Instalacion

Cada paquete lleva el servidor, el agente y un `LEEME.txt`. Se crean con `cd gravity-soc-comun && go run ./empaquetar -version 3.0.0` y quedan en `dist/`, con sus huellas SHA-256.

### Windows

1. Extrae el `.zip` y abre `INSTALAR.cmd`. Pide permiso de administrador y hace tres preguntas.
2. Guarda la contrasena que aparece y abre la direccion que indica.

Para vigilar ese equipo tiene que estar Sysmon instalado: Gravity no lo instala ni lo cambia. Los programas no llevan firma digital, asi que Windows puede avisar al abrirlos: compara antes la huella del `.zip` con la de `SHA256SUMS.txt`.

### Linux y Raspberry Pi (con systemd)

```bash
tar xzf gravity-soc-*-linux-arm64.tar.gz && cd gravity-soc-*-linux-arm64
sudo ./gravity-server instalar
```

### Vigilar otros equipos

Al instalar el servidor, elige «Tambien otros de mi red». Despues, en la pantalla **Sensores**, da de alta el equipo, copia los datos y pegalos en el instalador del agente (`INSTALAR SOLO EL AGENTE.cmd` o `sudo ./gravity-agent instalar`). Antes de instalar nada comprueba que el servidor responde, que es el tuyo y que acepta la clave.

### Avisos en el escritorio (Windows)

`gravity-avisos.exe`, del paquete de Windows, avisa aunque el navegador este cerrado:

1. En **Sensores**, crea una clave de tipo «Avisos en mi PC (Windows)» y pulsa Copiar.
2. Abre `gravity-avisos.exe`. Lee los datos del portapapeles, comprueba la conexion y lo vacia.

Con una alerta alta o critica saca una ventana con sonido, siempre a la vista, y la repite cada 5 minutos hasta que alguien la revisa. Las medias son un mensaje, una vez. Tambien dice si un equipo deja de enviar o si el servidor no responde. Crea el acceso directo «Gravity SOC» en el escritorio y arranca al iniciar sesion, con la cuenta de quien lo usa y sin administrador.

Su clave solo sirve para preguntar que hay sin revisar, y se guarda cifrada con la cuenta de Windows (DPAPI). Fuera de ese equipo, o en Linux, usa el [webhook](#webhook-a-sec-dashboard).

### Que hace el instalador

| | Windows | Linux |
|---|---|---|
| Servicios, que arrancan solos | `GravityServidor`, `GravityAgente` | `gravity-servidor`, `gravity-agente` |
| Cuenta sin privilegios | `NT SERVICE\GravityServidor`, `NT SERVICE\GravityAgente` | `gravity-servidor`, `gravity-agente` |
| Programas | `C:\Program Files\Gravity SOC` | `/usr/local/bin` |
| Configuracion | `C:\ProgramData\Gravity SOC\*.env` | `/etc/gravity-soc/*.env` |
| Datos | `C:\ProgramData\Gravity SOC` | `/var/lib/gravity-soc` |
| Cortafuegos | Abre el puerto en redes privadas, solo si vigilas otros equipos | No lo toca |

El agente de Windows no es administrador: su cuenta entra en el grupo «Lectores del registro de eventos». Si algo falla a mitad, se deshace.

```bash
gravity-server estado                 # en marcha o no, y donde esta cada cosa
gravity-server instalar               # sobre una instalacion: dice las dos versiones, actualiza y conserva todo
gravity-server desinstalar            # pregunta si tambien borra los datos
gravity-server instalar --si --red    # sin preguntas; --modo, --puerto, --usuario, --sin-agente
```

Tras cambiar un fichero de configuracion, reinicia el servicio.

### Docker (solo el servidor)

```bash
docker build -t gravity-soc-server .
docker run -d --restart unless-stopped -p 8443:8443 -v gravity-data:/app/data --name gravity gravity-soc-server
docker exec gravity gravity-server usuario crear ana
```

### Sin instalar

`make` deja los programas en `bin/`. La configuracion sale de las variables de entorno, del fichero que diga `GRAVITY_CONFIG` o de un `.env` en la misma carpeta que el programa (copia `.env.example`). Las variables de entorno mandan.

## Endpoints API

| Ruta | Metodo | Descripcion |
|------|--------|-------------|
| `/api/v1/events` | POST | Ingesta de eventos (agentes L1) |
| `/api/v1/avisos` | GET | Alertas sin revisar y sensores caidos, solo con una clave de avisos |
| `/api/v1/health` | GET | Health check del servidor |
| `/api/v1/stats` | GET | Estadisticas diarias + estado de agentes |
| `/api/v1/correlations` | GET | Correlaciones confirmadas (JSON) |
| `/api/v1/events/recent` | GET | Ultimos N eventos (default 50) |
| `/api/v1/reports/daily` | GET | Generar reporte PDF en el servidor |
| `/api/v1/reports/daily.pdf` | GET | Descargar el reporte PDF de hoy |

Todas las rutas excepto `/health` requieren la cabecera `X-API-Key`. Si no hay ninguna clave, se rechaza todo.

## Interfaz web

![Resumen con la actividad de cada sensor en 24 horas](docs/img/resumen.png)

Va dentro del servidor y no carga nada de internet. El primer usuario se crea en el equipo del servidor; la contrasena se muestra una vez y se puede cambiar dentro:

```bash
./gravity-server usuario crear ana
```

Despues, abre `https://ip-del-servidor:8443`. Con el certificado que crea Gravity el navegador avisa de que no lo conoce: es lo esperado. Antes de aceptarlo, comprueba que es el tuyo comparando la huella SHA-256 de la **clave publica** con la de `./gravity-server huella`.

- **Resumen**: que ha pasado en cada sensor y, en rayado, cuando no habia nadie mirando.
- **Alertas**: que equipo, que programa y que ocurrio alrededor. Se marcan en curso, cerradas o falso positivo, con notas. Si una amenaza cerrada vuelve, abre otra alerta.
- **Eventos**: busqueda por sensor, tipo, gravedad, fecha o texto, y exportacion a CSV.
- **Deteccion**: estado de cada lista de dominios maliciosos, tus dominios permitidos o vigilados, los comportamientos que se buscan y lo que has dado por normal.
- **Informes**: un PDF por dia, y cuanto ocupa y cuanto dura lo guardado.
- **Sensores**: alta de equipos con los datos listos para copiar, y anulacion de claves.
- **Guia**: como funciona, que hacer con cada alerta, tres casos inventados para practicar y un recorrido por las pantallas.

Todas se actualizan solas. El boton «En directo» las pausa, y avisa si se pierde la conexion.

![Guia interactiva](docs/img/guia.png)

![Detalle de una alerta](docs/img/alerta.png)

Las capturas llevan datos inventados. Letra: Atkinson Hyperlegible (SIL OFL 1.1), que distingue bien `l`, `1`, `I`, `O` y `0` en los dominios.

## Cuanto se guarda

| | `GRAVITY_MODE=personal` (por defecto) | `GRAVITY_MODE=empresa` |
|---|---|---|
| Detalle de cada evento | 24 horas | 1 ano |
| Consultas DNS, conexiones y eventos poco comunes | 7 dias | 1 ano |
| Alertas, sus pruebas e informes diarios | 90 dias | 3 anos |
| Eventos identicos | Una linea cada 10 minutos, con cuantas veces y hasta cuando | Cada uno por separado |
| Tope de la base de datos | 200 MB | Sin tope: vigila el disco |

- **Con tope**, al acercarse se borra primero el detalle mas antiguo. Las alertas y los eventos que las explican no se borran por espacio. La interfaz avisa si se ha recortado.
- **El informe de un dia** se puede descargar aunque su detalle ya no este: usa recuentos que se guardan aparte.
- **El espacio vuelve al disco** al borrar.
- `GRAVITY_RETENTION_DAYS`, `GRAVITY_ALERT_DAYS` y `GRAVITY_DB_MAX_MB` cambian los valores del modo. Con un valor que no se entiende, el servidor no arranca: es mejor que borrar de mas.

**Al pasar de una version anterior**, que guardaba 30 dias, el modo personal borra en el primer arranque el detalle de mas de 24 horas. Para conservarlo, arranca con `GRAVITY_RETENTION_DAYS=30` y un tope suficiente, o en modo empresa. La primera limpieza necesita por un momento tanto sitio libre como ocupe la base de datos.

## Claves

Cada agente tiene la suya, y se puede anular sin tocar las demas:

```bash
# En el equipo del servidor, con el mismo GRAVITY_DB_PATH. No hace falta reiniciarlo
./gravity-server clave crear agente pc-oficina    # solo envia eventos, y siempre como "pc-oficina"
./gravity-server clave crear lectura panel        # solo consulta la API
./gravity-server clave crear avisos mi-pc         # solo sabe que hay sin revisar
./gravity-server clave lista
./gravity-server clave anular pc-oficina          # deja de servir al momento
```

La clave se muestra una sola vez; en la base de datos solo queda su SHA-256. En cada agente se pone en `GRAVITY_API_KEY`. El sensor aparece con el nombre de su clave, diga lo que diga el evento.

`GRAVITY_API_KEY` en el **servidor** sigue funcionando como clave maestra (envia y consulta, con cualquier nombre) para pasar de la 2.0 poco a poco. Cuando cada agente tenga la suya, quitala.

## Cifrado

La primera vez, el servidor crea su certificado en `gravity-tls/`, junto a la base de datos, y escribe su huella en el registro. Tambien se puede pedir:

```bash
./gravity-server huella
```

Esa huella se copia en `GRAVITY_SERVER_FINGERPRINT` de cada agente. Si otro equipo se hace pasar por el servidor, el agente no le envia nada: guarda los eventos y lo cuenta en su registro. Haz copia de `gravity-tls/`: si se pierde, hay una huella nueva y hay que cambiarla en todos los agentes.

Con un certificado propio (`GRAVITY_TLS_CERT` y `GRAVITY_TLS_KEY`, por ejemplo de `tailscale cert`) no hace falta huella. Al renovarlo hay que reiniciar el servidor.

**Al pasar de una version anterior**, cambia `http://` por `https://` en los agentes. Mientras no se cambie, los eventos esperan en su cola.

## Integracion con sec-dashboard / Splunk

### Polling desde sec-dashboard

```bash
# cert.pem es una copia de gravity-tls/cert.pem (nunca copies clave.pem)
read -rs CLAVE   # pega una clave de lectura; asi no queda en el historial

# Stats del dia
curl --cacert cert.pem -H "X-API-Key: $CLAVE" https://servidor:8443/api/v1/stats

# Correlaciones confirmadas
curl --cacert cert.pem -H "X-API-Key: $CLAVE" https://servidor:8443/api/v1/correlations

# Eventos recientes
curl --cacert cert.pem -H "X-API-Key: $CLAVE" https://servidor:8443/api/v1/events/recent?limit=100
```

### Webhook a sec-dashboard

```bash
export GRAVITY_WEBHOOK_URL=https://sec.sammideblas.com/api/ingest
```

Cada amenaza nueva envia un POST JSON. Si el destino falla se reintenta hasta 3 veces (2, 10 y 30 s):

```json
{"alert_type":"consolidated_dns_correlation","domain":"malo.example","endpoint":"PC-01 (192.0.2.10)",
 "process":"C:\\ruta\\programa.exe","severity":"critical","timestamp":"2026-01-01T10:00:00Z",
 "text":"Gravity SOC: PC-01 ha consultado el dominio malicioso malo.example"}
```

### Splunk HEC

Los eventos se pueden reenviar a Splunk desde sec-dashboard o con un script:

```bash
# Ejemplo: reenviar correlaciones a Splunk
curl --cacert cert.pem -H "X-API-Key: $CLAVE" https://servidor:8443/api/v1/correlations | \
  curl -H "Authorization: Splunk TOKEN" -d @- https://splunk:8088/services/collector
```

### Si el servidor no responde

Los eventos esperan en `gravity-datos/cola` y se envian en orden cuando vuelve, aunque el agente se reinicie. Con una clave mala (401) tambien esperan: solo se descartan los que el servidor declara invalidos (400, 413, 422). Con la cola llena, el agente de Windows deja de leer Sysmon y sigue despues; el de Linux pierde las lineas nuevas y lo cuenta en su registro.

Tras un corte de luz puede repetirse el ultimo segundo de envios. La correlacion usa la hora de llegada: lo que llega con retraso se guarda, pero puede no correlacionarse.

## Variables de entorno

### Servidor (L2)

| Variable | Default | Descripcion |
|----------|---------|-------------|
| `GRAVITY_CONFIG` | (vacio) | Fichero de configuracion, si no esta instalado como servicio. Sirve tambien para el agente |
| `GRAVITY_PORT` | `:8443` | Puerto de escucha |
| `GRAVITY_DB_PATH` | `./gravity-soc.db` | Ruta SQLite |
| `GRAVITY_API_KEY` | (vacio) | Clave maestra, solo para la transicion desde la 2.0 |
| `GRAVITY_CORRELATION_WINDOW` | `10s` | Ventana de correlacion |
| `GRAVITY_DEDUP_WINDOW` | `1h` | Tiempo en el que una amenaza repetida suma a la que ya existe |
| `GRAVITY_MODE` | `personal` | `personal` o `empresa`. Decide cuanto se guarda |
| `GRAVITY_RETENTION_DAYS` | segun el modo | Dias que se guarda el detalle de los eventos |
| `GRAVITY_ALERT_DAYS` | segun el modo | Dias que se guardan alertas, pruebas e informes |
| `GRAVITY_DB_MAX_MB` | segun el modo | Tope de la base de datos en MB. `0`, sin tope |
| `GRAVITY_WEBHOOK_URL` | (vacio) | Webhook para alertas |
| `GRAVITY_LISTAS` | (vacio) | `off` quita las listas de serie |
| `GRAVITY_REGLAS` | (vacio) | `off` apaga las reglas sobre programas |
| `GRAVITY_SENSIBILIDAD` | `normal` | `alta` avisa desde 40 puntos en vez de 60 |
| `GRAVITY_LISTAS_EXTRA` | (vacio) | Listas de mas: `nombre=https://...;otra=https://...` |
| `GRAVITY_TLS_DIR` | `gravity-tls`, junto a la base de datos | Donde se guarda el certificado que crea Gravity |
| `GRAVITY_TLS_NAMES` | (vacio) | Nombres o IP de mas para ese certificado, separados por comas. Solo al crearlo |
| `GRAVITY_TLS_CERT` / `GRAVITY_TLS_KEY` | (vacio) | Certificado propio |
| `GRAVITY_TLS` | (vacio) | `off` quita el cifrado. Solo para pruebas en el mismo equipo |

### Agente (L1)

| Variable | Default | Descripcion |
|----------|---------|-------------|
| `GRAVITY_SERVER_URL` | `https://127.0.0.1:8443/api/v1/events` | URL del servidor L2 |
| `GRAVITY_SERVER_FINGERPRINT` | (vacio) | Huella del servidor. Vacia, el certificado debe ser de una autoridad reconocida |
| `GRAVITY_API_KEY` | (vacio) | La clave de este agente |
| `GRAVITY_LOG_PATH` | `/var/log/soc_alerts.log` | Log DNS (Linux) |
| `GRAVITY_DATA_DIR` | `gravity-datos` | Carpeta de la cola y del punto de lectura. Una por agente |
| `GRAVITY_QUEUE_MAX_MB` | `200` | Tamano maximo de la cola en disco |

## Requisitos

- Para compilar: Go >= 1.24
- Windows: Sysmon instalado y permiso de administrador para instalar
- Linux: log DNS accesible (Unbound, Pi-hole, dns-spy)
- Raspberry Pi Zero 2 W: ARMv6 (GOARCH=arm)
- Raspberry Pi 5: ARM64 (GOARCH=arm64)

## Licencia

MIT -- ver [LICENSE](LICENSE).

---

## Contacto

- Pagina: [sammideblas.com](https://sammideblas.com)
- Email: analista@sammideblas.com
