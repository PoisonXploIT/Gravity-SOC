# Guía fácil de Gravity SOC

Para quien no trabaja en seguridad, sin dejarse lo importante. La misma guía, interactiva y con casos para practicar, está dentro de Gravity, en **Guía**.

## Qué es

Un SOC es el equipo de personas y programas que vigila los ordenadores de una empresa. Gravity es una versión pequeña, para casa o una oficina: apunta lo que pasa en tus equipos, busca señales de ataque y te avisa.

**Gravity avisa, no bloquea.** Trabaja junto al antivirus y al cortafuegos, no en su lugar.

## Cómo funciona, en cuatro piezas

1. **Sysmon apunta.** Es un programa gratuito de Microsoft. Escribe en un registro de Windows qué programa se abre y quién lo abrió, a dónde se conecta, qué dominios consulta y qué ficheros crea. No decide si algo es malo.
2. **El agente recoge y envía.** Es la parte de Gravity que vive en cada equipo. Lee ese registro, tapa las contraseñas que reconoce y lo manda cifrado al servidor. Si el servidor está apagado, espera y lo envía después.
3. **El servidor compara y decide.** Puede ser una Raspberry Pi. Mira dos cosas:
   - **Dominios:** los compara con listas públicas de sitios maliciosos, que se actualizan solas varias veces al día. La comparación se hace dentro, así que nadie de fuera sabe qué visitas.
   - **Programas:** busca comportamientos sospechosos. Cada uno vale unos puntos, y se suman los de una misma cadena de programas durante 30 minutos.
4. **Tú revisas.** Gravity te cuenta qué pasó, en qué equipo y por qué le preocupa. Tú decides.

### Por qué suma puntos

Una cosa rara suelta casi nunca es un ataque. Varias juntas, sí. Por ejemplo:

| Lo que se ve | Puntos |
| --- | --- |
| Word abre una consola | 100 |
| La consola descarga un programa y lo ejecuta sin guardarlo | 100 |
| Deja algo para arrancar con Windows | 80 |
| La orden iba escondida | 50 |
| Se pidió que no se viera la ventana | 20 |

Desde 60 puntos hay alerta media. Desde 100 es alta y desde 150, crítica. Las señales vienen de [MITRE ATT&CK](https://attack.mitre.org), el catálogo público de técnicas de ataque.

## Evento no es lo mismo que alerta

- Un **evento** es algo que ha pasado. Un Windows normal genera miles al día él solo, y casi todos son inofensivos.
- Una **alerta** es lo que merece que lo mires.

Miles de eventos y ninguna alerta es lo que se espera ver. Algunos tipos de evento suenan mal, como «Acceso a otro proceso», pero los causan a diario el antivirus y el propio Windows.

## Qué hago cuando sale una alerta

1. Ábrela y lee **Por qué avisa**. Mira qué equipo fue y qué programa lo hizo.
2. Pregúntate si lo esperabas. ¿Acabas de instalar algo? ¿Es una tarea que ya conoces?
3. **Si no lo reconoces**, pulsa «Empezar a investigar». Si es alta o crítica, desconecta ese equipo de la red (cable o wifi) mientras miras. No lo apagues: se perdería lo que hay en la memoria.
4. **Si es tuyo y normal**, pulsa «Es normal, no avisar más». Si ese programa hace algo distinto, volverá a avisar.
5. Deja siempre una nota. Dentro de seis meses no te acordarás.

| Botón | Cuándo |
| --- | --- |
| Empezar a investigar | No sabes qué es, o tiene mala pinta |
| Cerrar alerta | Ya está resuelto |
| Es un falso positivo | Gravity se ha equivocado |
| Es normal, no avisar más | Sabes qué programa es y por qué lo hace |
| Permitir este dominio | Conoces ese sitio y está en la lista por error |

## Que te avise con el navegador cerrado

1. En **Sensores**, escribe un nombre como `avisos-mi-pc`, elige «Avisos en mi PC (Windows)» y pulsa **Crear clave**.
2. Pulsa **Copiar**.
3. Abre `gravity-avisos.exe`, que viene en el paquete de Windows, y pulsa «Ya los he copiado».

Se queda junto al reloj y deja **Gravity SOC** en el escritorio. Con una alerta alta o crítica saca una ventana con sonido y la repite cada 5 minutos hasta que la revisas. Las medias son un mensaje, una sola vez.

Si el PC está apagado no puede sonar. Para enterarte fuera de casa, el servidor puede avisar a otro servicio con `GRAVITY_WEBHOOK_URL`.

## Las pantallas

| Pantalla | Para qué |
| --- | --- |
| Resumen | Cómo está todo. Empieza siempre por aquí |
| Alertas | Lo que tienes que revisar |
| Eventos | El detalle de todo, para buscar |
| Sensores | Tus equipos: darlos de alta y ver si siguen enviando |
| Detección | Qué se vigila y qué has dado por normal |
| Informes | Un PDF por día, y cuánto ocupa todo |
| Guía | Esta explicación, con casos para practicar |

Se actualizan solas. Pulsa «En directo» para pausarlas y leer con calma.

## Dudas frecuentes

**Un sensor sale como «Caído».** Lo normal es que el equipo esté apagado o suspendido. Si está encendido, comprueba que el servicio «Gravity SOC Agente» sigue en marcha. Si alguien lo ha parado y no has sido tú, trátalo como una alerta.

**¿Cuánto ocupa?** En modo personal, 200 MB como máximo. Borra primero el detalle más viejo y conserva las alertas 90 días.

**He olvidado la contraseña.** En el equipo del servidor, con Linux: `sudo gravity-server usuario contrasena TU_USUARIO`. Te da una nueva.

**El navegador dice que la conexión no es segura.** El certificado lo ha creado tu propio servidor, así que el navegador no lo conoce. Cómo comprobar que es el tuyo está en el [README](../README.md#interfaz-web).

## Lo que Gravity no puede ver

- Lo que Sysmon no apunta, y los equipos sin agente.
- Los dominios que se consultan con DNS cifrado.
- Un ataque nuevo que no se parezca a nada conocido puede pasar sin aviso.

Por eso siguen haciendo falta el antivirus, las actualizaciones y las copias de seguridad.
