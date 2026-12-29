// La guia: como funciona Gravity, casos para practicar y un recorrido por las
// pantallas de verdad. Los casos son inventados y no tocan los datos.

const CAMINO = [
  ['Sysmon', 'apunta', 'Sysmon es un programa gratuito de Microsoft. Escribe en un registro de Windows lo que pasa: qué programa se abre y quién lo abrió, a dónde se conecta, qué dominios consulta y qué ficheros crea.',
    'No decide si algo es malo. Es como la cámara de un pasillo: graba, pero no avisa.'],
  ['El agente', 'recoge y envía', 'Es la parte de Gravity que vive en cada equipo. Lee ese registro, tapa las contraseñas que reconoce y lo envía cifrado al servidor.',
    'Si el servidor está apagado, guarda los eventos en disco y los manda después, en orden. No necesita ser administrador.'],
  ['El servidor', 'compara y decide', 'Compara los dominios con listas de sitios maliciosos, que se actualizan solas varias veces al día. Y mira qué hacen los programas: cada señal rara suma puntos.',
    'Una sola cosa rara casi nunca avisa. Varias juntas, en la misma cadena de programas, sí: desde 60 puntos hay alerta, desde 100 es alta y desde 150, crítica.'],
  ['Tú', 'revisas', 'Gravity te enseña qué pasó, en qué equipo y por qué le preocupa. Tú decides si es un ataque o algo normal de tu día a día.',
    'Gravity avisa, no bloquea. Trabaja junto al antivirus y al cortafuegos, no en su lugar.'],
];

const CASOS = [
  { titulo: 'Una factura abre una consola', equipo: 'pc-oficina, con el usuario ana, a las 10:42', cadena: ['explorer.exe', 'WINWORD.EXE', 'powershell.exe'],
    hechos: ['Word ha abierto PowerShell, con la ventana escondida.', 'La orden venía escondida. Descifrada, baja un programa de internet y lo ejecuta.', 'Después ha creado un fichero para arrancar con Windows.'],
    opciones: [['Cerrarla: Word se usa todos los días', 'No es buena idea. Word se usa a diario, pero no abre consolas escondidas. Esto es justo lo que hace un documento con trampa.'],
      ['Empezar a investigar y desconectar el equipo de la red', 'Eso es. Quita el cable o el wifi para que no siga, no lo apagues y pregunta a Ana qué documento abrió. Marca la alerta «En curso» y apunta lo que vayas haciendo.', true],
      ['«Es normal, no avisar más»', 'Cuidado: eso callaría este mismo aviso la próxima vez. Úsalo solo cuando sepas qué programa es y por qué lo hace.']] },
  { titulo: 'Tu programa de copias de seguridad', equipo: 'servidor-casa, a las 3:00', cadena: ['services.exe', 'copias.exe', 'powershell.exe'],
    hechos: ['Un programa de Archivos de programa abre PowerShell con la ventana escondida.', 'Pasa todas las noches a la misma hora.', 'Lo instalaste tú la semana pasada, y la orden solo copia carpetas a tu disco externo.'],
    opciones: [['«Es normal, no avisar más», con una nota', 'Eso es. Sabes qué es, quién lo puso y qué hace. Escribe el motivo en la nota: dentro de seis meses lo agradecerás. Si el programa empieza a hacer algo distinto, volverá a avisar.', true],
      ['Dejar la alerta sin tocar', 'Volverá a salir cada noche y acabarás sin mirar ninguna. Las alertas repetidas esconden las importantes.'],
      ['Desinstalar Sysmon para que deje de avisar', 'Dejarías ese equipo sin vigilancia. Es lo primero que intentaría un atacante.']] },
  { titulo: 'Un dominio de una lista negra', equipo: 'portatil-ana, con el navegador, a las 18:15', cadena: ['brave.exe', 'paquete-retenido.invalid'],
    hechos: ['El dominio está en dos listas de sitios que roban datos.', 'Se ha consultado una sola vez.', 'Ana dice que pulsó en un SMS sobre un paquete, vio algo raro y cerró la página sin escribir nada.'],
    opciones: [['Permitir este dominio', 'No: dejaría de avisar en todos los equipos. Permitir es para sitios que conoces y que están en la lista por error.'],
      ['Mirar qué hizo el equipo después y cerrarla con una nota', 'Eso es. Pulsa «Ver todo lo que hizo el equipo». Si no se descargó ni abrió nada, ciérrala y apunta lo que te contó Ana. Si hubiera escrito su contraseña, tendría que cambiarla ya.', true],
      ['Marcarla como falso positivo', 'No lo es. El dominio era malo de verdad, aunque no llegara a pasar nada. «Falso positivo» es para cuando Gravity se equivoca.']] },
];

const DUDAS = [
  ['Ha salido una alerta. ¿Qué hago?', ['Ábrela y lee «Por qué avisa». Mira en qué equipo fue y qué programa lo hizo.', 'Pregúntate si esperabas eso: ¿acabas de instalar algo?, ¿es una tarea que ya conoces?', 'Si no lo reconoces, pulsa «Empezar a investigar». Si es alta o crítica, desconecta ese equipo de la red mientras miras, sin apagarlo.', 'Si lo reconoces y es tuyo, usa «Es normal, no avisar más». Si ya está resuelto, «Cerrar alerta». Deja siempre una nota.']],
  ['¿Cómo me entero si cierro el navegador?', ['En Sensores, crea una clave y elige «Avisos en mi PC (Windows)».', 'Pulsa Copiar y abre gravity-avisos.exe, que viene en el paquete de Windows.', 'Se queda junto al reloj. Con una alerta alta o crítica saca una ventana con sonido y la repite cada 5 minutos hasta que la revisas. Las medias son solo un mensaje.', 'Para enterarte fuera de casa, el servidor puede avisar a otro servicio con GRAVITY_WEBHOOK_URL.']],
  ['Un sensor sale como «Caído»', ['Lo normal es que el equipo esté apagado o suspendido. Al encenderlo vuelve solo y no se pierde lo guardado.', 'Si está encendido, comprueba en ese equipo que el servicio «Gravity SOC Agente» sigue en marcha.', 'Si alguien lo ha parado y no has sido tú, trátalo como una alerta: es lo primero que hace un atacante.']],
  ['¿Por qué hay miles de eventos y ninguna alerta?', ['Es lo que se espera. Un Windows abre cientos de programas por hora él solo.', 'Los eventos son todo lo que pasa. Las alertas, solo lo que preocupa.', 'Algunos tipos de evento suenan mal, como «Acceso a otro proceso», pero los causan a diario el antivirus y el propio Windows.']],
  ['¿Cuánto ocupa y cuándo se borra?', ['En Informes tienes el espacio y los plazos. En modo personal nunca pasa del tope: borra primero el detalle más viejo.', 'Las alertas, con sus pruebas, y los informes diarios se conservan mucho más tiempo que el detalle.']],
  ['¿Qué no puede ver Gravity?', ['Lo que Sysmon no apunta, los equipos sin agente y los dominios que se consultan con DNS cifrado.', 'Un ataque nuevo que no se parezca a nada conocido puede pasar sin aviso. Por eso siguen haciendo falta el antivirus, las actualizaciones y las copias de seguridad.']],
];

const PALABRAS = [
  ['Evento', 'Algo que ha pasado en un equipo: se abre un programa, se consulta un dominio. La inmensa mayoría son normales.'],
  ['Alerta', 'Un aviso de Gravity de que algo merece que lo mires.'],
  ['Falso positivo', 'Una alerta equivocada: lo que señala no era malo.'],
  ['Indicio', 'Una señal sospechosa. Cada una vale unos puntos y se suman.'],
  ['MITRE ATT&CK', 'El catálogo público de técnicas de ataque. Los códigos como T1059 llevan a su explicación.'],
  ['Dominio', 'El nombre de un sitio de internet, como ejemplo.com.'],
  ['Hash', 'La huella de un fichero. Si cambia un solo byte, cambia la huella.'],
  ['Webhook', 'Un aviso automático que el servidor manda a otro programa.'],
];

const PASOS = [
  ['resumen', '.titular', 'Empieza siempre por aquí', 'Esta frase resume cómo está todo. Si dice «Sin alertas abiertas» y los sensores están en línea, no hay nada pendiente.'],
  ['resumen', '.franja', 'Las últimas 24 horas', 'Cada barra son 10 minutos de actividad. Los rombos son alertas y las rayas, ratos sin nadie vigilando. Pulsa un tramo para ver qué pasó.'],
  ['alertas', '.lista-alertas', 'Las alertas', 'Lo que tienes que revisar. Cada una pasa de «Nueva» a «En curso» y, al acabar, a «Cerrada» o «Falso positivo».'],
  ['eventos', '.filtros', 'Todos los eventos', 'Aquí está el detalle de todo. No hace falta leerlo: sirve para buscar cuando una alerta te hace una pregunta.'],
  ['sensores', '.caja', 'Tus equipos', 'Da de alta aquí cada equipo que quieras vigilar. También se crea aquí la clave para que tu PC te avise con el navegador cerrado.'],
  ['deteccion', '.bloque', 'Qué se vigila', 'Las listas de dominios y los comportamientos sospechosos, con lo que pesa cada uno. También lo que has dado por normal, por si cambias de idea.'],
  ['informes', '.dos', 'Informes y espacio', 'Un PDF por día, y cuánto ocupa todo.'],
  [null, '#directo', 'Todo se actualiza solo', 'No hace falta pulsar F5. Si quieres leer con calma, pulsa aquí para pausar.'],
  ['guia', '.camino', 'Y si te pierdes, la guía', 'Aquí se explica cada pieza, y hay tres casos inventados para practicar sin riesgo.'],
];

export function creaGuia({ h, alAcabar }) {
  let visto = false, paso = -1, tarjeta, foco, colocar = () => {};
  const recoloca = () => colocar();
  try { visto = localStorage.getItem('recorrido') === 'visto'; } catch { /* sin almacenamiento */ }
  const apunta = () => { visto = true; try { localStorage.setItem('recorrido', 'visto'); } catch { /* da igual */ } };

  /* ---------- recorrido ---------- */

  const partes = () => [document.getElementById('contenido'), document.getElementById('cabecera')];
  function acaba() {
    paso = -1; tarjeta?.remove(); foco?.remove(); removeEventListener('resize', recoloca); removeEventListener('scroll', recoloca); removeEventListener('keydown', teclas);
    for (const x of partes()) x.inert = false;
    apunta(); alAcabar();
  }
  const teclas = e => { if (e.key === 'Escape') acaba(); else if (e.key === 'ArrowRight' && paso < PASOS.length - 1) ir(paso + 1); else if (e.key === 'ArrowLeft' && paso > 0) ir(paso - 1); };

  async function busca(selector) {
    for (let i = 0; i < 30; i++) { const x = document.querySelector(selector); if (x?.getClientRects().length) return x; await new Promise(r => setTimeout(r, 60)); }
    return null; // en esta instalacion no esta: la tarjeta sale en el centro
  }

  async function ir(n) {
    paso = n;
    const [pantalla, selector, titulo, texto] = PASOS[n];
    if (pantalla && location.hash !== '#/' + pantalla) { location.hash = '#/' + pantalla; await new Promise(r => setTimeout(r, 150)); }
    const donde = await busca(selector);
    if (paso !== n) return;
    donde?.scrollIntoView({ block: 'nearest' });
    const boton = (t, f, clase) => h('button', { type: 'button', class: clase, onclick: f }, t), ultimo = n === PASOS.length - 1;
    const seguir = boton(ultimo ? 'Terminar' : 'Siguiente', () => ultimo ? acaba() : ir(n + 1), 'principal');
    tarjeta.replaceChildren(h('h2', { id: 'tarjeta-titulo' }, titulo), h('p', {}, texto),
      h('div', { class: 'acciones' }, h('span', { class: 'suave' }, `${n + 1} de ${PASOS.length}`), h('div', {}, n > 0 ? boton('Atrás', () => ir(n - 1)) : boton('Salir', acaba), seguir)));
    colocar = () => {
      const r = donde?.isConnected ? donde.getBoundingClientRect() : null, W = innerWidth, H = innerHeight, t = tarjeta.getBoundingClientRect();
      foco.className = r ? '' : 'nada';
      const m = 6, arriba = r ? Math.max(4, r.top - m) : H / 2, abajo = r ? Math.min(H - 4, r.bottom + m) : H / 2;
      Object.assign(foco.style, { left: (r ? Math.max(4, r.left - m) : W / 2) + 'px', top: arriba + 'px', width: (r ? Math.min(W - 8, r.width + 2 * m) : 0) + 'px', height: Math.max(0, abajo - arriba) + 'px' });
      const y = !r ? (H - t.height) / 2 : abajo + 14 + t.height < H ? abajo + 14 : arriba - 14 - t.height > 0 ? arriba - 14 - t.height : H - t.height - 16;
      const x = r ? Math.min(Math.max(12, r.left), W - t.width - 12) : (W - t.width) / 2;
      Object.assign(tarjeta.style, { left: x + 'px', top: y + 'px' });
    };
    colocar(); seguir.focus({ preventScroll: true });
  }

  function recorre() {
    if (paso >= 0) return;
    foco = h('div', { id: 'foco' });
    tarjeta = h('div', { id: 'tarjeta', role: 'dialog', 'aria-labelledby': 'tarjeta-titulo' });
    document.body.append(foco, tarjeta);
    for (const x of partes()) x.inert = true;
    colocar = () => {};
    addEventListener('resize', recoloca); addEventListener('scroll', recoloca, { passive: true }); addEventListener('keydown', teclas);
    ir(0);
  }

  /* ---------- pantalla ---------- */

  function camino() {
    const paso = h('div', { class: 'paso', 'aria-live': 'polite' });
    const botones = CAMINO.map(([n, hace], i) => h('button', { type: 'button', onclick: () => elige(i) }, h('b', {}, n), h('span', { class: 'suave' }, hace)));
    const elige = i => { botones.forEach((b, j) => b.setAttribute('aria-pressed', i === j)); paso.replaceChildren(...CAMINO[i].slice(2).map(t => h('p', {}, t))); };
    elige(0);
    return [h('ol', { class: 'camino' }, botones.map(b => h('li', {}, b))), paso];
  }

  function practica() {
    const zona = h('div');
    const caso = n => {
      const c = CASOS[n], respuesta = h('div', { 'aria-live': 'polite' });
      const botones = c.opciones.map(([t, por, bien]) => {
        const b = h('button', { type: 'button', onclick: () => {
          for (const x of botones) x.classList.toggle('elegida', x === b);
          if (bien) for (const x of botones) x.disabled = true;
          const sigue = bien && h('button', { type: 'button', class: 'principal', onclick: () => caso((n + 1) % CASOS.length) }, n + 1 < CASOS.length ? 'Siguiente caso' : 'Volver al primero');
          respuesta.replaceChildren(h('div', { class: 'respuesta' }, h('span', { class: 'estado ' + (bien ? 'bien' : 'aviso') }, bien ? 'Buena decisión' : 'Piénsalo otra vez'), h('p', {}, por), sigue));
          if (sigue) sigue.focus({ preventScroll: true });
        } }, t);
        return b;
      });
      zona.replaceChildren(h('div', { class: 'caso' }, h('div', {}, h('h3', {}, c.titulo), h('p', { class: 'suave' }, `Caso ${n + 1} de ${CASOS.length}. En ${c.equipo}.`)),
        h('ol', { class: 'cadena', 'aria-label': 'Quién abrió a quién' }, c.cadena.map(x => h('li', {}, x))),
        h('ul', { class: 'indicios' }, c.hechos.map(x => h('li', {}, x))), h('b', {}, '¿Qué harías?'), h('div', { class: 'opciones' }, botones), respuesta));
    };
    caso(0);
    return zona;
  }

  const ver = () => h('div', { class: 'guia' },
    h('div', { class: 'fila-titulo' }, h('div', { class: 'titular' }, h('h1', {}, 'Guía'), h('p', { class: 'suave' }, 'Qué hace Gravity, cómo leerlo y qué hacer cuando avisa. No hace falta saber de seguridad.')),
      h('button', { type: 'button', class: 'principal', onclick: recorre }, 'Hacer el recorrido')),
    h('section', {}, h('h2', {}, 'Cómo funciona, en cuatro piezas'), h('p', { class: 'suave' }, 'Pulsa cada una para ver qué hace.'), camino()),
    h('section', {}, h('h2', {}, 'Practica sin riesgo'), h('p', { class: 'suave' }, 'Tres alertas inventadas. Decide qué harías; no cambia nada en tu Gravity.'), practica()),
    h('section', { class: 'dudas' }, h('h2', {}, 'Qué hago si…'), h('div', {}, DUDAS.map(([p, l]) => h('details', {}, h('summary', {}, p), h('div', {}, h('ol', {}, l.map(x => h('li', {}, x)))))))),
    h('section', {}, h('h2', {}, 'Palabras que verás'), h('dl', { class: 'palabras' }, PALABRAS.map(([p, d]) => [h('dt', {}, p), h('dd', {}, d)]))));

  return { ver, recorre, recorriendo: () => paso >= 0, visto: () => visto, apunta };
}
