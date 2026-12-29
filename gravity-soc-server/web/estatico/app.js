// Interfaz de Gravity SOC. Sin dependencias y sin innerHTML: lo que llega de
// los equipos vigilados se pinta siempre como texto.

import { creaGuia } from './guia.js';

const $ = id => document.getElementById(id);
const main = $('contenido');
const SVG = 'http://www.w3.org/2000/svg';
const TRAMO = 600; // segundos: el mismo que db.SlotSeconds

function pon(el, atributos, hijos) {
  for (const [k, v] of Object.entries(atributos || {})) {
    if (v === false || v == null) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...hijos.flat(Infinity).filter(x => x != null && x !== false));
  return el;
}
const h = (tag, atributos, ...hijos) => pon(document.createElement(tag), atributos, hijos);
const s = (tag, atributos, ...hijos) => pon(document.createElementNS(SVG, tag), atributos, hijos);

const N = new Intl.NumberFormat('es-ES');
const dosCifras = { hour: '2-digit', minute: '2-digit' };
const fHora = new Intl.DateTimeFormat('es-ES', dosCifras);
const fDia = new Intl.DateTimeFormat('es-ES', { day: 'numeric', month: 'short', ...dosCifras });
const fLarga = new Intl.DateTimeFormat('es-ES', { day: 'numeric', month: 'short', year: 'numeric', ...dosCifras, second: '2-digit' });
const fSegundos = new Intl.DateTimeFormat('es-ES', { ...dosCifras, second: '2-digit' });
const esHoy = d => d.toDateString() === new Date().toDateString();
const cuando = t => { const d = new Date(t); return esHoy(d) ? 'hoy, ' + fHora.format(d) : fDia.format(d); };
const fecha = (t, f = cuando) => h('time', { class: 'fecha', datetime: t, title: fLarga.format(new Date(t)) }, f === cuando ? cuando(t) : f.format(new Date(t)));
const plural = (n, uno, varios) => `${N.format(n)} ${n === 1 ? uno : varios}`;
const programa = ruta => (ruta || '').split(/[\\/]/).pop();
const equipo = a => a.host || a.agent_id;

const DIBUJOS = {
  rombo: 'M7 1l6 6-6 6-6-6z', reloj: 'M7 1a6 6 0 100 12A6 6 0 007 1zm-.8 2.500h1.600v3.200l2.300 1.300-.8 1.400-3.100-1.800z',
  bien: 'M1.500 7.500l2-2L6 8l5-5.500 1.800 1.800L6 12z', mal: 'M3 1.500l4 4 4-4L12.500 3l-4 4 4 4-1.500 1.500-4-4-4 4L1.500 11l4-4-4-4z',
};
const estado = (clase, dibujo, texto) => h('span', { class: 'estado ' + clase }, s('svg', { viewBox: '0 0 14 14', 'aria-hidden': 'true' }, s('path', { d: DIBUJOS[dibujo], fill: 'currentColor' })), texto);
const ESTADOS = {
  nueva: ['critica', 'rombo', 'Nueva'], en_curso: ['aviso', 'reloj', 'En curso'],
  cerrada: ['bien', 'bien', 'Cerrada'], falso_positivo: ['', 'mal', 'Falso positivo'],
};
const SENSOR = {
  online: ['bien', 'bien', 'En línea'], silent: ['aviso', 'reloj', 'Callado'],
  down: ['critica', 'mal', 'Caído'], waiting: ['', 'reloj', 'Esperando la primera señal'],
};
const GRAVEDAD = { critical: ['critica', 'rombo', 'Crítica'], high: ['critica', 'rombo', 'Alta'] };
const TIPOS = {
  network_dns: 'Consulta DNS', dns_alert: 'Alerta DNS', process_creation: 'Proceso iniciado', network_connection: 'Conexión de red',
  create_remote_thread: 'Hilo en otro proceso', process_access: 'Acceso a otro proceso', process_tampering: 'Proceso alterado', driver_load: 'Controlador cargado', wmi_persistence: 'Orden en WMI', file_creation: 'Fichero creado', registry_event: 'Cambio en el registro',
};
const tipo = t => TIPOS[t] || t;
const gravedad = g => GRAVEDAD[g] ? estado(...GRAVEDAD[g]) : h('span', { class: 'suave' }, { info: 'Informativa', medium: 'Media' }[g] || g || 'Sin indicar');

let relojAviso;
function avisa(texto) { $('aviso').textContent = texto; clearTimeout(relojAviso); relojAviso = setTimeout(() => { $('aviso').textContent = ''; }, 5000); }

class ErrorAPI extends Error { constructor(codigo, texto) { super(texto); this.codigo = codigo; } }
async function api(ruta, { metodo = 'GET', cuerpo } = {}) {
  let r;
  try {
    r = await fetch('/api/v1/ui/' + ruta, { method: metodo, headers: { 'X-Gravity': '1', ...(cuerpo && { 'Content-Type': 'application/json' }) }, body: cuerpo && JSON.stringify(cuerpo) });
  } catch { throw new ErrorAPI(0, 'No hay conexión con el servidor de Gravity. Comprueba que está en marcha.'); }
  const datos = r.status === 204 ? null : await r.json().catch(() => null);
  if (!r.ok) throw new ErrorAPI(r.status, datos?.error || `El servidor responde con el error ${r.status}.`);
  return datos;
}

async function copia(texto, que) {
  try { await navigator.clipboard.writeText(texto); avisa(que + ' en el portapapeles.'); }
  catch { avisa('El navegador no deja copiar. Selecciona el texto y cópialo a mano.'); }
}

// Deshabilita el boton mientras trabaja y cuenta el error al lado
function formulario(atributos, hijos, enviar) {
  const error = h('p', { class: 'error', role: 'alert', hidden: true });
  const f = h('form', { ...atributos, onsubmit: async e => {
    e.preventDefault();
    const boton = e.submitter || f.querySelector('button');
    boton.disabled = true; error.hidden = true;
    try { await enviar(Object.fromEntries(new FormData(f)), f); }
    catch (x) { if (!caducada(x)) { error.textContent = x.message; error.hidden = false; } }
    finally { boton.disabled = false; }
  } }, hijos);
  return [f, error];
}
const campo = (etiqueta, control) => { control.id ||= 'c' + Math.random().toString(36).slice(2); return h('div', { class: 'campo' }, h('label', { for: control.id }, etiqueta), control); };
const lista = (nombre, valor, opciones) => h('select', { name: nombre, value: null }, opciones.map(([v, t]) => h('option', { value: v, selected: v === valor }, t)));

/* ---------- entrar y cuenta ---------- */

let usuario = null;
function caducada(e) {
  if (e.codigo !== 401 || !usuario) return false;
  usuario = null; pinta(); avisa('La sesión ha caducado. Entra otra vez.');
  return true;
}

function verEntrar() {
  $('cabecera').hidden = true;
  titulo = ''; sinRevisar = null; document.title = 'Entrar en Gravity SOC';
  const nombre = h('input', { name: 'usuario', autocomplete: 'username', required: true, autocapitalize: 'none', spellcheck: 'false' });
  main.replaceChildren(h('div', { class: 'entrar' },
    h('div', { class: 'marca' }, document.querySelector('.marca svg').cloneNode(true), 'Gravity SOC'),
    h('h1', {}, 'Entrar'),
    formulario({}, [campo('Usuario', nombre), campo('Contraseña', h('input', { name: 'contrasena', type: 'password', autocomplete: 'current-password', required: true })),
      h('button', { class: 'principal' }, 'Entrar')], async d => { usuario = (await api('entrar', { metodo: 'POST', cuerpo: d })).usuario; pinta(); }),
    h('p', { class: 'suave' }, 'Los usuarios se crean en el equipo del servidor: ', h('code', {}, 'gravity-server usuario crear NOMBRE'))));
  nombre.focus();
}

function verCuenta() {
  const clave = (nombre, auto) => h('input', { name: nombre, type: 'password', autocomplete: auto, required: true, minlength: auto === 'new-password' && 12 });
  main.replaceChildren(h('div', { class: 'titular' }, h('h1', {}, 'Cambiar contraseña'), h('p', { class: 'suave' }, 'Al cambiarla se cierran tus sesiones en los demás equipos.')),
    ...formulario({ class: 'cuenta-form' }, [campo('Contraseña actual', clave('actual', 'current-password')), campo('Contraseña nueva, de 12 caracteres o más', clave('nueva', 'new-password')),
      h('button', { class: 'principal' }, 'Cambiar contraseña')], async (d, f) => { await api('contrasena', { metodo: 'POST', cuerpo: d }); f.reset(); avisa('Contraseña cambiada.'); }));
}

/* ---------- resumen ---------- */

const PESO = { critica: ['critica', 'rombo', 'Crítica'], alta: ['critica', 'rombo', 'Alta'], media: ['aviso', 'rombo', 'Media'] };
const deProgramas = a => a.kind === 'programa';
const lineaAlerta = (a, actual) => h('li', {}, h('a', { href: '#/alertas/' + a.id, 'aria-current': actual && 'true' },
  h('span', { class: deProgramas(a) ? 'suceso' : 'dominio' }, a.title || a.domain), h('span', { class: 'marcas' }, deProgramas(a) && ESTADOS_ABIERTOS.has(a.status) && estado(...PESO[a.severity]), estado(...ESTADOS[a.status])),
  h('span', { class: 'suave' }, `${equipo(a)}, ${programa(a.process) || 'proceso desconocido'}`), h('span', { class: 'suave' }, fecha(a.last_seen))));

let sinRevisar = null; // aun no se sabe
function cuentaAlertas(n) {
  const c = $('cuenta'); c.hidden = !n; c.textContent = n; c.title = plural(n, 'alerta sin revisar', 'alertas sin revisar');
  if (sinRevisar !== null && n > sinRevisar) avisa(n - sinRevisar === 1 ? 'Hay una alerta nueva.' : `Hay ${N.format(n - sinRevisar)} alertas nuevas.`);
  sinRevisar = n; ponTitulo();
}
let titulo = '';
function ponTitulo(t = titulo) { titulo = t; document.title = `${sinRevisar ? `(${sinRevisar}) ` : ''}${t} - Gravity SOC`; }

async function verResumen() {
  const d = await api('resumen');
  cuentaAlertas(d.new);
  const mal = d.agents.filter(a => a.status !== 'online');
  const frase = !d.agents.length ? 'Todavía no hay sensores'
    : d.new ? `${plural(d.new, 'alerta', 'alertas')} sin revisar`
      : d.in_progress ? `Nada nuevo. ${plural(d.in_progress, 'alerta', 'alertas')} en curso`
        : mal.length ? 'Sin alertas abiertas, pero falta vigilancia' : 'Sin alertas abiertas';
  const sinFecha = t => t.startsWith('0001'), viejas = d.listas.filter(x => x.vieja && !sinFecha(x.comprobada)), sinBajar = d.listas.filter(x => sinFecha(x.comprobada) && x.error), sinListas = !d.listas.some(x => x.dominios);
  const cobertura = !d.agents.length ? ['Da de alta el primero en ', h('a', { href: '#/sensores' }, 'Sensores'), ' y aquí verás su actividad.']
    : !mal.length ? [d.agents.length === 1 ? 'El sensor está en línea.' : `Los ${d.agents.length} sensores están en línea.`]
      : [`${d.agents.length - mal.length} de ${d.agents.length} sensores en línea. `, mal.length === 1 ? h('b', {}, mal[0].agent_id) : `${mal.length} sensores`,
        mal.length === 1 ? ' no da señal desde ' : ' no dan señal, el último desde ', fecha(mal.map(a => a.last_seen).sort().at(-1)), '.'];
  return [invitacion(),
    h('div', { class: 'fila-titulo' }, h('div', { class: 'titular' }, h('h1', {}, frase), h('p', {}, cobertura),
      sinListas ? h('p', { class: 'error' }, 'No hay ninguna lista de dominios maliciosos cargada. ', h('a', { href: '#/deteccion' }, 'Ver listas'))
        : [[viejas, 'Sin actualizar desde hace más de dos días'], [sinBajar, 'No se han podido descargar todavía']].map(([l, que]) => l.length > 0 && h('p', { class: 'error' }, `${que}: ${l.map(x => x.nombre).join(', ')}. `, h('a', { href: '#/deteccion' }, 'Ver listas'))),
      d.almacen.lleno && h('p', { class: 'error' }, 'La base de datos ha llegado a su tope. ', h('a', { href: '#/informes' }, 'Ver el espacio'))),
      d.agents.length > 0 && h('a', { class: 'boton', href: '/api/v1/reports/daily.pdf', download: true }, 'Descargar informe de hoy (PDF)')),
    d.agents.length > 0 && franja(d),
    h('div', { class: 'dos' },
      h('section', {}, h('h2', {}, 'Alertas de las últimas 24 horas'),
        d.alerts.length ? [h('ul', { class: 'alertas' }, d.alerts.slice(0, 8).map(a => lineaAlerta(a))), d.alerts.length > 8 && h('p', { class: 'explica' }, h('a', { href: '#/alertas?estado=' }, 'Ver todas las alertas'))]
          : h('div', { class: 'vacio' }, h('b', {}, 'Ninguna alerta'), h('p', {}, 'Salta una cuando un equipo consulta un dominio que está en las ', h('a', { href: '#/deteccion' }, 'listas de dominios maliciosos'), ', o cuando un programa hace algo sospechoso.'))),
      h('div', { class: 'pila' }, recuento('Dominios con más alertas, 7 días', d.domains, true), recuento('Equipos con más alertas, 7 días', d.hosts)))];
}

function recuento(titulo, filas, mono) {
  const max = Math.max(1, ...filas.map(f => f.total));
  return h('section', {}, h('h2', {}, titulo), filas.length ? h('ul', { class: 'recuento' }, filas.map(f => h('li', {},
    h('a', { href: '#/alertas?estado=&q=' + encodeURIComponent(f.name), class: mono && 'mono' }, f.name), h('span', { class: 'num' }, N.format(f.total)),
    s('svg', { class: 'barra', width: '100%', 'aria-hidden': 'true' }, s('rect', { width: 100 * f.total / max + '%', height: 6, rx: 2 }))))) : h('p', { class: 'vacio' }, 'Sin datos en este periodo.'));
}

// La franja: que ha pasado en cada sensor y, sobre todo, cuando no miraba nadie
function franja(d) {
  const lectura = h('p', { id: 'lectura', 'aria-live': 'polite' }, 'Pasa por encima para ver cada tramo de 10 minutos. Púlsalo para abrir sus eventos.');
  const hora = i => fHora.format((d.since + i) * TRAMO * 1000);
  const carriles = d.agents.map(a => {
    const ev = d.events[a.agent_id] || {}, senal = new Set(d.signal[a.agent_id] || []);
    const n = i => ev[d.since + i] || 0;
    const desde = Math.max(d.signal_from, Math.floor(Date.parse(a.first_seen) / 1000 / TRAMO)) - d.since;
    const hueco = i => i >= desde && !senal.has(d.since + i) && !(i === 143 && a.status === 'online');
    const max = Math.max(1, ...Object.values(ev)), total = Object.values(ev).reduce((x, y) => x + y, 0);
    const avisos = new Map();
    for (const x of d.alerts) if (x.agent_id === a.agent_id && x.status !== 'falso_positivo') for (const t of new Set([x.timestamp, x.last_seen].map(t => Math.floor(Date.parse(t) / 1000 / TRAMO) - d.since))) if (t >= 0 && t < 144) avisos.set(t, (avisos.get(t) || 0) + 1);
    let huecos = 0; for (let i = 0; i < 144; i++) huecos += hueco(i);
    const svg = s('svg', { tabindex: 0, role: 'img', 'aria-label': `${a.agent_id}: ${plural(total, 'evento', 'eventos')} y ${plural([...avisos.values()].reduce((x, y) => x + y, 0), 'marca de alerta', 'marcas de alerta')} en 24 horas. ${huecos ? `Sin señal durante ${duracion(huecos)}.` : 'Sin huecos de señal.'} Flechas para recorrerla.` });
    let ancho = 0, marca = -1;
    const pintar = () => {
      const w = ancho / 144, g = [];
      for (let i = 0; i < 144; i++) {
        if (hueco(i)) { let f = i; while (f + 1 < 144 && hueco(f + 1)) f++; g.push(s('rect', { class: 't-hueco', x: i * w, y: 14, width: (f - i + 1) * w, height: 44 })); i = f; }
      }
      for (let i = 0; i < 144; i++) {
        if (i >= desde && !hueco(i)) g.push(s('rect', { class: 't-senal', x: i * w, y: 54, width: w + .3, height: 4 }));
        if (n(i)) { const alto = Math.max(2, 36 * n(i) / max); g.push(s('rect', { class: 't-evento', x: i * w + .5, y: 52 - alto, width: Math.max(1, w - 1.5), height: alto })); }
      }
      for (const t of avisos.keys()) { const x = (t + .5) * w; g.push(s('path', { class: 't-alerta', d: `M${x} 0l6.500 6.500-6.500 6.500-6.500-6.500z` })); }
      if (marca >= 0) g.push(s('line', { class: 't-guia', x1: (marca + .5) * w, x2: (marca + .5) * w, y1: 0, y2: 58 }));
      svg.replaceChildren(...g);
    };
    const ir = i => { marca = Math.max(0, Math.min(143, i)); pintar(); lectura.textContent = `De ${hora(marca)} a ${hora(marca + 1)}, ${a.agent_id}: ${hueco(marca) ? 'sin señal' : marca < desde ? 'aún no se vigilaba' : plural(n(marca), 'evento', 'eventos')}${avisos.has(marca) ? `, ${plural(avisos.get(marca), 'alerta', 'alertas')}` : ''}.`; };
    const abre = () => { if (marca < 0) return; const t = i => new Date((d.since + i) * TRAMO * 1000).toISOString().slice(0, 19) + 'Z'; location.hash = '#/eventos?' + new URLSearchParams({ sensor: a.agent_id, desde: t(marca), hasta: t(marca + 1) }); };
    const deRaton = e => Math.floor((e.clientX - svg.getBoundingClientRect().left) / ancho * 144);
    pon(svg, { onpointermove: e => ir(deRaton(e)), onpointerleave: () => { marca = -1; pintar(); }, onclick: e => { ir(deRaton(e)); abre(); },
      onkeydown: e => { const p = { ArrowLeft: -1, ArrowRight: 1, PageUp: -6, PageDown: 6 }[e.key]; if (p) { e.preventDefault(); ir(marca < 0 ? 143 : marca + p); } else if (e.key === 'Enter') abre(); } }, []);
    new ResizeObserver(([e]) => { ancho = e.contentRect.width; if (ancho) pintar(); }).observe(svg);
    return h('div', { class: 'carril' }, h('div', { class: 'carril-nombre' }, h('b', {}, a.agent_id),
      a.status === 'online' ? h('span', {}, total ? `${plural(total, 'evento', 'eventos')}, hasta ${N.format(max)} por tramo` : 'En línea, sin eventos') : h('span', { class: 'mal' }, SENSOR[a.status][2] + ' desde ', fecha(a.last_seen))), svg);
  });
  const muestra = (...x) => s('svg', { viewBox: '0 0 18 14', 'aria-hidden': 'true' }, x);
  return h('section', { class: 'franja' },
    h('div', { class: 'franja-cabeza' }, h('h2', {}, 'Vigilancia de las últimas 24 horas'), h('div', { class: 'leyenda' },
      h('span', {}, muestra(s('rect', { class: 't-evento', x: 1, y: 5, width: 4, height: 9 }), s('rect', { class: 't-evento', x: 7, y: 1, width: 4, height: 13 }), s('rect', { class: 't-evento', x: 13, y: 7, width: 4, height: 7 })), 'Eventos'),
      h('span', {}, muestra(s('rect', { class: 't-senal', y: 5, width: 18, height: 4 })), 'Con señal'),
      h('span', {}, muestra(s('defs', {}, s('pattern', { id: 'rayas', width: 6, height: 6, patternUnits: 'userSpaceOnUse', patternTransform: 'rotate(45)' }, s('line', { class: 't-raya', x1: 0, y1: 0, x2: 0, y2: 6 }))), s('rect', { class: 't-hueco', width: 18, height: 14 })), 'Sin señal'),
      h('span', {}, muestra(s('path', { class: 't-alerta', d: 'M9 .5l6.500 6.500-6.500 6.500L2.500 7z' })), 'Alerta'))),
    carriles, h('div', { class: 'horas' }, h('span'), h('div', { 'aria-hidden': 'true' }, [0, 36, 72, 108].map(i => h('span', {}, hora(i))), h('span', {}, 'ahora'))), lectura);
}
const duracion = tramos => tramos < 6 ? `${tramos * 10} minutos` : `${N.format(Math.round(tramos / 6 * 10) / 10)} horas`;

/* ---------- alertas ---------- */

const VISTAS = [['abiertas', 'Abiertas'], ['', 'Todas'], ['nueva', 'Nuevas'], ['en_curso', 'En curso'], ['cerrada', 'Cerradas'], ['falso_positivo', 'Falsos positivos']];
let filtroAlertas = { estado: 'abiertas', q: '' };

async function verAlertas(id, p) {
  if (!id) filtroAlertas = { estado: p.get('estado') ?? 'abiertas', q: p.get('q') || '' };
  const f = filtroAlertas;
  const [l, detalle] = await Promise.all([api('alertas?' + new URLSearchParams(f)), id && api('alertas/' + id)]);
  const ul = h('ul', { class: 'alertas' }, l.alertas.map(a => lineaAlerta(a, a.id === Number(id))));
  const mas = h('button', { type: 'button', hidden: l.total <= l.alertas.length, onclick: async () => {
    const x = await api('alertas?' + new URLSearchParams({ ...f, desde: ul.children.length })).catch(e => { if (!caducada(e)) avisa(e.message); });
    if (x) { toca(); ul.append(...x.alertas.map(a => lineaAlerta(a, a.id === Number(id)))); mas.hidden = !x.alertas.length || ul.children.length >= x.total; }
  } }, 'Ver más alertas');
  const filtrar = c => { location.hash = '#/alertas?' + new URLSearchParams({ ...f, ...c }); };
  return h('div', { class: 'mesa' + (id ? ' con-detalle' : '') },
    h('section', { class: 'lista-alertas pila' },
      h('div', {}, h(id ? 'h2' : 'h1', {}, 'Alertas'), h('p', { class: 'suave' }, plural(l.total, 'alerta', 'alertas'), f.q && ` con «${f.q}»`)),
      campo('Mostrar', pon(lista('estado', f.estado, VISTAS), { onchange: e => filtrar({ estado: e.target.value }) }, [])),
      campo('Buscar dominio, equipo o proceso', h('input', { type: 'search', value: f.q, onchange: e => filtrar({ q: e.target.value.trim() }) })),
      l.alertas.length ? ul : h('div', { class: 'vacio' }, h('b', {}, f.q || f.estado !== 'abiertas' ? 'Ninguna alerta con ese filtro' : 'Ninguna alerta abierta'), h('p', {}, f.q || f.estado !== 'abiertas' ? 'Cambia el filtro o busca otra cosa.' : 'Las cerradas y los falsos positivos siguen en «Todas».')), mas),
    detalle ? verDetalle(detalle) : h('section', { class: 'vacio' }, l.alertas.length > 0 && [h('b', {}, 'Elige una alerta'), h('p', {}, 'Aquí verás qué pasó, qué programa fue y los eventos de alrededor.')]));
}

const ESTADOS_ABIERTOS = new Set(['nueva', 'en_curso']);
const enumera = l => new Intl.ListFormat('es').format(l);
function segun(a, marca) {
  const listas = a.sources.filter(x => !x.startsWith('Sensor ')), sensores = a.sources.filter(x => x.startsWith('Sensor ')).map(x => x.slice(7));
  if (!a.sources.length) return marca ? ['El sensor ', h('b', {}, marca.agent_id), ' lo había marcado como malicioso.'] : 'Un sensor de red lo había marcado como malicioso.';
  return [listas.length > 0 && ['Está en ', h('b', {}, enumera(listas)), '.'], listas.length > 0 && sensores.length > 0 && ' ', sensores.length > 0 && [sensores.length === 1 ? 'Lo marcó el sensor ' : 'Lo marcaron los sensores ', h('b', {}, enumera(sensores)), '.']];
}

const desactiva = t => t.replace(/\./g, '[.]');

function verDetalle({ alerta: a, notas, eventos, caso }) {
  const marca = eventos.find(e => e.event_type === 'dns_alert');
  const inicio = eventos.find(e => e.event_type === 'process_creation' && e.process_guid === a.process_guid);
  // Lo mismo repetido seguido se cuenta en una sola linea
  const pasos = [];
  for (const e of eventos) {
    const igual = pasos.at(-1), clave = [e.event_type, e.agent_id, resumenEvento(e)].join('|');
    if (igual?.clave === clave) { igual.veces += e.hits; igual.fin = e.last_seen || e.timestamp; } else pasos.push({ e, clave, veces: e.hits, fin: e.last_seen || e.timestamp });
  }
  const prog = programa(a.process) || 'un programa desconocido';
  const dato = (n, v, mono) => v && [h('dt', {}, n), h('dd', { class: mono && 'mono' }, v)];
  const nota = h('textarea', { name: 'nota', maxlength: 4000 });
  const boton = (e, texto, clase) => a.status !== e && h('button', { name: 'estado', value: e, class: clase }, texto);
  const cambia = async (d, f, e) => { await api('alertas/' + a.id, { metodo: 'POST', cuerpo: { estado: e, nota: d.nota } }); avisa(e === a.status ? 'Nota guardada.' : `Alerta marcada como «${ESTADOS[e][2]}».`); await pinta(); actualizaCuenta(); };
  let pulsado = a.status;
  const [form, error] = formulario({ class: 'pila', onclick: e => { if (e.target.name === 'estado') pulsado = e.target.value; } }, [campo('Nota', nota),
    h('div', { class: 'acciones' }, boton('en_curso', 'Empezar a investigar', 'principal'), boton('cerrada', 'Cerrar alerta'), boton('falso_positivo', 'Es un falso positivo'), boton('nueva', 'Volver a nueva'),
      h('button', { name: 'estado', value: a.status }, 'Guardar solo la nota'))], (d, f) => cambia(d, f, pulsado));
  const hash = inicio?.hash_sha256 || caso?.hash;
  const indicadores = [desactiva(a.domain), a.ip, caso && a.process, hash].filter(Boolean).join('\n');
  const visto = a.hits === 1 ? ['Se ha visto una vez, ', fecha(a.timestamp), '.'] : [`Se ha visto ${N.format(a.hits)} veces, entre `, fecha(a.timestamp), ' y ', fecha(a.last_seen), '.'];
  return h('article', { class: 'detalle' },
    h('div', {}, h('p', { class: 'solo-movil' }, h('a', { href: '#/alertas?' + new URLSearchParams(filtroAlertas) }, 'Volver a la lista')), h('span', { class: 'marcas' }, caso && estado(...PESO[a.severity]), estado(...ESTADOS[a.status])),
      h('h1', {}, caso ? a.title : h('span', { class: 'mono' }, a.domain)),
      caso ? h('p', { class: 'explica' }, 'En ', h('b', {}, equipo(a)), caso.usuario && [', con el usuario ', h('b', {}, caso.usuario)], '. ', visto) : h('p', { class: 'explica' }, h('b', {}, equipo(a)), ' ha consultado este dominio con ', h('b', {}, prog), '. ',
        segun(a, marca), ' ',
        visto,
        a.past && ' Se encontró al revisar eventos ya guardados: el dominio se añadió a las listas después o se instalaron más tarde.'),
      h('div', { class: 'acciones' }, h('button', { type: 'button', onclick: () => copia(indicadores, 'Indicadores') }, 'Copiar indicadores'),
        h('a', { class: 'boton', href: '#/eventos?' + new URLSearchParams({ sensor: a.agent_id, desde: new Date(Date.parse(a.timestamp) - 3e5).toISOString().slice(0, 19) + 'Z', hasta: new Date(Date.parse(a.last_seen) + 3e5).toISOString().slice(0, 19) + 'Z' }) }, 'Ver todo lo que hizo el equipo'),
        caso && ESTADOS_ABIERTOS.has(a.status) && h('button', { type: 'button', onclick: async e => {
          if (!confirm(`¿Dar esto por normal? «${prog}» con esta misma orden no volverá a avisar por estos indicios. Si hace algo más, o si el programa cambia, avisará. Puedes quitarlo en Detección.`)) return;
          e.target.disabled = true;
          try { const r = await api('excepciones', { metodo: 'POST', cuerpo: { alerta: a.id, nota: nota.value } }); avisa(`Dado por normal. ${plural(r.cerradas, 'alerta pasa', 'alertas pasan')} a falso positivo.`); await pinta(); actualizaCuenta(); }
          catch (x) { if (!caducada(x)) avisa(x.message); e.target.disabled = false; }
        } }, 'Es normal, no avisar más'),
        !caso && ESTADOS_ABIERTOS.has(a.status) && h('button', { type: 'button', onclick: async e => {
          if (!confirm(`¿Permitir «${a.domain}» y sus subdominios? No volverán a dar alertas en ningún equipo, y las abiertas pasarán a falso positivo. Puedes quitarlo en Detección.`)) return;
          e.target.disabled = true;
          try { const r = await api('dominios', { metodo: 'POST', cuerpo: { dominio: a.domain, tipo: 'permitido', nota: '' } }); avisa(`Dominio permitido. ${plural(r.cerradas, 'alerta pasa', 'alertas pasan')} a falso positivo.`); await pinta(); actualizaCuenta(); }
          catch (x) { if (!caducada(x)) avisa(x.message); e.target.disabled = false; }
        } }, 'Permitir este dominio'))),
    caso && h('section', {}, h('h2', {}, 'Por qué avisa'), h('ol', { class: 'cadena', 'aria-label': 'Quién abrió a quién' }, caso.cadena.map(x => h('li', {}, x))),
      h('ul', { class: 'indicios' }, [...caso.indicios].sort((x, y) => y.puntos - x.puntos).map(i => h('li', {},
        h('div', { class: 'fila-indicio' }, h('b', {}, i.nombre), h('span', { class: 'num suave', title: 'Peso de este indicio' }, `+${i.puntos}`)),
        h('p', {}, i.porque), h('p', { class: 'suave' }, h('span', { class: 'mono' }, i.detalle), i.programa && i.programa !== prog && `, en ${i.programa}`, ', técnica ', h('a', { href: 'https://attack.mitre.org/techniques/' + i.tecnica.replace('.', '/') + '/', target: '_blank', rel: 'noreferrer' }, i.tecnica))))),
      h('p', { class: 'suave' }, `Suma ${N.format(caso.puntos)} puntos. Se avisa desde 60; desde 100 es alta y desde 150, crítica.`)),
    caso?.descifrada && h('section', {}, h('h2', {}, 'La orden escondida, descifrada'), h('pre', { class: 'secreto' }, caso.descifrada)),
    h('section', {}, h('h2', {}, 'Programa y equipo'), h('dl', { class: 'datos explica' },
      dato('Equipo', a.host || 'Sin nombre'), dato('IP', a.ip, true), dato('Sensor', a.agent_id), dato('Programa', a.process, true),
      dato('Línea de comandos', inicio?.command_line || caso?.orden, true), dato('Lo inició', inicio?.parent_image || caso?.padre, true), dato('Con la orden', caso?.orden_padre, true), dato('Usuario', inicio?.source_user || caso?.usuario), dato('Hash', hash, true)),
      !inicio && !caso && h('p', { class: 'suave' }, 'No ha llegado el evento de inicio de este programa, así que faltan su línea de comandos y su hash.')),
    h('section', {}, h('h2', {}, 'Qué pasó'), eventos.length ? h('ol', { class: 'linea-tiempo explica' }, pasos.slice(0, 40).map(({ e, veces, fin }) => h('li', { class: e.event_type === 'dns_alert' && 'grave' },
      fecha(e.timestamp, fSegundos), ' ', h('b', {}, tipo(e.event_type)), veces > 1 && [`, ${N.format(veces)} veces hasta las `, fecha(fin, fSegundos)], h('br'), h('span', { class: 'suave' }, e.source_host || e.agent_id, resumenEvento(e) && ': '), h('span', { class: 'mono' }, resumenEvento(e))))) : h('p', { class: 'suave' }, 'Los eventos de esta alerta ya se han purgado.'),
      pasos.length > 40 && h('p', { class: 'suave explica' }, `Se muestran los 40 primeros pasos de ${pasos.length}.`)),
    h('section', { class: 'pila' }, h('h2', {}, 'Seguimiento'),
      notas.length > 0 && h('ul', { class: 'pila' }, notas.map(n => h('li', {}, h('p', {}, h('b', {}, n.user), ', ', fecha(n.timestamp), ' ', estado(...ESTADOS[n.status])), n.note && h('p', { class: 'explica' }, n.note)))),
      h('div', {}, form, error)));
}

const resumenEvento = e => e.event_type === 'process_creation' ? e.command_line || e.process_name
  : e.event_type === 'network_connection' ? `${e.domain || e.destination_ip}${e.destination_port ? ' puerto ' + e.destination_port : ''}`
    : /file|registry|thread/.test(e.event_type) ? e.raw_message.replace(/^(TargetFilename|TargetImage)=/, '').replace('TargetObject=', '') : e.domain || e.raw_message;

/* ---------- eventos ---------- */

const aLocal = z => { if (!z) return ''; const d = new Date(z); return new Date(d - d.getTimezoneOffset() * 6e4).toISOString().slice(0, 16); };

async function verEventos(_, p) {
  const f = Object.fromEntries(['q', 'sensor', 'tipo', 'gravedad', 'desde', 'hasta'].map(k => [k, p.get(k) || '']).filter(([, v]) => v));
  const [d, r] = await Promise.all([api('eventos?' + new URLSearchParams(f)), api('sensores')]);
  const filtrar = c => { location.hash = '#/eventos?' + new URLSearchParams(Object.entries({ ...f, ...c }).filter(([, v]) => v)); };
  const elige = (n, t, o) => campo(t, pon(lista(n, f[n] || '', [['', 'Todos'], ...o]), { onchange: e => filtrar({ [n]: e.target.value }) }, []));
  const dia = (n, t) => campo(t, h('input', { type: 'datetime-local', value: aLocal(f[n]), onchange: e => filtrar({ [n]: e.target.value && new Date(e.target.value).toISOString().slice(0, 19) + 'Z' }) }));
  const cuerpo = h('tbody', {}, d.eventos.map(filaEvento));
  let ultimo = d.eventos.at(-1)?.id;
  const mas = h('button', { type: 'button', hidden: !d.mas, onclick: async () => {
    mas.disabled = true;
    try { const x = await api('eventos?' + new URLSearchParams({ ...f, antes: ultimo })); toca(); cuerpo.append(...x.eventos.map(filaEvento)); ultimo = x.eventos.at(-1)?.id; mas.hidden = !x.mas; }
    catch (e) { if (!caducada(e)) avisa(e.message); } finally { mas.disabled = false; }
  } }, 'Ver eventos anteriores');
  const hayFiltro = Object.keys(f).length > 0;
  const sensores = [...new Set([...r.sensores.map(x => x.agent_id), f.sensor].filter(Boolean))].map(x => [x, x]);
  return [h('div', { class: 'fila-titulo' }, h('div', {}, h('h1', {}, 'Eventos'), h('p', { class: 'suave' }, 'Lo que han enviado los sensores, lo último primero. ', h('a', { href: '#/informes' }, 'Cuánto tiempo se guarda'))),
    d.eventos.length > 0 && h('a', { class: 'boton', href: '/api/v1/ui/eventos.csv?' + new URLSearchParams(f), download: true, title: 'Hasta 10.000 eventos con el filtro actual' }, 'Exportar a CSV')),
  h('div', { class: 'filtros' }, campo('Buscar', h('input', { type: 'search', value: f.q || '', placeholder: 'dominio, programa, IP, hash', onchange: e => filtrar({ q: e.target.value.trim() }) })),
    elige('sensor', 'Sensor', sensores), elige('tipo', 'Tipo', d.tipos.map(x => [x, tipo(x)])), elige('gravedad', 'Gravedad', [['critical', 'Crítica'], ['high', 'Alta'], ['medium', 'Media'], ['info', 'Informativa']]), dia('desde', 'Desde'), dia('hasta', 'Hasta')),
  d.eventos.length ? [h('div', { class: 'tabla' }, h('table', {}, h('thead', {}, h('tr', {}, ['Hora', 'Tipo', 'Detalle', 'Programa', 'Sensor', 'Gravedad'].map(x => h('th', { scope: 'col' }, x)))), cuerpo)), h('div', { class: 'acciones' }, mas)]
    : h('div', { class: 'vacio' }, h('b', {}, hayFiltro ? 'Ningún evento con ese filtro' : 'Todavía no ha llegado ningún evento'), h('p', {}, hayFiltro ? [f.q && Object.keys(f).length > 1 && [h('a', { href: '#/eventos?' + new URLSearchParams({ q: f.q }) }, `Buscar «${f.q}» en todos los eventos`), ' o '], h('a', { href: '#/eventos' }, f.q && Object.keys(f).length > 1 ? 'quitar los filtros' : 'Quitar los filtros')] : ['Da de alta un sensor en ', h('a', { href: '#/sensores' }, 'Sensores'), '.']))];
}

function filaEvento(e) {
  const boton = h('button', { type: 'button', 'aria-expanded': 'false' }, tipo(e.event_type));
  const fila = h('tr', { class: 'abre', onclick: () => {
    if (getSelection().toString()) return;
    const abierta = fila.nextSibling?.classList?.contains('ficha');
    boton.setAttribute('aria-expanded', !abierta);
    if (abierta) return fila.nextSibling.remove();
    const datos = Object.fromEntries(Object.entries(e).filter(([k, v]) => v !== '' && v !== 0 && !(k === 'hits' && v === 1)));
    fila.after(h('tr', { class: 'ficha' }, h('td', { colspan: 6 }, h('pre', {}, JSON.stringify(datos, null, 2)), h('div', { class: 'acciones' }, h('button', { type: 'button', onclick: () => copia(JSON.stringify(datos, null, 2), 'Evento') }, 'Copiar evento')))));
  } }, h('td', {}, fecha(e.timestamp, esHoy(new Date(e.timestamp)) ? fSegundos : fDia)), h('td', {}, boton, e.hits > 1 && h('div', { class: 'suave' }, `${N.format(e.hits)} veces hasta las `, fecha(e.last_seen, fSegundos))), h('td', { class: 'ancho mono' }, resumenEvento(e)), h('td', { title: e.process_name }, programa(e.process_name)), h('td', {}, e.agent_id), h('td', {}, gravedad(e.severity)));
  return fila;
}

/* ---------- sensores ---------- */

async function verSensores() {
  const d = await api('sensores');
  const zona = h('div');
  const anula = (n, que) => h('button', { type: 'button', class: 'peligro', onclick: async e => {
    if (!confirm(`¿Anular la clave de «${n}»? ${que} dejará de tener acceso al momento. No se puede deshacer, pero puedes crear otra.`)) return;
    e.target.disabled = true;
    try { await api('claves/' + encodeURIComponent(n), { metodo: 'DELETE' }); avisa(`Clave de «${n}» anulada.`); pinta(); } catch (x) { if (!caducada(x)) avisa(x.message); e.target.disabled = false; }
  } }, 'Anular clave');
  const nombre = h('input', { name: 'nombre', required: true, maxlength: 64, autocapitalize: 'none', autocomplete: 'off', spellcheck: 'false',
    oninput: () => { const v = nombre.value.normalize('NFD').replace(/\p{M}/gu, '').replace(/\s+/g, '-').replace(/[^A-Za-z0-9._-]/g, '').replace(/^[._-]+/, ''); if (v !== nombre.value) nombre.value = v; } });
  const para = lista('tipo', 'agente', [['agente', 'Vigilar un equipo (sensor)'], ['avisos', 'Avisos en mi PC (Windows)'], ['lectura', 'Solo consultar (panel)']]);
  const casilla = campo('', nombre), nombra = () => { const [t, e] = { agente: ['Nombre del equipo que quieres vigilar', 'pc-oficina'], avisos: ['Nombre para estos avisos', 'avisos-mi-pc'], lectura: ['Nombre del panel', 'panel'] }[para.value]; casilla.firstChild.textContent = t; nombre.placeholder = e; };
  para.addEventListener('change', nombra); nombra();
  const [form, error] = formulario({}, [casilla, campo('Para qué', para), h('button', { class: 'principal' }, 'Crear clave')],
  async (x, f) => { const r = await api('claves', { metodo: 'POST', cuerpo: x }); f.reset(); await pinta(); document.getElementById('nueva').replaceChildren(claveNueva(r, x.tipo)); document.getElementById('nueva').scrollIntoView({ block: 'nearest' }); });
  zona.id = 'nueva';
  const claveTexto = x => x.key === 'activa' ? ['Activa desde ', fecha(x.key_since)] : x.key === 'anulada' ? ['Anulada ', fecha(x.key_since)] : 'Usa la clave maestra';
  return [h('div', { class: 'titular' }, h('h1', {}, 'Sensores'), h('p', { class: 'suave' }, 'Cada equipo tiene su clave. Si uno se pierde o lo atacan, anula la suya y los demás siguen igual.')),
    zona, h('section', { class: 'caja' }, h('h2', {}, 'Dar de alta'), form, error),
    d.sensores.length ? h('div', { class: 'tabla' }, h('table', {}, h('thead', {}, h('tr', {}, ['Sensor', 'Estado', 'Última señal', 'Equipo', 'Clave', ''].map(x => h('th', { scope: 'col' }, x)))),
      h('tbody', {}, d.sensores.map(x => h('tr', {}, h('td', {}, x.status === 'waiting' ? x.agent_id : h('a', { href: '#/eventos?sensor=' + encodeURIComponent(x.agent_id) }, x.agent_id)), h('td', {}, estado(...SENSOR[x.status])),
        h('td', { 'data-t': x.status !== 'waiting' && 'Señal' }, x.status === 'waiting' ? '' : fecha(x.last_seen)), h('td', {}, [x.hostname, { windows: 'Windows', linux: 'Linux' }[x.os] || x.os].filter(Boolean).join(', ')), h('td', { 'data-t': 'Clave:' }, claveTexto(x)), h('td', {}, x.key === 'activa' && anula(x.agent_id, 'El sensor'))))))) : h('div', { class: 'vacio' }, h('b', {}, 'Todavía no hay sensores'), h('p', {}, 'Crea una clave para el primer equipo. Te daré los datos que hay que poner en su agente.')),
    d.lectores.length > 0 && h('section', { class: 'explica' }, h('h2', {}, 'Otros accesos'), h('ul', { class: 'alertas' }, d.lectores.map(x => h('li', { class: 'fila-titulo' }, h('span', {}, x.name, ' ', h('span', { class: 'suave' }, x.role === 'avisos' ? 'Avisos, ' : 'Panel, ', x.last_used ? ['visto ', fecha(x.last_used)] : 'sin usar')), anula(x.name, x.role === 'avisos' ? 'El programa de avisos' : 'El panel')))))];
}

function claveNueva(r, para) {
  const lineas = para !== 'lectura' ? [`GRAVITY_SERVER_URL=${location.origin}/api/v1/events`, r.huella && `GRAVITY_SERVER_FINGERPRINT=${r.huella}`, `GRAVITY_API_KEY=${r.clave}`].filter(Boolean).join('\n') : r.clave;
  return h('section', { class: 'caja resalta' }, h('h2', {}, `Clave de «${r.nombre}» creada`), h('p', {}, para === 'agente' ? ['Instala el agente en ese equipo y pega estos datos cuando los pida. ', /^(127\.|localhost)/.test(location.hostname) && 'Esta dirección solo sirve en este mismo equipo. '] : para === 'avisos' ? ['Pulsa Copiar y abre ', h('code', {}, 'gravity-avisos.exe'), ', que viene en el paquete de Windows. Leerá estos datos él solo. '] : 'Envíala en la cabecera X-API-Key. ', h('b', {}, 'La clave no se vuelve a mostrar.')),
    h('pre', { class: 'secreto' }, lineas), h('div', { class: 'acciones' }, h('button', { type: 'button', class: 'principal', onclick: () => copia(lineas, 'Datos') }, 'Copiar'), h('button', { type: 'button', onclick: e => e.target.closest('.caja').remove() }, 'Ya la he guardado')));
}

/* ---------- deteccion ---------- */

async function verDeteccion() {
  const [d, g] = await Promise.all([api('listas'), api('reglas')]);
  const sinFecha = t => t.startsWith('0001');
  const estadoLista = x => x.vieja && !sinFecha(x.comprobada) ? estado('critica', 'mal', 'Sin actualizar') : !x.dominios ? estado('aviso', 'reloj', x.error ? 'No se pudo descargar' : 'Descargando') : x.error ? estado('aviso', 'reloj', 'Reintentando') : estado('bien', 'bien', 'Al día');
  const actualizar = h('button', { type: 'button', onclick: async e => {
    e.target.disabled = true;
    try { await api('listas/actualizar', { metodo: 'POST' }); avisa('Comprobando todas las listas. Tarda unos segundos.'); setTimeout(() => { if (location.hash === '#/deteccion') pinta(); }, 6000); }
    catch (x) { if (!caducada(x)) avisa(x.message); e.target.disabled = false; }
  } }, 'Actualizar ahora');
  const [form, error] = formulario({}, [campo('Dominio (incluye sus subdominios)', h('input', { name: 'dominio', required: true, placeholder: 'ejemplo.com', autocapitalize: 'none', spellcheck: 'false' })),
    campo('Qué hacer', lista('tipo', 'vigilado', [['vigilado', 'Avisar siempre'], ['permitido', 'No avisar nunca']])), h('button', { class: 'principal' }, 'Guardar dominio')],
  async x => { const r = await api('dominios', { metodo: 'POST', cuerpo: { ...x, nota: '' } }); avisa(`«${r.dominio}» guardado.${r.cerradas ? ` ${plural(r.cerradas, 'alerta pasa', 'alertas pasan')} a falso positivo.` : ''}`); await pinta(); actualizaCuenta(); });
  const quita = n => h('button', { type: 'button', onclick: async e => { e.target.disabled = true; try { await api('dominios/' + encodeURIComponent(n), { metodo: 'DELETE' }); avisa(`«${n}» quitado.`); pinta(); } catch (x) { if (!caducada(x)) avisa(x.message); e.target.disabled = false; } } }, 'Quitar');
  return [h('div', { class: 'fila-titulo' }, h('div', { class: 'titular' }, h('h1', {}, 'Detección'), h('p', { class: 'suave' }, 'Con qué se compara lo que hacen tus equipos. Todo se mira dentro del servidor: nadie de fuera sabe qué visitan ni qué ejecutan.'))),
    h('div', { class: 'fila-titulo' }, h('h2', {}, 'Dominios maliciosos conocidos'), d.listas.length > 0 && actualizar),
    d.listas.length ? h('div', { class: 'tabla' }, h('table', {}, h('thead', {}, h('tr', {}, ['Lista', 'Estado', 'Dominios', 'Último cambio', 'Última comprobación'].map(x => h('th', { scope: 'col' }, x)))),
      h('tbody', {}, d.listas.map(x => h('tr', {}, h('td', {}, x.web ? h('a', { href: x.web, target: '_blank', rel: 'noreferrer' }, x.nombre) : x.nombre), h('td', { title: x.error }, estadoLista(x), x.error && h('div', { class: 'suave' }, x.error)),
        h('td', { class: 'num', 'data-t': 'Dominios:' }, N.format(x.dominios)), h('td', { 'data-t': !sinFecha(x.cambio) && 'Cambió' }, sinFecha(x.cambio) ? '' : fecha(x.cambio)), h('td', { 'data-t': !sinFecha(x.comprobada) && 'Comprobada' }, sinFecha(x.comprobada) ? '' : fecha(x.comprobada))))))) : h('div', { class: 'vacio' }, h('b', {}, 'Sin listas'), h('p', {}, 'El servidor se ha arrancado con ', h('code', {}, 'GRAVITY_LISTAS=off'), '.')),
    h('section', { class: 'caja separada' }, h('h2', {}, 'Tus dominios'), h('p', { class: 'suave' }, 'Lo que decidas aquí manda sobre las listas. «Avisar siempre» también revisa los últimos 7 días.'), form, error),
    d.dominios.length > 0 && h('div', { class: 'tabla' }, h('table', {}, h('thead', {}, h('tr', {}, ['Dominio', 'Qué hace', 'Añadido', ''].map(x => h('th', { scope: 'col' }, x)))),
      h('tbody', {}, d.dominios.map(x => h('tr', {}, h('td', { class: 'mono' }, x.domain), h('td', {}, x.kind === 'permitido' ? estado('', 'bien', 'No avisa nunca') : estado('critica', 'rombo', 'Avisa siempre')), h('td', {}, fecha(x.created_at), ` por ${x.user}`), h('td', {}, quita(x.domain))))))), verReglas(g)];
}

function verReglas(g) {
  const grupos = Map.groupBy ? Map.groupBy(g.reglas, r => r.grupo) : g.reglas.reduce((m, r) => m.set(r.grupo, [...(m.get(r.grupo) || []), r]), new Map());
  const quita = x => h('button', { type: 'button', onclick: async e => { e.target.disabled = true; try { await api('excepciones/' + x.id, { metodo: 'DELETE' }); avisa('Vuelve a vigilarse.'); pinta(); } catch (y) { if (!caducada(y)) avisa(y.message); e.target.disabled = false; } } }, 'Quitar');
  return h('section', { class: 'bloque' }, h('h2', {}, 'Comportamientos sospechosos'),
    g.umbral ? h('p', { class: 'explica' }, `${g.reglas.length} señales sobre lo que hacen los programas. Cada una pesa unos puntos, y se avisa cuando las de una misma cadena de programas suman ${g.umbral}. Así una sola cosa rara no molesta, pero varias juntas sí.`)
      : h('p', { class: 'error' }, 'Están apagadas: el servidor se ha arrancado con GRAVITY_REGLAS=off.'),
    [...grupos].map(([n, l]) => h('details', { class: 'grupo' }, h('summary', {}, h('b', {}, n), h('span', { class: 'suave' }, ` ${l.length}`)), h('ul', { class: 'indicios' }, l.sort((a, b) => b.puntos - a.puntos).map(r => h('li', {},
      h('div', { class: 'fila-indicio' }, h('b', {}, r.nombre), h('span', { class: 'num suave' }, r.puntos >= g.umbral ? `${r.puntos}, avisa sola` : r.puntos)), h('p', { class: 'suave' }, r.porque)))))),
    h('h2', {}, 'Lo que has dado por normal'), g.excepciones.length ? h('div', { class: 'tabla' }, h('table', {}, h('thead', {}, h('tr', {}, ['Programa', 'Qué avisaba', 'Desde', ''].map(x => h('th', { scope: 'col' }, x)))),
      h('tbody', {}, g.excepciones.map(x => h('tr', {}, h('td', { title: x.program }, programa(x.program)), h('td', {}, x.title, x.note && h('div', { class: 'suave' }, x.note)), h('td', {}, fecha(x.created_at), ` por ${x.user}`), h('td', {}, quita(x)))))))
      : h('p', { class: 'suave' }, 'Nada todavía. Se añade desde una alerta, con «Es normal, no avisar más».'));
}

/* ---------- informes y espacio ---------- */

const dias = n => n % 365 === 0 ? plural(n / 365, 'año', 'años') : n === 1 ? '24 horas' : `${N.format(n)} días`;
const megas = b => b < 1048576 ? 'menos de 1 MB' : `${N.format(Math.round(b / 1048576))} MB`;

async function verInformes() {
  const { dias: l, almacen: a } = await api('informes');
  const hoy = new Date().toLocaleDateString('sv-SE'), fFecha = new Intl.DateTimeFormat('es-ES', { weekday: 'long', day: 'numeric', month: 'long' });
  const parte = a.tope_mb ? Math.min(1, a.bytes / 1048576 / a.tope_mb) : 0;
  const fila = (que, cuanto, nota) => h('tr', {}, h('td', {}, que), h('td', {}, cuanto), h('td', { class: 'suave' }, nota));
  return [h('div', { class: 'titular' }, h('h1', {}, 'Informes'), h('p', { class: 'suave' }, 'Uno por día, en PDF. Se crean al descargarlos y siguen disponibles aunque el detalle de los eventos ya se haya borrado.')),
    h('div', { class: 'dos' },
      h('section', {}, h('h2', {}, 'Por día'), l.length ? h('ul', { class: 'informes' }, l.map(x => h('li', {},
        h('div', {}, h('b', {}, x.dia === hoy ? 'Hoy, hasta ahora' : fFecha.format(new Date(x.dia + 'T12:00'))), h('div', { class: 'suave' }, plural(x.eventos, 'evento', 'eventos'), ', ', x.alertas ? plural(x.alertas, 'alerta', 'alertas') : 'sin alertas')),
        h('a', { class: 'boton', href: '/api/v1/ui/informes/' + x.dia, download: true, 'aria-label': 'Descargar el informe del ' + x.dia }, 'Descargar PDF')))) : h('p', { class: 'vacio' }, 'El primero aparece en cuanto llega un evento.')),
      h('section', {}, h('h2', {}, 'Espacio y conservación'),
        h('p', { class: 'explica' }, h('b', {}, megas(a.bytes)), a.tope_mb ? ` de ${N.format(a.tope_mb)} MB como máximo.` : ' ocupados, sin tope.'),
        a.tope_mb > 0 && s('svg', { class: 'uso', width: '100%', height: 10, role: 'img', 'aria-label': `Ocupado el ${Math.round(parte * 100)} %` }, s('rect', { class: 't-senal', width: '100%', height: 10, rx: 3 }), s('rect', { class: 't-evento', width: 100 * parte + '%', height: 10, rx: 3 })),
        a.lleno ? h('p', { class: 'error' }, 'Solo quedan alertas y sus pruebas, que no se borran. Sube el tope con GRAVITY_DB_MAX_MB.')
          : a.recortado && a.detalle_desde && h('p', { class: 'explica' }, estado('aviso', 'reloj', 'Tope alcanzado'), ' Se ha borrado detalle antes de tiempo. El que queda empieza ', fecha(a.detalle_desde), '.'),
        h('table', { class: 'plazos' }, h('tbody', {},
          fila('Alertas, sus pruebas e informes', dias(a.dias_alertas), ''),
          fila('Consultas DNS y conexiones', dias(a.dias_red), 'Para revisar lo ya visitado cuando cambia una lista'),
          fila('Detalle de lo demás', dias(a.dias_detalle), a.modo === 'personal' ? 'Lo idéntico se guarda una vez, con cuántas veces pasó' : 'Cada evento por separado'))),
        h('p', { class: 'explica suave' }, `Modo ${a.modo}. `, a.modo === 'personal' ? ['Para guardar el máximo, arranca el servidor con ', h('code', {}, 'GRAVITY_MODE=empresa'), '.'] : ['Para ocupar poco, arranca el servidor con ', h('code', {}, 'GRAVITY_MODE=personal'), '.'])))];
}

/* ---------- guia ---------- */

const guia = creaGuia({ h, alAcabar: () => pinta() });
function invitacion() {
  if (guia.visto()) return null;
  const caja = h('aside', { class: 'invitacion' }, h('p', {}, h('b', {}, '¿Es tu primera vez en Gravity?'), ' Un recorrido de dos minutos te enseña qué mirar y qué hacer si salta algo.'),
    h('div', { class: 'acciones' }, h('button', { type: 'button', class: 'principal', onclick: () => guia.recorre() }, 'Hacer el recorrido'), h('button', { type: 'button', onclick: () => { guia.apunta(); caja.remove(); } }, 'No, gracias')));
  return caja;
}

/* ---------- rutas ---------- */

const PANTALLAS = { resumen: ['Resumen', verResumen], alertas: ['Alertas', verAlertas], eventos: ['Eventos', verEventos], sensores: ['Sensores', verSensores], deteccion: ['Detección', verDeteccion], informes: ['Informes', verInformes], guia: ['Guía', () => guia.ver()], cuenta: ['Cambiar contraseña', verCuenta] };
let turno = 0, anterior = '';
let pintando = false; // se esta abriendo una pantalla
let tocado = false; // hay algo a medias en la pantalla: no se cambia por debajo
const toca = () => { tocado = true; };
const texto = el => [...el.childNodes].map(x => new XMLSerializer().serializeToString(x)).join('').replace(/ (id|for)="c[a-z0-9]+"/g, '');

// callado: es un refresco, no lo ha pedido nadie. Si falla, se queda lo que hay.
async function pinta(callado) {
  callado = callado === true;
  if (callado && pintando) return;
  if (!usuario) return verEntrar();
  const [ruta, consulta] = location.hash.slice(2).split('?');
  const [nombre, id] = ruta.split('/');
  if (!PANTALLAS[nombre]) return location.replace('#/resumen');
  const [nombrePantalla, ver] = PANTALLAS[nombre], mio = ++turno;
  if (!callado) $('menu').open = false;
  $('cabecera').hidden = false; $('usuario').textContent = usuario;
  ponTitulo(nombrePantalla);
  for (const a of document.querySelectorAll('nav a')) a.getAttribute('href') === '#/' + nombre ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current');
  let vista;
  if (!callado) pintando = true;
  try { vista = await ver(id, new URLSearchParams(consulta)); conexion(true); }
  catch (e) {
    if (caducada(e)) return;
    if (e.codigo === 0) conexion(false);
    if (callado) return;
    vista = h('div', { class: 'vacio' }, h('b', {}, 'No se ha podido cargar'), h('p', {}, e.message), h('div', {}, h('button', { type: 'button', onclick: pinta }, 'Volver a intentarlo')));
  }
  finally { if (!callado && mio === turno) pintando = false; }
  if (mio !== turno || !usuario) return; // ya se ha pedido otra pantalla
  if (callado && !quieto()) return; // ha empezado a hacer algo mientras se pedia
  const nueva = h('div', {}, vista);
  if (callado && texto(nueva) === texto(main)) return;
  const pulsables = () => [...main.querySelectorAll('a, button, select, svg[tabindex]')], foco = pulsables().indexOf(document.activeElement);
  main.replaceChildren(...nueva.childNodes);
  if (callado) { if (foco >= 0) pulsables()[foco]?.focus({ preventScroll: true }); return; }
  tocado = false;
  if (anterior && anterior !== nombre + (id || '')) { main.focus({ preventScroll: true }); if (nombre !== 'alertas' || innerWidth < 901) scrollTo(0, 0); }
  anterior = nombre + (id || '');
}

async function actualizaCuenta() { try { cuentaAlertas((await api('alertas?estado=nueva')).total); conexion(true); } catch (e) { if (!caducada(e) && e.codigo === 0) conexion(false); } }

addEventListener('hashchange', () => pinta());

/* ---------- en directo ---------- */

// Cada pantalla se pone al dia sola, sin F5, mientras nadie este haciendo algo en ella
const RITMO = { sensores: 5, eventos: 10, alertas: 10, resumen: 15, informes: 30, deteccion: 30 };
let pausa = false, conectado = true, ultimoRefresco = 0, ultimaCuenta = 0;

function quieto() {
  const a = document.activeElement;
  return !tocado && !guia.recorriendo() && !getSelection().toString() && !$('nueva')?.childElementCount
    && !(main.contains(a) && a.matches('input, select, textarea, .carril svg'))
    && !main.querySelector('.ficha, details[open], .carril svg:hover')
    && !(location.hash.startsWith('#/eventos') && scrollY > 200); // esta leyendo mas abajo
}
function conexion(bien) { conectado = bien; pintaDirecto(); }
function pintaDirecto() {
  const b = $('directo');
  b.dataset.estado = pausa ? 'pausa' : conectado ? 'directo' : 'corte';
  b.lastChild.textContent = pausa ? 'En pausa' : conectado ? 'En directo' : 'Sin conexión';
  b.title = pausa ? 'Las pantallas no se actualizan. Pulsa para seguir.' : conectado ? 'Las pantallas se actualizan solas. Pulsa para pausar.' : 'El servidor no responde. Se vuelve a intentar solo.';
  b.setAttribute('aria-pressed', pausa);
}
$('directo').onclick = () => { pausa = !pausa; pintaDirecto(); if (!pausa) pinta(true); };
main.addEventListener('input', e => { if (e.target.closest('form')) toca(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden) ultimoRefresco = 0; }); // al volver a la pestana, enseguida
setInterval(() => {
  const ahora = Date.now() / 1000;
  if (!usuario) return;
  // Con la pestana oculta solo se mira si hay alertas, para el titulo
  if (ahora - ultimaCuenta >= (document.hidden ? 30 : 15)) { ultimaCuenta = ahora; actualizaCuenta(); }
  const cada = RITMO[location.hash.slice(2).split(/[/?]/)[0]];
  if (document.hidden || pausa || !cada || ahora - ultimoRefresco < cada || !quieto()) return;
  ultimoRefresco = ahora; pinta(true);
}, 1000);
document.addEventListener('click', e => { if (!$('menu').contains(e.target)) $('menu').open = false; });
$('salir').onclick = async () => { try { await api('salir', { metodo: 'POST' }); } catch (e) { if (e.codigo !== 401) return avisa(e.message); } usuario = null; anterior = ''; pinta(); };
$('recorrido').onclick = () => { $('menu').open = false; guia.recorre(); };
$('tema').value = document.documentElement.dataset.theme || '';
$('tema').onchange = e => {
  const t = e.target.value;
  if (t) document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
  try { t ? localStorage.setItem('tema', t) : localStorage.removeItem('tema'); } catch { /* sin almacenamiento: vale para esta visita */ }
};

try { usuario = (await api('yo')).usuario; actualizaCuenta(); } catch (e) { if (e.codigo !== 401) avisa(e.message); }
pinta();
