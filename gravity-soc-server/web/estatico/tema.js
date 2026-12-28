// Se carga antes de pintar para que no parpadee
try { const t = localStorage.getItem('tema'); if (t) document.documentElement.dataset.theme = t; } catch {}
