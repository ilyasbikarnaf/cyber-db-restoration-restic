// Comportement partagé : superposition de chargement + compte à rebours en direct.
(function () {
  const busy = document.createElement('div');
  busy.id = 'busy';
  busy.innerHTML = '<div class="box"><div class="spin"></div><span id="busy-msg">Traitement en cours…</span></div>';
  document.addEventListener('DOMContentLoaded', () => document.body.appendChild(busy));

  document.addEventListener('submit', (e) => {
    const f = e.target;
    const confirmMsg = f.dataset.confirm;
    if (confirmMsg && !window.confirm(confirmMsg)) { e.preventDefault(); return; }
    if (f.dataset.loading) {
      document.getElementById('busy-msg').textContent = f.dataset.loading;
      busy.classList.add('on');
    }
  });
  window.addEventListener('pageshow', () => busy.classList.remove('on'));

  const cd = document.querySelector('[data-countdown]');
  if (cd) {
    let s = parseInt(cd.dataset.countdown, 10);
    const fmt = (n) => String(Math.floor(n / 60)).padStart(2, '0') + ':' + String(n % 60).padStart(2, '0');
    cd.textContent = fmt(s);
    const iv = setInterval(() => {
      if (s > 0) { s--; cd.textContent = fmt(s); }
      else { clearInterval(iv); fetch('/ransom/timeout', { method: 'POST' }).finally(() => location.reload()); }
    }, 1000);
  }
})();

// Les boutons de préréglage RTO / RPO remplissent les deux champs cibles.
document.querySelectorAll('[data-preset]').forEach((b) => b.addEventListener('click', () => {
  const [rto, rpo] = b.dataset.preset.split(',');
  const f = b.closest('form');
  f.querySelector('[name=target_rto_s]').value = rto;
  f.querySelector('[name=target_rpo_tx]').value = rpo;
}));
