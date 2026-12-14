// Dijalankan di <head> sebelum halaman dirender (bagian sistem desain gk-ui):
// 1) tema terang/gelap tanpa kedip putih
// 2) tampilan desktop 1280 px di layar apa pun: bila jendela lebih sempit, seluruh halaman
//    diperkecil pas selebar layar (tanpa scroll ke samping). HP memakai meta viewport width=1280.
(function () {
  var t = null;
  try { t = localStorage.getItem('gkl.theme'); } catch (e) {}
  if (!t) t = (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', t);

  var W = 1280;
  var de = document.documentElement;
  // scrollbar vertikal sudah ada sejak pengukuran pertama (sama dengan html{overflow-y:scroll} di gk-ui)
  de.style.overflowY = 'scroll';
  function fit() {
    // Lebar diukur tanpa zoom: di Chrome baru clientWidth ikut terskala oleh zoom, sehingga
    // mengukur saat zoom aktif membuat halaman terus mengecil.
    if (de.style.zoom) de.style.zoom = '';
    var w = de.clientWidth || window.innerWidth;
    var z = w < W ? w / W : 1;
    de.style.zoom = z === 1 ? '' : String(z);
    de.style.setProperty('--gk-zoom', String(z));
  }
  fit();
  window.addEventListener('resize', fit);
  window.addEventListener('load', fit);
  document.addEventListener('DOMContentLoaded', function () {
    fit();
    // Lebar yang tersedia dipantau lewat elemen fixed selebar layar: html/body berlebar minimal
    // 1280 px sehingga perubahannya (mis. scrollbar muncul) tidak terlihat dari situ.
    if (!window.ResizeObserver) return;
    var p = document.createElement('div');
    p.setAttribute('aria-hidden', 'true');
    p.style.cssText = 'position:fixed;left:0;right:0;top:0;height:0;visibility:hidden;pointer-events:none';
    document.body.appendChild(p);
    new ResizeObserver(function () { fit(); }).observe(p);
  });
})();
