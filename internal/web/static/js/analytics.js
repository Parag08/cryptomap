(() => {
const meta = document.querySelector('meta[name="cryptomap-analytics"]');
const id = meta ? meta.getAttribute('content') : '';
if (!id) return;
window.dataLayer = window.dataLayer || [];
function gtag() { window.dataLayer.push(arguments); }
window.gtag = gtag;
gtag('js', new Date());
if (id.startsWith('G-')) {
  gtag('config', id);
}
})();
