// Applies the stored theme before the first paint. Kept as a file of its own
// so the page needs no inline script (the content security policy has none).
try {
  var t = localStorage.getItem('stit.theme')
  if (t === 'light' || t === 'dark') document.documentElement.dataset.theme = t
} catch (e) {
  /* storage is unavailable: the system theme applies */
}
