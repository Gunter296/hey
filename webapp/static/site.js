// Tiny real-site script. Its mere presence is a signal: a real browser fetches
// this asset after rendering a page; most autonomous crawlers do not.
document.addEventListener("DOMContentLoaded", function () {
  document.body.dataset.ready = "1";
});
