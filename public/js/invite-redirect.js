// Redirects /invite#join=... to /#join=... without ever sending the fragment to the server
(function () {
  var hash = window.location.hash || '';
  window.location.replace('./' + hash);
})();
