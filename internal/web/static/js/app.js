// Dashboard behaviour that HTML alone cannot do. Everything works without it
// except the copy buttons.
(function () {
  "use strict";

  // htmx sends the CSRF token the page was rendered with on every request.
  document.addEventListener("htmx:configRequest", function (event) {
    var field = document.querySelector('input[name="csrf_token"]');
    if (field) {
      event.detail.headers["X-CSRF-Token"] = field.value;
    }
  });

  // <button data-copy="id"> copies the text of the element with that id.
  document.addEventListener("click", function (event) {
    var button = event.target.closest("[data-copy]");
    if (!button || !navigator.clipboard) {
      return;
    }
    var source = document.getElementById(button.getAttribute("data-copy"));
    if (!source) {
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(function () {
      var label = button.textContent;
      button.textContent = "Copied";
      setTimeout(function () {
        button.textContent = label;
      }, 1500);
    });
  });
})();
