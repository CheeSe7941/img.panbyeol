// 삭제 등 되돌릴 수 없는 동작 전에 확인 창을 띄우고, '전체 선택'을 처리한다.
document.querySelectorAll("form[data-confirm]").forEach(function (form) {
  form.addEventListener("submit", function (event) {
    var button = event.submitter;
    var message = (button && button.dataset.confirm) || form.dataset.confirm;
    if (button && !button.name && !form.querySelector('input[name="ids"]:checked')) {
      event.preventDefault();
      window.alert("삭제할 내역을 먼저 선택하세요.");
      return;
    }
    if (!window.confirm(message)) { event.preventDefault(); }
  });
});
document.querySelectorAll("[data-check-all]").forEach(function (box) {
  box.addEventListener("change", function () {
    box.form.querySelectorAll('input[name="ids"]').forEach(function (item) { item.checked = box.checked; });
  });
});
