"use strict";
// Вход без фреймворков: отправляем JSON, при успехе — на главную
document.getElementById("f").addEventListener("submit", async (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  const err = document.getElementById("err");
  err.textContent = "";
  try {
    const r = await fetch("/api/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Requested-With": "soc" },
      body: JSON.stringify({ login: fd.get("login"), password: fd.get("password") }),
    });
    if (r.ok) { location.href = "/"; return; }
    err.textContent = r.status === 429 ? "Слишком много попыток, подождите минуту" : "Неверный логин или пароль";
  } catch (_) {
    err.textContent = "Нет связи с сервером";
  }
});
