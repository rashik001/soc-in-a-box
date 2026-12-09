/* SOC-лаборатория — интерфейс SIEM.
 * Без сборки: Alpine.js (реактивность) + Chart.js (графики) + своя SVG-карта.
 * Всё лежит локально в /static — интернет интерфейсу не нужен.
 */
"use strict";

// ------------------------------------------------------------------ справочники
const SEV_RU = { low: "низкая", medium: "средняя", high: "высокая", critical: "критическая" };
const STATUS_RU = { new: "новый", in_progress: "в работе", closed: "закрыт", false_positive: "ложное" };
const TYPE_RU = {
  "session.connect": "подключение", "session.closed": "сессия закрыта", "login.failed": "неудачный вход",
  "login.success": "успешный вход", "command.input": "команда", "command.failed": "команда (ошибка)",
  "file.download": "загрузка файла", "file.download_failed": "загрузка (сбой)", "file.upload": "выгрузка файла",
  "client.version": "SSH-клиент", "tcpip.request": "TCP-туннель", "http.request": "HTTP-запрос",
  "http.login_attempt": "вход в веб-форму", "net.connect": "соединение", "net.blocked": "заблокировано",
  "auth.failed": "SSH: отказ", "auth.invalid_user": "SSH: нет такого пользователя", "auth.success": "SSH: вход",
  "auth.sudo": "sudo", "sensor_started": "сенсор включён", "sensor_stopped": "сенсор выключен",
  "agent_started": "агент запущен", "agent_stopped": "агент остановлен",
};
const SRC_COLOR = { cowrie: "#3fb6c8", angie: "#b48cf2", nftables: "#6f8399", auth: "#e0a83a", system: "#3ec27a" };
const SEV_COLOR = { low: "#5a9bd8", medium: "#e0a83a", high: "#f0663e", critical: "#ff3355" };
const STATUS_COLOR = { new: "#3fb6c8", in_progress: "#e0a83a", closed: "#3ec27a", false_positive: "#56677a" };
const SOURCES = ["cowrie", "angie", "nftables", "auth", "system"];
const SRC_RU = {
  cowrie: "SSH/Telnet ханипот (JSON-лог)", angie: "сайт-приманка (JSON access-лог)",
  nftables: "новые соединения из журнала ядра", auth: "настоящий SSH сенсора :22022", system: "служебные события агента",
};

// ------------------------------------------------------------------ утилиты
async function api(url, opts = {}) {
  const o = { ...opts, headers: { "X-Requested-With": "soc", ...(opts.headers || {}) } };
  if (o.body && typeof o.body !== "string") {
    o.body = JSON.stringify(o.body);
    o.headers["Content-Type"] = "application/json";
  }
  const r = await fetch(url, o);
  if (r.status === 401) { location.href = "/login"; throw new Error("401"); }
  const data = r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.detail) || `Ошибка ${r.status}`);
  return data;
}

const pad = (n) => String(n).padStart(2, "0");
const fmt = {
  time: (ts) => (ts ? new Date(ts).toLocaleTimeString("ru-RU") : "—"),
  dt: (ts) => (ts ? new Date(ts).toLocaleString("ru-RU") : "—"),
  hm: (d) => `${pad(d.getHours())}:${pad(d.getMinutes())}`,
  num: (n) => (n == null ? "—" : Number(n).toLocaleString("ru-RU")),
  // секунды → «1 ч 02 мин», «3 мин 05 с», «4,2 с»
  dur(sec) {
    if (sec == null || isNaN(sec)) return "—";
    sec = Number(sec);
    if (sec < 10) return sec.toFixed(1).replace(".", ",") + " с";
    sec = Math.round(sec);
    const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
    if (d) return `${d} д ${h} ч`;
    if (h) return `${h} ч ${pad(m)} мин`;
    if (m) return `${m} мин ${pad(s)} с`;
    return `${s} с`;
  },
  clock(sec) {
    if (sec == null || sec < 0) return "00:00:00";
    sec = Math.floor(sec);
    const h = Math.floor(sec / 3600);
    return `${pad(h)}:${pad(Math.floor((sec % 3600) / 60))}:${pad(sec % 60)}`;
  },
};

function plural(n, one, few, many) {
  const m10 = n % 10, m100 = n % 100;
  if (m10 === 1 && m100 !== 11) return one;
  if (m10 >= 2 && m10 <= 4 && (m100 < 10 || m100 >= 20)) return few;
  return many;
}

// Краткое описание события для ленты и таблиц
function evText(e) {
  const t = e.event_type;
  if (t === "login.failed" || t === "login.success") return `${e.username ?? ""} / ${e.password ?? ""}`;
  if (t === "command.input" || t === "command.failed") return `$ ${e.command ?? ""}`;
  if (t.startsWith("http.")) return `${e.http_method ?? ""} ${e.uri ?? ""} → ${e.status ?? ""}` + (e.username ? `  [${e.username} / ${e.password ?? ""}]` : "");
  if (t === "net.connect" || t === "net.blocked") return `→ порт ${e.dst_port}`;
  if (t.startsWith("file.")) return e.uri ?? "";
  if (t === "session.connect") return e.dst_port === 23 ? "Telnet" : "SSH";
  if (t === "client.version") return e.user_agent ?? "";
  if (t.startsWith("auth.")) return `пользователь ${e.username ?? "?"}`;
  return "";
}

// ------------------------------------------------------------------ звук и мигание вкладки
const Alarm = {
  ctx: null,
  unlock() {
    // Браузер разрешает звук только после действия пользователя — создаём контекст по первому клику
    if (!this.ctx) { try { this.ctx = new (window.AudioContext || window.webkitAudioContext)(); } catch (_) { } }
    if (this.ctx && this.ctx.state === "suspended") this.ctx.resume();
  },
  beep(critical) {
    if (!this.ctx) return;
    const t0 = this.ctx.currentTime;
    const tones = critical ? [880, 660, 880, 660] : [740, 560];
    tones.forEach((f, i) => {
      const o = this.ctx.createOscillator(), g = this.ctx.createGain();
      o.type = "square"; o.frequency.value = f;
      g.gain.setValueAtTime(0.0001, t0 + i * 0.18);
      g.gain.exponentialRampToValueAtTime(0.12, t0 + i * 0.18 + 0.02);
      g.gain.exponentialRampToValueAtTime(0.0001, t0 + i * 0.18 + 0.16);
      o.connect(g).connect(this.ctx.destination);
      o.start(t0 + i * 0.18); o.stop(t0 + i * 0.18 + 0.17);
    });
  },
};
document.addEventListener("click", () => Alarm.unlock(), { capture: true });
document.addEventListener("keydown", () => Alarm.unlock(), { capture: true });

// ------------------------------------------------------------------ карта мира (SVG, офлайн)
const WorldMap = {
  data: null, el: null, svg: null, counts: {}, tip: null,
  async load() {
    if (!this.data) this.data = await (await fetch("/static/geo/world.json")).json();
    return this.data;
  },
  name(iso) { return (this.data && this.data.names[iso]) || iso || "?"; },
  async mount(el, counts) {
    await this.load();
    this.el = el; this.counts = { ...counts };
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", `0 0 ${this.data.width} ${this.data.height}`);
    for (const c of this.data.countries) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", c.d);
      if (c.iso) p.dataset.iso = c.iso;
      svg.appendChild(p);
    }
    this.gDots = document.createElementNS(NS, "g");
    this.gPing = document.createElementNS(NS, "g");
    svg.append(this.gDots, this.gPing);
    el.innerHTML = "";
    el.appendChild(svg);
    this.tip = document.createElement("div");
    this.tip.className = "tip"; this.tip.style.display = "none";
    el.appendChild(this.tip);
    svg.addEventListener("mousemove", (ev) => {
      const iso = ev.target.dataset && ev.target.dataset.iso;
      if (!iso) { this.tip.style.display = "none"; return; }
      const r = el.getBoundingClientRect();
      this.tip.textContent = `${this.name(iso)}: ${fmt.num(this.counts[iso] || 0)} событий`;
      this.tip.style.display = "block";
      this.tip.style.left = Math.min(ev.clientX - r.left + 12, r.width - 160) + "px";
      this.tip.style.top = ev.clientY - r.top + 12 + "px";
    });
    svg.addEventListener("mouseleave", () => (this.tip.style.display = "none"));
    this.svg = svg;
    this.redraw();
  },
  redraw() {
    if (!this.svg) return;
    const max = Math.max(1, ...Object.values(this.counts));
    this.svg.querySelectorAll("path[data-iso]").forEach((p) => {
      const n = this.counts[p.dataset.iso] || 0;
      p.classList.toggle("hit", n > 0);
      p.classList.toggle("hot", n > max * 0.3);
    });
    const NS = "http://www.w3.org/2000/svg";
    this.gDots.innerHTML = "";
    for (const [iso, n] of Object.entries(this.counts)) {
      const c = this.data.centroids[iso];
      if (!c) continue;
      const dot = document.createElementNS(NS, "circle");
      dot.setAttribute("class", "pt");
      dot.setAttribute("cx", c[0]); dot.setAttribute("cy", c[1]);
      dot.setAttribute("r", (2.5 + 9 * Math.sqrt(n / max)).toFixed(1));
      dot.dataset.iso = iso;
      this.gDots.appendChild(dot);
    }
  },
  add(iso, n = 1) {
    if (!iso) return;
    this.counts[iso] = (this.counts[iso] || 0) + n;
    if (!this.svg || !this.svg.isConnected) return;
    const c = this.data.centroids[iso];
    if (c && this.gPing.childElementCount < 30) {
      const ring = document.createElementNS("http://www.w3.org/2000/svg", "circle");
      ring.setAttribute("class", "ping"); ring.setAttribute("cx", c[0]); ring.setAttribute("cy", c[1]); ring.setAttribute("r", 3);
      this.gPing.appendChild(ring);
      setTimeout(() => ring.remove(), 1500);
    }
  },
};

// ------------------------------------------------------------------ графики (вне Alpine, чтобы не оборачивать в Proxy)
const Charts = {
  items: {},
  setup() {
    Chart.defaults.color = "#7d8fa0";
    Chart.defaults.borderColor = "#223040";
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    Chart.defaults.font.size = 12;
    Chart.defaults.animation.duration = 300;
    Chart.defaults.plugins.legend.labels.boxWidth = 12;
  },
  put(id, cfg) {
    this.drop(id);
    const el = document.getElementById(id);
    if (!el) return null;
    this.items[id] = new Chart(el, cfg);
    return this.items[id];
  },
  drop(id) { if (this.items[id]) { this.items[id].destroy(); delete this.items[id]; } },
  dropAll() { Object.keys(this.items).forEach((k) => this.drop(k)); },
};

// Корзины «события по минутам» для обзора: 60 последних минут, стопкой по источникам
const Minutes = {
  labels: [], keys: [], data: {},
  build(series, now) {
    this.keys = []; this.labels = [];
    const end = new Date(now); end.setSeconds(0, 0);
    for (let i = 59; i >= 0; i--) {
      const d = new Date(end.getTime() - i * 60000);
      this.keys.push(d.getTime()); this.labels.push(fmt.hm(d));
    }
    this.data = {};
    SOURCES.filter((s) => s !== "system").forEach((s) => (this.data[s] = new Array(60).fill(0)));
    for (const r of series) {
      const i = this.keys.indexOf(new Date(r.t).getTime());
      if (i >= 0 && this.data[r.source]) this.data[r.source][i] = r.n;
    }
  },
  add(ev) {
    if (!this.keys.length || !this.data[ev.source]) return;
    const d = new Date(ev.ts); d.setSeconds(0, 0);
    let t = d.getTime();
    // новая минута — сдвигаем окно
    while (t > this.keys[this.keys.length - 1]) {
      const nt = this.keys[this.keys.length - 1] + 60000;
      this.keys.shift(); this.keys.push(nt);
      this.labels.shift(); this.labels.push(fmt.hm(new Date(nt)));
      Object.values(this.data).forEach((a) => { a.shift(); a.push(0); });
    }
    const i = this.keys.indexOf(t);
    if (i >= 0) this.data[ev.source][i]++;
  },
  chart() {
    return {
      type: "bar",
      data: {
        labels: this.labels,
        datasets: Object.keys(this.data).map((s) => ({ label: s, data: this.data[s], backgroundColor: SRC_COLOR[s], stack: "s", borderWidth: 0 })),
      },
      options: {
        maintainAspectRatio: false, animation: false,
        scales: { x: { stacked: true, ticks: { maxTicksLimit: 12 }, grid: { display: false } }, y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } } },
        plugins: { legend: { position: "bottom" } },
      },
    };
  },
};

// ------------------------------------------------------------------ основное Alpine-приложение
function soc() {
  return {
    route: "overview", params: {}, user: null,
    stats: {}, sensors: [], ws: null, wsOk: false, clockSkew: 0, now: Date.now(),
    unseen: 0, toasts: [], baseTitle: "SOC SIEM", blink: false,
    loading: false, error: "",
    // данные страниц
    ov: { recent: [], hot: [], countries: [] },
    ev: { items: [], total: 0, capped: false, page: 1, per: 50, fresh: 0, facets: [], f: { source: "", event_type: "", src_ip: "", country: "", q: "", session_id: "" }, detail: null },
    inc: { items: [], total: 0, page: 1, per: 50, f: { status: "open", severity: "", rule_id: "", src_ip: "" } },
    card: null, commentText: "", busy: false,
    rules: { rules: [], errors: [] }, yaml: null,
    mt: { scope: "epoch", d: null },
    bans: { active: [], history: [] }, banForm: { ip: "", minutes: 60, reason: "Ручная блокировка" },
    audit: [], users: [],
    ig: { s: null, trace: null, follow: true, timer: null },
    pulse: {},
    fmt, SEV_RU, STATUS_RU, TYPE_RU, SRC_RU, evText,

    async init() {
      Charts.setup();
      try { this.user = await api("/api/auth/me"); } catch (_) { return; }
      WorldMap.load().catch(() => { });  // названия стран нужны на всех вкладках, не только на карте
      window.addEventListener("hashchange", () => this.go());
      setInterval(() => (this.now = Date.now()), 1000);
      setInterval(() => this.tickTitle(), 1000);
      window.addEventListener("focus", () => { if (this.route === "incidents" || this.route === "card") this.seen(); });
      this.connect();
      this.go();
    },

    // ---------- навигация ----------
    go() {
      const parts = (location.hash.replace(/^#\/?/, "") || "overview").split("/");
      Charts.dropAll();
      clearInterval(this.ig.timer);
      this.yaml = null; this.ev.detail = null;  // модальные окна не переносим на другую вкладку
      this.error = "";
      this.route = parts[0] === "incidents" && parts[1] ? "card" : parts[0];
      this.params = { id: parts[1] };
      const loaders = {
        overview: () => this.loadOverview(), events: () => this.loadEvents(), incidents: () => this.loadIncidents(),
        card: () => this.loadCard(), rules: () => this.loadRules(), metrics: () => this.loadMetrics(),
        bans: () => this.loadBans(), audit: () => this.loadAudit(), integration: () => this.loadIntegration(),
      };
      if (this.route === "incidents" || this.route === "card") this.seen();
      (loaders[this.route] || loaders.overview)().catch((e) => (this.error = e.message));
      window.scrollTo(0, 0);
    },
    navOn(r) { return this.route === r || (r === "incidents" && this.route === "card"); },

    // ---------- WebSocket ----------
    connect() {
      const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
      this.ws = ws;
      let ping;
      ws.onopen = () => { this.wsOk = true; ping = setInterval(() => ws.readyState === 1 && ws.send("ping"), 25000); };
      ws.onclose = (e) => {
        this.wsOk = false; clearInterval(ping);
        if (e.code === 4401) { location.href = "/login"; return; }
        setTimeout(() => this.connect(), 3000);
      };
      ws.onmessage = (m) => { try { const { type, data } = JSON.parse(m.data); this.onMessage(type, data); } catch (err) { console.error(err); } };
    },
    onMessage(type, data) {
      if (type === "stats") { this.setStats(data); }
      else if (type === "sensor") { this.sensors = data; }
      else if (type === "events") { this.onEvents(data); }
      else if (type === "incident_new") { this.onIncident(data, true); }
      else if (type === "incident_update") { this.onIncident(data, false); }
      else if (type === "ban") {
        if (this.route === "bans") this.debounce("bans", () => this.loadBans(), 500);
        if (this.route === "integration") { this.flash(["ban"], 2500); this.debounce("ig", () => this.refreshIntegration(), 400); }
      }
      else if (type === "demo_reset") { this.toast({ info: true, title: "Режим демо: новая точка отсчёта", text: "Счётчики и таймер начаты заново" }); if (this.route === "overview") this.loadOverview(); }
      else if (type === "rules_reloaded") { if (this.route === "rules") this.loadRules(); }
    },
    setStats(s) {
      const old = this.stats;
      this.stats = s;
      ["events", "incidents", "active_bans"].forEach((k) => {
        if (old[k] != null && s[k] !== old[k]) {
          const el = document.getElementById("k-" + k);
          if (el) { el.classList.remove("bump"); void el.offsetWidth; el.classList.add("bump"); }
        }
      });
    },
    onEvents(list) {
      if (this.route === "overview") {
        const fresh = list.filter((e) => e.source !== "system").reverse();
        fresh.forEach((e) => { e._fresh = true; Minutes.add(e); WorldMap.add(e.country); });
        this.ov.recent = [...fresh, ...this.ov.recent].slice(0, 80);
        const ch = Charts.items.ovChart;
        if (ch) { ch.data.labels = Minutes.labels; ch.update("none"); }
        if (fresh.length) this.debounce("map", () => WorldMap.redraw(), 2000);
      } else if (this.route === "events") {
        this.ev.fresh += list.length;
      } else if (this.route === "integration") {
        // волна по конвейеру: сенсор → агент → приём → нормализация (→ корреляция)
        const srcs = [...new Set(list.map((e) => e.source))];
        this.flash(["sensor", ...srcs.map((x) => "src_" + x)], 900);
        setTimeout(() => this.flash(["agent"], 900), 150);
        setTimeout(() => this.flash(["ingest"], 900), 300);
        setTimeout(() => this.flash(["norm"], 900), 450);
        setTimeout(() => this.flash(["corr"], 700), 600);
        this.debounce("ig", () => this.refreshIntegration(), 400);
      }
    },
    onIncident(i, isNew) {
      if (isNew) {
        if (i.severity === "high" || i.severity === "critical") {
          this.unseen++;
          this.alertIncident(i);
        }
      }
      if (this.route === "incidents") this.debounce("inc", () => this.loadIncidents(), 800);
      if (this.route === "card" && String(i.id) === String(this.params.id)) this.debounce("card", () => this.loadCard(), 800);
      if (this.route === "overview") this.debounce("hot", () => this.loadHot(), 800);
      if (this.route === "integration" && isNew) {
        this.flash(["corr", "inc"], 2000);
        if (this.ig.follow && !this.params.id) this.debounce("trace", () => this.loadTrace(), 1200);
      }
    },
    _deb: {},
    debounce(key, fn, ms) { clearTimeout(this._deb[key]); this._deb[key] = setTimeout(fn, ms); },

    // ---------- уведомления, звук, заголовок ----------
    // Одна карточка на атакующий IP: бот за секунды создаёт цепочку инцидентов
    // (подбор → вход → загрузка) — показываем их вместе, цвет по самому опасному.
    alertIncident(i) {
      const rank = { high: 1, critical: 2 };
      const ip = String(i.src_ip);
      const t = this.toasts.find((x) => x.ip === ip && !x.info);
      if (t) {
        const escalated = rank[i.severity] > rank[t.sev];
        t.items.unshift({ id: i.id, title: i.title.replace(/ — [^—]+$/, ""), sev: i.severity });
        if (escalated) t.sev = i.severity;
        t.iid = i.id;
        this.armToast(t);
        if (escalated) Alarm.beep(true);
        return;
      }
      this.toast({ ip, sev: i.severity, iid: i.id, items: [{ id: i.id, title: i.title.replace(/ — [^—]+$/, ""), sev: i.severity }] });
      Alarm.beep(i.severity === "critical");
    },
    toast(t) {
      t.id = Math.random().toString(36).slice(2);
      this.toasts.push(t);
      if (this.toasts.length > 4) this.toasts.shift();
      this.armToast(t);
    },
    armToast(t) {  // таймер автоскрытия; новый инцидент в той же карточке продлевает его
      clearTimeout(this._deb["toast" + t.id]);
      this._deb["toast" + t.id] = setTimeout(() => this.closeToast(t.id), t.info ? 5000 : 20000);
    },
    closeToast(id) { this.toasts = this.toasts.filter((t) => t.id !== id); },
    openToast(t) {
      this.closeToast(t.id);
      if (t.items && t.items.length > 1) { this.inc.f = { status: "open", severity: "", rule_id: "", src_ip: t.ip }; location.hash = "#/incidents"; if (this.route === "incidents") this.loadIncidents(); }
      else if (t.iid) location.hash = `#/incidents/${t.iid}`;
    },
    seen() { this.unseen = 0; },
    incWord(n) { return plural(n, "инцидент", "инцидента", "инцидентов"); },
    tickTitle() {
      if (this.unseen > 0) {
        this.blink = !this.blink;
        document.title = this.blink ? `(${this.unseen}) ${plural(this.unseen, "новый инцидент", "новых инцидента", "новых инцидентов")}` : this.baseTitle;
      } else if (document.title !== this.baseTitle) {
        document.title = this.baseTitle;
      }
    },

    // ---------- шапка ----------
    // в шапке — сенсор с самым свежим heartbeat
    get sensor() {
      return this.sensors.reduce((a, s) => (!a || new Date(s.last_heartbeat) > new Date(a.last_heartbeat) ? s : a), null);
    },
    get elapsed() {
      const ep = this.stats.epoch;
      return ep ? (this.now + this.clockSkew - new Date(ep.started_at).getTime()) / 1000 : null;
    },
    get epochLabel() {
      const ep = this.stats.epoch;
      if (!ep) return "сенсор ещё не включался";
      return (ep.kind === "demo_reset" ? "режим демо с " : "сенсор включён ") + fmt.dt(ep.started_at);
    },
    async logout() { await api("/api/auth/logout", { method: "POST" }).catch(() => { }); location.href = "/login"; },
    async demoReset() {
      if (!confirm("Начать новый отсчёт? Счётчики и таймер обнулятся, данные останутся.")) return;
      await api("/api/admin/demo-reset", { method: "POST" });
    },

    // ---------- Обзор ----------
    async loadOverview() {
      const d = await api("/api/overview");
      this.clockSkew = new Date(d.server_time).getTime() - Date.now();
      this.setStats(d.stats);
      this.sensors = d.sensors;
      this.ov.recent = d.recent;
      this.ov.hot = d.hot_incidents;
      this.ov.countries = d.countries;
      Minutes.build(d.series, Date.now() + this.clockSkew);
      await this.$nextTick();
      Charts.put("ovChart", Minutes.chart());
      const counts = {};
      d.countries.forEach((c) => (counts[c.country] = c.n));
      const el = document.getElementById("map");
      if (el) await WorldMap.mount(el, counts);
    },
    async loadHot() {
      const d = await api("/api/incidents?status=open&per_page=10");
      this.ov.hot = d.items;
    },
    countryName(iso) { return WorldMap.name(iso); },

    // ---------- События ----------
    async loadEvents() {
      const f = this.ev.f, q = new URLSearchParams({ page: this.ev.page, per_page: this.ev.per });
      Object.entries(f).forEach(([k, v]) => v && q.set(k, v.trim ? v.trim() : v));
      if (!this.ev.facets.length) api("/api/events/facets").then((x) => (this.ev.facets = x));
      const d = await api("/api/events?" + q);
      Object.assign(this.ev, { items: d.items, total: d.total, capped: d.total_capped, fresh: 0 });
    },
    evTypes() {
      return [...new Set(this.ev.facets.filter((x) => !this.ev.f.source || x.source === this.ev.f.source).map((x) => x.event_type))];
    },
    evFilter(k, v) { this.ev.f[k] = v; this.ev.page = 1; location.hash = "#/events"; if (this.route === "events") this.loadEvents(); },
    evReset() { Object.keys(this.ev.f).forEach((k) => (this.ev.f[k] = "")); this.ev.page = 1; this.loadEvents(); },
    async evOpen(id) { this.ev.detail = await api("/api/events/" + id); },
    get evPages() { return Math.max(1, Math.ceil(Math.min(this.ev.total, 10000) / this.ev.per)); },
    evExport() {
      const f = this.ev.f, q = new URLSearchParams({ scope: "all" });
      ["source", "event_type", "src_ip", "q"].forEach((k) => f[k] && q.set(k, f[k]));
      location.href = "/api/export/events.csv?" + q;
    },

    // ---------- Инциденты ----------
    async loadIncidents() {
      const q = new URLSearchParams({ page: this.inc.page, per_page: this.inc.per });
      Object.entries(this.inc.f).forEach(([k, v]) => v && q.set(k, v));
      if (!this.rules.rules.length) api("/api/rules").then((r) => (this.rules = r));
      const d = await api("/api/incidents?" + q);
      Object.assign(this.inc, { items: d.items, total: d.total });
    },
    get incPages() { return Math.max(1, Math.ceil(this.inc.total / this.inc.per)); },
    async loadCard() {
      this.card = await api("/api/incidents/" + this.params.id);
      if (!this.users.length) api("/api/auth/users").then((u) => (this.users = u));
    },
    async setStatus(status) {
      let resolution = null;
      if (status === "closed" || status === "false_positive") {
        resolution = prompt(status === "closed" ? "Вывод по инциденту (что это было, что сделано):" : "Почему это ложное срабатывание?", "");
        if (resolution === null) return;
      }
      await this.act(() => api(`/api/incidents/${this.params.id}/status`, { method: "POST", body: { status, resolution } }));
    },
    async assign(uid) {
      await this.act(() => api(`/api/incidents/${this.params.id}/assign`, { method: "POST", body: { user_id: uid ? Number(uid) : null } }));
    },
    async toggleStep(s, run = false) {
      await this.act(() => api(`/api/incidents/${this.params.id}/steps/${s.step_no}`, { method: "POST", body: { done: run ? true : !s.done, run } }));
    },
    async addComment() {
      if (!this.commentText.trim()) return;
      await this.act(() => api(`/api/incidents/${this.params.id}/comments`, { method: "POST", body: { text: this.commentText } }));
      this.commentText = "";
    },
    async act(fn) {
      this.busy = true;
      try { await fn(); await this.loadCard(); } catch (e) { alert(e.message); } finally { this.busy = false; }
    },
    stepResult(r) {
      if (!r) return "";
      if (r.error) return "ошибка: " + r.error;
      const out = [];
      if ("country" in r) out.push("страна: " + (r.country ? `${r.country} (${WorldMap.name(r.country)})` : "не определена"));
      if ("linked" in r) out.push(`привязано событий: ${r.linked}`);
      if (r.until) out.push("бан до " + fmt.dt(r.until));
      if (r.artifacts) out.push(r.artifacts.length ? `файлов: ${r.artifacts.length}` : "файлов нет");
      return out.join(" · ");
    },
    // Сводка «что делал атакующий» простым языком — из связанных событий карточки
    attackStory(card) {
      const ev = [...(card?.events || [])].sort((a, b) => new Date(a.ts) - new Date(b.ts));
      const uniq = (arr) => [...new Set(arr.filter(Boolean))];
      const failed = card?.failed_logins ?? ev.filter(e => e.event_type === "login.failed").length;
      const creds = card?.creds ?? uniq(ev.filter(e => e.event_type === "login.success").map(e => `${e.username} / ${e.password}`));
      const kind = (c) => {
        if (/\b(wget|curl|tftp|ftpget)\b/.test(c)) return "скачивание";
        if (/echo\s+-[a-z]*e[a-z]*\s.*\\x[0-9a-f]{2}/i.test(c)) return "запись файла по кусочкам";
        if (/chmod|\.\/|sh\s/.test(c)) return "запуск";
        if (/uname|whoami|\bid\b|cpuinfo|free|\bw\b|ifconfig|\/etc\/passwd|nproc|lscpu/.test(c)) return "разведка";
        return "";
      };
      const cmdsAll = uniq(ev.filter(e => e.command && e.event_type?.startsWith("command")).map(e => e.command.trim()));
      let hexWrites = 0; const cmds = [];
      for (const c of cmdsAll) {
        if (/^(tftp|wget|curl|ftpget|busybox|sh|-?bash):\s/i.test(c)) continue;   // это вывод ошибок, а не команды
        const k = kind(c);
        if (k === "запись файла по кусочкам") { hexWrites++; continue; }   // сотни одинаковых echo -ne \x.. — свернём в одну строку
        cmds.push({ text: c.length > 160 ? c.slice(0, 160) + "…" : c, kind: k });
      }
      const urls = uniq([
        ...ev.flatMap(e => (e.command || "").match(/(?:https?|ftp|tftp):\/\/[^\s"';|&)]+/g) || []),
        ...ev.filter(e => e.event_type?.startsWith("file.") && /:\/\//.test(e.uri || "")).map(e => e.uri),
        ...(card?.artifacts || []).map(a => a.url).filter(u => /:\/\//.test(u || "")),
      ]);
      const web = ev.filter(e => e.source === "angie");
      const webPaths = uniq(web.map(e => e.uri)).slice(0, 8);
      return { failed, creds, cmds, hexWrites, urls, files: (card?.artifacts || []).length,
               web: web.length, webPaths, scans: ev.filter(e => e.source === "nftables").length };
    },
    showAllFiles: false,
    incMttd(i) { return (new Date(i.created_at) - new Date(i.first_event_at)) / 1000; },
    incMttr(i) { return i.closed_at ? (new Date(i.closed_at) - new Date(i.created_at)) / 1000 : null; },
    mitreUrl(t) { return "https://attack.mitre.org/techniques/" + t.replace(".", "/") + "/"; },

    // ---------- Правила ----------
    async loadRules() { this.rules = await api("/api/rules"); },
    async toggleRule(r) {
      try { await api(`/api/rules/${r.id}/toggle`, { method: "POST", body: { enabled: !r.enabled } }); }
      catch (e) { alert(e.message); }
      await this.loadRules();
    },
    async showYaml(r) { this.yaml = await api(`/api/rules/${r.id}/yaml`); },
    ruleName(id) { const r = this.rules.rules.find((x) => x.id === id); return r ? r.name : id; },
    condRu(t) { return { single: "одиночное", threshold: "порог", sequence: "последовательность", multi: "комбинация" }[t] || t; },

    // ---------- Метрики ----------
    async loadMetrics() {
      const d = await api("/api/metrics?scope=" + this.mt.scope);
      this.mt.d = d;
      await this.$nextTick();
      const dough = (id, rows, colors, names) => Charts.put(id, {
        type: "doughnut",
        data: { labels: rows.map((r) => names[r.k] || r.k), datasets: [{ data: rows.map((r) => r.n), backgroundColor: rows.map((r) => colors[r.k] || "#56677a"), borderColor: "#131b23" }] },
        options: { maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
      });
      dough("mSev", d.by_severity, SEV_COLOR, SEV_RU);
      dough("mStatus", d.by_status, STATUS_COLOR, STATUS_RU);
      Charts.put("mRule", {
        type: "bar",
        data: { labels: d.by_rule.map((r) => this.ruleName(r.k)), datasets: [{ data: d.by_rule.map((r) => r.n), backgroundColor: "#1f7f8e" }] },
        options: { indexAxis: "y", maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } },
      });
      // события по источникам во времени
      // непрерывная шкала: пустые интервалы заполняем нулями, иначе линия «перескакивает» дыры
      const ms = d.series.map((r) => new Date(r.t).getTime());
      const times = [];
      if (ms.length) {
        const step = d.bucket * 1000, last = Math.max(...ms);
        for (let t = Math.min(...ms); t <= last && times.length < 2000; t += step) times.push(new Date(t).toISOString());
      }
      d.series.forEach((r) => (r.t = new Date(r.t).toISOString()));
      const lbl = times.map((t) => {
        const x = new Date(t);
        return d.bucket >= 86400 ? x.toLocaleDateString("ru-RU") : d.bucket >= 3600 ? `${x.toLocaleDateString("ru-RU").slice(0, 5)} ${fmt.hm(x)}` : fmt.hm(x);
      });
      const srcs = [...new Set(d.series.map((r) => r.source))];
      Charts.put("mSeries", {
        type: "line",
        data: {
          labels: lbl,
          datasets: srcs.map((s) => ({
            label: s, borderColor: SRC_COLOR[s], backgroundColor: SRC_COLOR[s] + "33", fill: true, tension: 0.25, pointRadius: 0,
            data: times.map((t) => (d.series.find((r) => r.t === t && r.source === s) || { n: 0 }).n),
          })),
        },
        options: { maintainAspectRatio: false, interaction: { mode: "index", intersect: false }, scales: { x: { ticks: { maxTicksLimit: 12 } }, y: { beginAtZero: true, stacked: true } }, plugins: { legend: { position: "bottom" } } },
      });
      if (!this.rules.rules.length) this.loadRules().then(() => this.route === "metrics" && Charts.items.mRule && (Charts.items.mRule.data.labels = d.by_rule.map((r) => this.ruleName(r.k)), Charts.items.mRule.update()));
    },
    topTitle(k) {
      return { ip: "IP-адреса", country: "Страны", username: "Логины", password: "Пароли", command: "Команды", uri: "URI сайта", user_agent: "User-Agent / SSH-клиенты", dst_port: "Порты назначения" }[k] || k;
    },
    exportCsv(what) { location.href = `/api/export/${what}.csv?scope=${this.mt.scope}`; },

    // ---------- Блокировки ----------
    async loadBans() { this.bans = await api("/api/ui/bans"); },
    async addBan() {
      try {
        await api("/api/ui/bans", { method: "POST", body: { ip: this.banForm.ip, minutes: Number(this.banForm.minutes), reason: this.banForm.reason } });
        this.banForm.ip = "";
        await this.loadBans();
      } catch (e) { alert(e.message); }
    },
    async unban(b) {
      if (!confirm(`Снять блокировку ${b.ip}?`)) return;
      try { await api("/api/ui/bans/" + b.id, { method: "DELETE" }); } catch (e) { alert(e.message); }
      await this.loadBans();
    },
    left(ts) { return fmt.dur(Math.max(0, (new Date(ts).getTime() - this.now - this.clockSkew) / 1000)); },

    // ---------- Интеграция ----------
    async loadIntegration() {
      WorldMap.load().catch(() => { });  // названия стран для «пути события»
      await this.refreshIntegration();
      await this.loadTrace(this.params.id);
      this.ig.timer = setInterval(() => this.refreshIntegration(), 3000);
    },
    async refreshIntegration() {
      const s = await api("/api/integration");
      this.ig.s = s;
      this.sensors = s.sensors;
      this.ig.sensor = s.sensors.reduce((a, x) => (!a || new Date(x.last_heartbeat) > new Date(a.last_heartbeat) ? x : a), null);
    },
    async loadTrace(id) {
      try { this.ig.trace = await api("/api/integration/trace" + (id ? "?event_id=" + id : "")); }
      catch (_) { this.ig.trace = null; }
    },
    flash(keys, ms) {
      keys.forEach((k) => {
        this.pulse[k] = true;
        clearTimeout(this._deb["p_" + k]);
        this._deb["p_" + k] = setTimeout(() => (this.pulse[k] = false), ms);
      });
    },
    ago(ts) {
      if (!ts) return "—";
      const sec = Math.max(0, (this.now + this.clockSkew - new Date(ts).getTime()) / 1000);
      return sec < 2 ? "только что" : fmt.dur(sec) + " назад";
    },
    spoolText() {
      const b = this.ig.sensor?.info?.spool_bytes || 0;
      return b ? (b / 1024).toFixed(1).replace(".", ",") + " КБ" : "0";
    },
    sumSkipped() { return Object.values(this.ig.s?.flow.sources || {}).reduce((a, x) => a + x.skipped, 0); },
    delayText() {
      const d = Object.values(this.ig.s?.flow.sources || {}).filter((x) => x.delay_ms != null).map((x) => x.delay_ms);
      return d.length ? fmt.dur(Math.min(...d) / 1000) + " – " + fmt.dur(Math.max(...d) / 1000) : "—";
    },
    srcDb(src) { return (this.ig.s?.by_source || []).find((x) => x.source === src) || {}; },
    traceFields() {
      const e = this.ig.trace?.event || {};
      const names = { id: "id", ts: "время", received_at: "принято", sensor: "сенсор", source: "источник", event_type: "тип",
        src_ip: "src_ip", src_port: "src_port", dst_port: "dst_port", country: "страна", username: "логин", password: "пароль",
        command: "команда", http_method: "метод", uri: "uri", status: "статус", user_agent: "клиент", session_id: "сессия" };
      return Object.keys(names).filter((k) => e[k] != null && e[k] !== "")
        .map((k) => [names[k], k === "ts" || k === "received_at" ? fmt.dt(e[k]) : k === "country" ? e[k] + " · " + WorldMap.name(e[k]) : String(e[k])]);
    },

    // ---------- Аудит ----------
    async loadAudit() { this.audit = await api("/api/admin/audit"); },
  };
}

document.addEventListener("alpine:init", () => Alpine.data("soc", soc));
