(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const ANSI_RE = /\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)/g;
  const MARKER_RE = /__SHX_[BE]_[0-9a-f]{8}(?:_-?\d+)?__/g;
  const WRAP_BEGIN_RE = /printf '\\n__SHX_B_[0-9a-f]{8}__\\n'; /g;
  const WRAP_END_RE = /; printf '\\n__SHX_E_[0-9a-f]{8}_%s__\\n' "\$\?"/g;
  const WRAP_CMD_RE = / & echo __SHX_E_[0-9a-f]{8}_%ERRORLEVEL%__/g;
  const WRAP_PS_RE = /; Write-Output "__SHX_E_[0-9a-f]{8}_\$LASTEXITCODE__"/g;
  const MARKER_LINE_RE = /(?:\r?\n)?__SHX_[BE]_[0-9a-f]{8}(?:_-?\d+)?__(?:\r?\n)?/g;
  const stripAnsi = (s) => s.replace(ANSI_RE, "").replace(MARKER_RE, "");

  function cleanTermOutput(data) {
    return String(data)
      .replace(WRAP_BEGIN_RE, "")
      .replace(WRAP_END_RE, "")
      .replace(WRAP_CMD_RE, "")
      .replace(WRAP_PS_RE, "")
      .replace(MARKER_LINE_RE, (m) =>
        m.startsWith("\n") && m.endsWith("\n") ? "\r\n" : ""
      );
  }

  const state = {
    token: null,
    sessions: [],
    current: null,
    ws: null,
    term: null,
    fit: null,
    localEcho: false,
    cursor: 0,
    secretArmed: false,
    arsenal: [],
    arsenalFilter: "all",
    artifacts: [],
    findings: null,
    bySession: {},
    pollTimers: {},
    stats: null,
    follow: true,
    audit: [],
    auditFilter: "",
    sessionFilter: "",
    palette: { open: false, items: [], index: 0 },
    modalResolve: null,
  };

  // ------------------------------------------------------------------ dom
  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = String(v);
      else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2), v);
      } else {
        node.setAttribute(k, String(v));
      }
    }
    for (const child of children) {
      if (child === undefined || child === null) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function fmtBytes(n) {
    const num = Number(n) || 0;
    if (num < 1024) return `${num} B`;
    if (num < 1024 * 1024) return `${(num / 1024).toFixed(1)} KB`;
    return `${(num / (1024 * 1024)).toFixed(2)} MB`;
  }

  function fmtTime(ts) {
    const d = ts ? new Date(ts * 1000) : new Date();
    return d.toTimeString().slice(0, 8);
  }

  function copyText(text, label = "Copied") {
    if (!navigator.clipboard) {
      toast("Clipboard unavailable", "warn");
      return;
    }
    navigator.clipboard.writeText(text).then(
      () => toast(label, "ok"),
      () => toast("Copy failed", "err")
    );
  }

  // ------------------------------------------------------------------ api
  async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {}, {
      Authorization: `Bearer ${state.token}`,
    });
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    if (!res.ok) {
      const raw = await res.text();
      let detail = raw;
      try {
        const parsed = JSON.parse(raw);
        if (parsed && parsed.detail) detail = parsed.detail;
      } catch (e) {
        /* use raw text */
      }
      throw new Error(`${res.status} ${detail}`);
    }
    return res.json();
  }

  function send(obj) {
    if (state.ws && state.ws.readyState === WebSocket.OPEN) {
      state.ws.send(JSON.stringify(obj));
    }
  }

  // --------------------------------------------------------------- toasts
  function toast(message, kind = "info") {
    const host = $("toasts");
    if (!host) return;
    const item = el("div", { class: `toast ${kind}`, text: message });
    item.addEventListener("click", () => item.remove());
    host.append(item);
    setTimeout(() => item.remove(), 4000);
  }

  // --------------------------------------------------------------- modals
  function closeModal(fallbackValue) {
    const overlay = $("modal");
    if (overlay) overlay.classList.add("hidden");
    const resolve = state.modalResolve;
    state.modalResolve = null;
    if (resolve) resolve(fallbackValue);
  }

  function openModal({ title, body, actions }) {
    $("modal-title").textContent = title;
    const bodyEl = $("modal-body");
    bodyEl.replaceChildren();
    if (typeof body === "string") {
      bodyEl.append(el("div", { text: body }));
    } else if (body) {
      bodyEl.append(body);
    }

    const acts = $("modal-actions");
    acts.replaceChildren();
    for (const a of actions) {
      acts.append(
        el("button", {
          class: `btn small ${a.kind || ""}`.trim(),
          text: a.label,
          onclick: async () => {
            if (!a.keep) $("modal").classList.add("hidden");
            await a.onClick?.();
          },
        })
      );
    }
    $("modal").classList.remove("hidden");
  }

  function confirmModal({
    title,
    body,
    confirm = "Approve",
    cancel = "Deny",
    danger = false,
  }) {
    if (state.modalResolve) closeModal(false);
    return new Promise((resolve) => {
      const done = (val) => {
        if (state.modalResolve === done) state.modalResolve = null;
        resolve(val);
      };
      state.modalResolve = done;
      openModal({
        title,
        body,
        actions: [
          { label: cancel, onClick: () => done(false) },
          {
            label: confirm,
            kind: danger ? "danger" : "primary",
            onClick: () => done(true),
          },
        ],
      });
    });
  }

  function promptModal({
    title,
    label,
    placeholder = "",
    value = "",
    confirm = "OK",
  }) {
    if (state.modalResolve) closeModal(null);
    return new Promise((resolve) => {
      const done = (val) => {
        if (state.modalResolve === done) state.modalResolve = null;
        resolve(val);
      };
      state.modalResolve = done;

      const input = el("input", {
        class: "input",
        placeholder,
        value,
        autocomplete: "off",
        spellcheck: "false",
      });
      const body = el(
        "div",
        {},
        label ? el("div", { class: "muted", style: "margin-bottom:8px", text: label }) : null,
        input
      );
      const submit = () => {
        $("modal").classList.add("hidden");
        done(input.value.trim());
      };
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          submit();
        }
      });

      openModal({
        title,
        body,
        actions: [
          { label: "Cancel", onClick: () => done(null) },
          { label: confirm, kind: "primary", onClick: () => done(input.value.trim()) },
        ],
      });
      setTimeout(() => {
        input.focus();
        input.select();
      }, 20);
    });
  }

  // ------------------------------------------------------------- terminal
  function writeTerm(data) {
    const cleaned = cleanTermOutput(data);
    if (!cleaned) return;
    if (state.term) {
      state.term.write(cleaned);
      if (state.follow) state.term.scrollToBottom();
      return;
    }
    const pre = $("term-fallback");
    pre.textContent += stripAnsi(cleaned);
    if (pre.textContent.length > 400000) {
      pre.textContent = pre.textContent.slice(-250000);
    }
    if (state.follow) pre.scrollTop = pre.scrollHeight;
  }

  function fallbackKey(e) {
    let data = null;
    if (e.ctrlKey && e.key.length === 1) {
      data = String.fromCharCode(e.key.toUpperCase().charCodeAt(0) & 0x1f);
    } else if (e.key === "Enter") {
      data = "\r";
    } else if (e.key === "Backspace") {
      data = "\x7f";
    } else if (e.key === "Tab") {
      data = "\t";
    } else if (e.key === "Escape") {
      data = "\x1b";
    } else if (e.key === "ArrowUp") {
      data = "\x1b[A";
    } else if (e.key === "ArrowDown") {
      data = "\x1b[B";
    } else if (e.key === "ArrowRight") {
      data = "\x1b[C";
    } else if (e.key === "ArrowLeft") {
      data = "\x1b[D";
    } else if (e.key === "Home") {
      data = "\x1b[H";
    } else if (e.key === "End") {
      data = "\x1b[F";
    } else if (e.key === "Delete") {
      data = "\x1b[3~";
    } else if (e.key.length === 1) {
      data = e.key;
    }
    if (data === null) return;
    e.preventDefault();
    send({ type: "write", data });
    if (state.localEcho) {
      if (data === "\r") writeTerm("\r\n");
      else if (/^[\x20-\x7e]$/.test(data)) writeTerm(data);
    }
  }

  function updateTermSize(cols, rows) {
    const badge = $("term-size");
    if (badge) badge.textContent = `${cols}×${rows}`;
  }

  function initTerminal() {
    const container = $("terminal");
    if (window.Terminal && window.FitAddon && window.FitAddon.FitAddon) {
      const term = new window.Terminal({
        cursorBlink: true,
        fontSize: 13,
        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
        scrollback: 8000,
        theme: {
          background: "#080b12",
          foreground: "#d7deea",
          cursor: "#7ee787",
          selectionBackground: "#264f78",
        },
      });
      const fit = new window.FitAddon.FitAddon();
      term.loadAddon(fit);
      term.open(container);
      try {
        fit.fit();
      } catch (e) {
        /* container not sized yet */
      }
      updateTermSize(term.cols, term.rows);
      term.onData((data) => {
        send({ type: "write", data });
        if (state.localEcho) {
          if (data === "\r") term.write("\r\n");
          else if (/^[\x20-\x7e]$/.test(data)) term.write(data);
        }
      });
      term.onResize(({ cols, rows }) => {
        updateTermSize(cols, rows);
        send({ type: "resize", cols, rows });
      });
      state.term = term;
      state.fit = fit;
      $("term-fallback").style.display = "none";
      $("term-input").style.display = "none";
      container.addEventListener("click", () => term.focus());
      const observer = new ResizeObserver(() => {
        try {
          fit.fit();
        } catch (e) {
          /* ignore */
        }
      });
      observer.observe(container);
      term.focus();
    } else {
      $("term-fallback").style.display = "block";
      const input = $("term-input");
      input.style.display = "block";
      input.addEventListener("keydown", fallbackKey);
      container.addEventListener("click", () => input.focus());
      input.focus();
    }
  }

  // ---------------------------------------------------------------- audit
  function actorClass(actor) {
    if (actor.startsWith("human")) return "human";
    if (actor.startsWith("agent")) return "agent";
    return "shx";
  }

  function renderAudit() {
    const log = $("audit-log");
    if (!log) return;
    const q = state.auditFilter.toLowerCase();
    const frag = document.createDocumentFragment();
    const rows = q
      ? state.audit.filter(
          (r) => r.actor.toLowerCase().includes(q) || r.text.toLowerCase().includes(q)
        )
      : state.audit;

    if (rows.length === 0) {
      log.replaceChildren(el("div", { class: "empty", text: "No audit events." }));
      return;
    }

    for (const r of rows) {
      frag.append(
        el(
          "div",
          { class: "audit-row" },
          el("span", { class: "audit-time", text: r.time }),
          el("span", { class: `actor ${actorClass(r.actor)}`, text: r.actor }),
          el("code", { text: r.text })
        )
      );
    }
    log.replaceChildren(frag);
    log.scrollTop = log.scrollHeight;
  }

  function audit(actor, data, ts = null) {
    const text = stripAnsi(String(data)).replace(/\r/g, "").trim().slice(0, 600);
    if (!text) return;
    state.audit.push({
      time: fmtTime(ts),
      actor: String(actor || "shx"),
      text,
    });
    if (state.audit.length > 400) {
      state.audit = state.audit.slice(-400);
    }
    renderAudit();
  }

  function updateSecret(armed) {
    state.secretArmed = armed;
    const badge = $("secret-badge");
    if (badge) badge.classList.toggle("hidden", !armed);
    const button = $("btn-secret");
    if (button) button.classList.toggle("armed", armed);
  }

  // -------------------------------------------------------------- session
  function setDriverBadge(driver) {
    const badge = $("driver-badge");
    if (!badge) return;
    if (driver) {
      const human = driver.startsWith("human");
      badge.textContent = human ? "human driving" : "agent driving";
      badge.className = "badge " + (human ? "human" : "agent");
    } else {
      badge.textContent = "";
      badge.className = "badge";
    }
  }

  function updateInfo(info) {
    state.current = info;
    $("session-title").textContent = info.name;
    $("session-meta").textContent = `${info.id} · ${info.peer} · ${info.dialect}`;
    setDriverBadge(info.driver);
    updateSecret(!!info.secret_armed);
    $("io-badge").textContent = `${fmtBytes(info.bytes_in)} in / ${fmtBytes(info.bytes_out)} out`;
    state.localEcho = false;
    renderTarget(info);
  }

  function sessionAvatar(s) {
    const os = (s.caps && s.caps.os ? s.caps.os : "").toLowerCase();
    if (os.startsWith("windows")) return "🪟";
    if (s.caps && s.caps.probed) return "🐧";
    return "◈";
  }

  function renderSessions() {
    const ul = $("session-list");
    const q = state.sessionFilter.toLowerCase();
    const filtered = q
      ? state.sessions.filter(
          (s) =>
            s.name.toLowerCase().includes(q) ||
            s.id.toLowerCase().includes(q) ||
            s.peer.toLowerCase().includes(q)
        )
      : state.sessions;

    if (filtered.length === 0) {
      ul.replaceChildren(
        el("li", {
          class: "empty",
          text: state.sessions.length ? "No matching sessions." : "No sessions yet. Click + to listen.",
        })
      );
      return;
    }

    const frag = document.createDocumentFragment();
    for (const s of filtered) {
      const isCurrent = state.current && state.current.id === s.id;
      const dead = s.state === "dead";
      const card = el("li", {
        class: `session-card${isCurrent ? " active" : ""}${dead ? " dead" : ""}`,
        onclick: () => selectSession(s),
      });

      const tags = el("div", { class: "s-tags" }, el("span", { class: "badge", text: s.dialect }));
      if (s.caps && s.caps.tty) {
        tags.append(el("span", { class: "badge tty", text: "tty" }));
      }
      if (s.driver) {
        const cls = s.driver.startsWith("human") ? "human" : "agent";
        tags.append(el("span", { class: `badge ${cls}`, text: s.driver }));
      }

      card.append(
        el("div", { class: "avatar", text: sessionAvatar(s) }),
        el(
          "div",
          {},
          el(
            "div",
            { class: "s-name" },
            el("span", { class: `dot ${dead ? "dead" : "live"}` }),
            el("span", { text: s.name })
          ),
          el("div", { class: "s-peer", text: `${s.peer} · :${s.port}` }),
          tags
        )
      );
      frag.append(card);
    }
    ul.replaceChildren(frag);
  }

  function sessionState(sid) {
    if (!sid) return null;
    if (!state.bySession[sid]) {
      state.bySession[sid] = { jobs: {}, artifacts: [], findings: null, lastRun: null };
    }
    return state.bySession[sid];
  }

  async function refreshSessions() {
    try {
      state.sessions = await api("/api/sessions");
      const pill = $("daemon-status");
      if (pill) pill.classList.remove("offline");
      const liveCount = state.sessions.filter((s) => s.state !== "dead").length;
      $("daemon-text").textContent = state.current
        ? `attached ${state.current.name} · ${liveCount}/${state.sessions.length} live`
        : `${liveCount}/${state.sessions.length} live`;

      if (!state.current && state.sessions.length > 0) {
        const savedId = localStorage.getItem("shx_session");
        const target =
          (savedId && state.sessions.find((s) => s.id === savedId)) ||
          state.sessions.find((s) => s.state !== "dead") ||
          state.sessions[0];
        if (target) connect(target);
      } else {
        renderSessions();
      }
      if (state.current) {
        const fresh = state.sessions.find((s) => s.id === state.current.id);
        if (fresh) updateInfo(fresh);
      }
    } catch (e) {
      const pill = $("daemon-status");
      if (pill) pill.classList.add("offline");
      $("daemon-text").textContent = "daemon unreachable";
    }
  }

  async function refreshStats() {
    try {
      const s = await api("/api/stats");
      state.stats = s;
      const box = $("stats-mini");
      box.replaceChildren(
        el("div", {}, "sessions: ", el("b", { text: `${s.live}/${s.sessions}` })),
        el("div", {}, "bus: ", el("b", { text: `${s.bus_events} ev · ${fmtBytes(s.bus_bytes)}` }))
      );
    } catch (e) {
      /* ignore stats error */
    }
  }

  // ------------------------------------------------------------ approval
  function buildApprovalBody(req) {
    return el(
      "div",
      {},
      el("div", { text: `Agent wants to execute a gated command (${req.reason || "approval required"}):` }),
      el("pre", { text: req.cmd })
    );
  }

  async function handleApproval(msg) {
    let req;
    try {
      req = JSON.parse(msg.data);
    } catch (e) {
      return;
    }
    audit("shx:approval", req.cmd, msg.ts);
    const ok = await confirmModal({
      title: "Approval required",
      body: buildApprovalBody(req),
      confirm: "Run as human",
      cancel: "Deny",
      danger: true,
    });
    if (!ok) {
      audit("shx", `denied: ${req.cmd}`);
      toast("Command denied", "warn");
      return;
    }
    if (!state.current) return;
    try {
      const result = await api(`/api/sessions/${state.current.id}/exec`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cmd: req.cmd,
          approved: true,
          holder: "human:web",
          budget: 4096,
        }),
      });
      audit("human:web", `approved: ${req.cmd} (state=${result.state})`);
      if (result.output) audit("shx", result.output);
      toast(`Approved (${result.state})`, "ok");
    } catch (e) {
      audit("shx", `approval run failed: ${e.message}`);
      toast(`Approval failed: ${e.message}`, "err");
    }
  }

  // ----------------------------------------------------------- websocket
  function updateCursor(seq) {
    if (typeof seq === "number" && seq > state.cursor) {
      state.cursor = seq;
      const badge = $("cursor-badge");
      if (badge) badge.textContent = `cursor ${state.cursor}`;
    }
  }

  function handleMessage(msg) {
    if (msg.type === "info") {
      updateInfo(msg.session);
      return;
    }
    if (msg.type === "event") {
      updateCursor(msg.seq);
      if (typeof msg.secret === "boolean") updateSecret(msg.secret);
      if (msg.direction === "sys" && msg.actor === "shx:approval") {
        handleApproval(msg);
        return;
      }
      if (msg.direction === "out") {
        writeTerm(msg.data);
      } else if (msg.direction === "in") {
        audit(msg.actor, msg.data, msg.ts);
      } else {
        writeTerm(msg.data);
        audit("shx", msg.data, msg.ts);
      }
      return;
    }
    if (msg.type === "secret") {
      updateSecret(!!msg.armed);
      return;
    }
    if (msg.type === "lease") {
      setDriverBadge(msg.driver);
    }
  }

  function connect(session) {
    if (state.ws) {
      try {
        state.ws.close();
      } catch (e) {
        /* ignore */
      }
    }
    state.current = session;
    localStorage.setItem("shx_session", session.id);
    state.cursor = 0;
    $("cursor-badge").textContent = "cursor 0";
    if (state.term) state.term.clear();
    $("term-fallback").textContent = "";
    const st = sessionState(session.id);
    state.findings = st.findings;
    if (st.lastRun) {
      showRunResult(st.lastRun.id, st.lastRun.res, st.jobs[st.lastRun.id]);
    } else {
      $("run-result").classList.add("hidden");
      $("run-result").replaceChildren();
    }
    if (st.findings) {
      renderFindings(st.findings);
      const count = countFindings(st.findings.findings);
      $("findings-count").textContent = String(count);
      $("findings-count").classList.toggle("hidden", count === 0);
    } else {
      $("findings-body").replaceChildren(
        el("div", { class: "empty", text: "Run a tool, then analyze its artifact." })
      );
      $("findings-count").textContent = "0";
      $("findings-count").classList.add("hidden");
    }
    $("artifact-path").value = "";
    updateInfo(session);
    renderSessions();
    renderArsenal();
    loadArtifacts();

    const proto = location.protocol === "https:" ? "wss" : "ws";
    const url = `${proto}://${location.host}/ws/${session.id}?token=${encodeURIComponent(state.token)}`;
    const ws = new WebSocket(url);
    state.ws = ws;

    ws.onopen = () => {
      const pill = $("daemon-status");
      if (pill) pill.classList.remove("offline");
      $("daemon-text").textContent = `attached ${session.name}`;
      send({
        type: "resize",
        cols: state.term ? state.term.cols : 160,
        rows: state.term ? state.term.rows : 40,
      });
    };
    ws.onmessage = (ev) => {
      try {
        handleMessage(JSON.parse(ev.data));
      } catch (e) {
        /* ignore malformed ws frame */
      }
    };
    ws.onclose = () => {
      $("daemon-text").textContent = "detached";
    };
  }

  function selectSession(session) {
    connect(session);
  }

  // -------------------------------------------------------------- arsenal
  async function loadArsenal() {
    try {
      state.arsenal = await api("/api/arsenal");
      renderArsenal();
    } catch (e) {
      $("tool-list").replaceChildren(
        el("div", { class: "empty", text: `Failed to load arsenal: ${e.message}` })
      );
    }
  }

  function renderArsenalFilters() {
    const counts = { all: state.arsenal.length };
    for (const t of state.arsenal) {
      counts[t.category] = (counts[t.category] || 0) + 1;
    }
    const order = ["all", "enum", "docker", "windows"];
    for (const cat of Object.keys(counts)) {
      if (!order.includes(cat)) order.push(cat);
    }

    const frag = document.createDocumentFragment();
    for (const cat of order) {
      if (!counts[cat] && cat !== "all") continue;
      const active = state.arsenalFilter === cat;
      const chip = el(
        "button",
        {
          class: `chip${active ? " active" : ""}`,
          onclick: () => {
            state.arsenalFilter = cat;
            renderArsenal();
          },
        },
        cat,
        el("span", { class: "n", text: counts[cat] || 0 })
      );
      frag.append(chip);
    }
    $("arsenal-filters").replaceChildren(frag);
  }

  function toolCard(t) {
    const argsInput = el("input", {
      class: "input compact grow",
      placeholder: "extra args (optional)",
      autocomplete: "off",
      spellcheck: "false",
    });

    const runBtn = el("button", {
      class: "btn small primary",
      text: "Run",
      onclick: () => runTool(t.id, argsInput.value.trim()),
    });
    if (!t.present) runBtn.disabled = true;

    const fetchBtn = t.present
      ? el("button", {
          class: "btn small ghost",
          title: "Re-sync tool",
          text: "⟳",
          onclick: () => syncTools([t.id]),
        })
      : el("button", {
          class: "btn small",
          text: "Fetch",
          onclick: () => syncTools([t.id]),
        });

    const sid = state.current?.id;
    const st = sid ? sessionState(sid) : null;
    const job = st ? st.jobs[t.id] : null;
    const hasArtifact = st ? st.artifacts.some((a) => a.name === t.id) : false;

    let jobBadge = null;
    if (job) {
      if (job.error) {
        jobBadge = el("span", { class: "badge secret", text: "status error" });
      } else {
        jobBadge = el("span", {
          class: `badge ${job.done ? "live" : "agent"}`,
          text: job.done ? `done · ${job.lines} lines` : `running · ${job.lines} lines`,
        });
      }
    } else if (hasArtifact) {
      jobBadge = el("span", { class: "badge live", text: "ran" });
    }

    const badges = el(
      "div",
      { class: "tool-badges" },
      el("span", { class: `badge cat-${t.category}`, text: t.category }),
      el("span", { class: "badge", text: `${t.os}/${t.arch}` }),
      t.background ? el("span", { class: "badge", text: "bg" }) : null,
      el("span", {
        class: `badge ${t.present ? "on" : "off"}`,
        text: t.present ? "cached" : "not synced",
      }),
      jobBadge
    );

    return el(
      "div",
      {
        class: `tool-card${job && !job.done && !job.error ? " running" : ""}`,
        "data-cat": t.category,
        "data-id": t.id,
      },
      el(
        "div",
        { class: "tool-top" },
        el("span", { class: "tool-name", text: t.name }),
        el("span", { class: "tool-id", text: t.id })
      ),
      badges,
      t.notes ? el("div", { class: "tool-notes", text: t.notes }) : null,
      el("div", { class: "tool-actions" }, argsInput, fetchBtn, runBtn)
    );
  }

  function renderArsenal() {
    renderArsenalFilters();
    const list = $("tool-list");
    const tools =
      state.arsenalFilter === "all"
        ? state.arsenal
        : state.arsenal.filter((t) => t.category === state.arsenalFilter);

    if (tools.length === 0) {
      list.replaceChildren(el("div", { class: "empty", text: "No tools in this category." }));
      return;
    }

    const frag = document.createDocumentFragment();
    for (const t of tools) frag.append(toolCard(t));
    list.replaceChildren(frag);
  }

  async function syncTools(ids) {
    toast(ids ? `Syncing ${ids.join(", ")}…` : "Syncing all arsenal tools…");
    try {
      const res = await api("/api/arsenal/sync", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ids }),
      });
      const failed = res.filter(
        (r) => r.state === "error" || r.state === "checksum_mismatch"
      );
      if (failed.length) {
        toast(`Sync finished with ${failed.length} error(s)`, "warn");
      } else {
        toast(`Synced ${res.length} tool(s)`, "ok");
      }
      await loadArsenal();
    } catch (e) {
      toast(`Sync failed: ${e.message}`, "err");
    }
  }

  function showRunResult(id, res, job = null) {
    const box = $("run-result");
    box.classList.remove("hidden");

    const isRunning = res.state === "started" && (!job || (!job.done && !job.error));
    const statusText = job
      ? job.error
        ? `${id}: status error`
        : job.done
        ? `${id}: done (${job.lines} lines · ${fmtBytes(job.bytes)})`
        : `${id}: running… (${job.lines} lines · ${fmtBytes(job.bytes)})`
      : `${id}: ${res.state}`;

    const head = el(
      "div",
      { class: "run-head" },
      isRunning ? el("span", { class: "spinner" }) : null,
      el("span", {
        class: `badge ${job?.error ? "secret" : isRunning ? "agent" : "live"}`,
        text: statusText,
      }),
      res.delivery
        ? el("span", {
            class: "badge",
            text: `${res.delivery.method} → ${res.delivery.dest}`,
          })
        : null,
      res.artifact ? el("span", { class: "mono muted", text: res.artifact }) : null
    );

    const children = [head];
    if (job?.error) {
      children.push(
        el("div", {
          class: "flag danger",
          text: job.error.includes("404")
            ? "Status endpoint returned 404 — restart `shx serve` so the daemon loads the updated backend."
            : `Status check failed: ${job.error}`,
        })
      );
    }
    if (res.output) {
      children.push(el("pre", { text: stripAnsi(res.output) }));
    }
    if (res.artifact && state.current) {
      const sid = state.current.id;
      const summaryPre = el("pre", { class: "hidden" });
      const actions = el(
        "div",
        { class: "row gap" },
        el("button", {
          class: "btn small primary",
          text: isRunning ? "Analyze (partial)" : "Analyze findings",
          onclick: () => {
            setTab("findings");
            $("artifact-path").value = res.artifact;
            analyze(res.artifact);
          },
        }),
        el("button", {
          class: "btn small",
          text: "Summary",
          onclick: async () => {
            try {
              const sum = await api(`/api/sessions/${sid}/summary`, {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ artifact: res.artifact, budget: 2048 }),
              });
              summaryPre.textContent = stripAnsi(sum.output || "(empty)");
              summaryPre.classList.remove("hidden");
            } catch (e) {
              toast(`Summary failed: ${e.message}`, "err");
            }
          },
        }),
        el("button", {
          class: "btn small ghost",
          text: "Check status",
          onclick: () => pollJob(sid, id, res.artifact),
        })
      );
      children.push(actions, summaryPre);
    }
    box.replaceChildren(...children);
  }

  function stopPoll(key) {
    if (state.pollTimers[key]) {
      clearInterval(state.pollTimers[key]);
      delete state.pollTimers[key];
    }
  }

  function pollJob(sid, id, artifact) {
    const key = `${sid}:${id}`;
    stopPoll(key);

    const tick = async () => {
      const sess = state.sessions.find((s) => s.id === sid);
      if (!sess || sess.state === "dead") {
        stopPoll(key);
        return;
      }
      try {
        const status = await api(`/api/sessions/${sid}/artifact-status`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ artifact }),
        });
        const st = sessionState(sid);
        const job = st.jobs[id] || { toolId: id, artifact };
        job.done = !!status.done;
        job.lines = status.lines || 0;
        job.bytes = status.bytes || 0;
        job.exitCode = status.exit_code;
        job.error = null;
        st.jobs[id] = job;

        if (state.current && state.current.id === sid) {
          renderArsenal();
          if (st.lastRun && st.lastRun.res.artifact === artifact) {
            showRunResult(id, st.lastRun.res, job);
          }
        }
        if (job.done) {
          stopPoll(key);
          toast(`${id} finished (${job.lines} lines)`, "ok");
          if (state.current && state.current.id === sid) {
            await loadArtifacts();
          }
        }
      } catch (e) {
        stopPoll(key);
        const st = sessionState(sid);
        const job = st.jobs[id] || { toolId: id, artifact };
        job.error = e.message;
        st.jobs[id] = job;
        if (state.current && state.current.id === sid) {
          renderArsenal();
          if (st.lastRun && st.lastRun.res.artifact === artifact) {
            showRunResult(id, st.lastRun.res, job);
          }
        }
        toast(
          e.message.includes("404")
            ? "Restart `shx serve` to enable live job status"
            : `Job status error: ${e.message}`,
          "warn"
        );
      }
    };

    state.pollTimers[key] = setInterval(tick, 2500);
    setTimeout(tick, 1200);
  }

  async function runTool(id, args) {
    if (!state.current) {
      toast("Select a session first", "warn");
      return;
    }
    const sid = state.current.id;
    const card = document.querySelector(`.tool-card[data-id="${id}"]`);
    if (card) card.classList.add("running");
    const box = $("run-result");
    box.classList.remove("hidden");
    box.replaceChildren(
      el("div", { class: "run-head" }, el("span", { class: "spinner" }), el("span", { text: `Running ${id}…` }))
    );
    try {
      const res = await api(`/api/sessions/${sid}/arsenal/${id}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ args: args || null }),
      });
      const st = sessionState(sid);
      st.lastRun = { id, res };
      if (res.state === "started" && res.artifact) {
        st.jobs[id] = { toolId: id, artifact: res.artifact, done: false, lines: 0, bytes: 0, exitCode: null };
        showRunResult(id, res, st.jobs[id]);
        renderArsenal();
        pollJob(sid, id, res.artifact);
      } else {
        showRunResult(id, res);
      }
      audit("human:web", `arsenal run ${id}${args ? " " + args : ""}`);
      toast(`${id}: ${res.state}`, "ok");
      await loadArtifacts();
      if (res.artifact && state.current?.id === sid) {
        $("artifact-path").value = res.artifact;
      }
    } catch (e) {
      box.replaceChildren(el("div", { class: "flag danger", text: `${id} failed: ${e.message}` }));
      toast(`${id}: ${e.message}`, "err");
    } finally {
      if (card) card.classList.remove("running");
    }
  }

  // ------------------------------------------------------------- findings
  async function loadArtifacts() {
    const sel = $("artifact-select");
    if (!state.current) {
      state.artifacts = [];
      sel.replaceChildren(el("option", { value: "", text: "No artifacts" }));
      return;
    }
    const sid = state.current.id;
    try {
      state.artifacts = await api(`/api/sessions/${sid}/artifacts`);
    } catch (e) {
      state.artifacts = [];
    }
    sessionState(sid).artifacts = state.artifacts;
    renderArsenal();
    if (state.artifacts.length === 0) {
      sel.replaceChildren(el("option", { value: "", text: "No artifacts yet" }));
      return;
    }
    const frag = document.createDocumentFragment();
    for (const a of state.artifacts) {
      frag.append(el("option", { value: a.path, text: `${a.name} (${a.path})` }));
    }
    sel.replaceChildren(frag);
    if (!$("artifact-path").value) {
      $("artifact-path").value = state.artifacts[0].path;
    }
  }

  function countFindings(f) {
    if (!f) return 0;
    return (
      (f.flags?.length || 0) +
      (f.suid?.length || 0) +
      (f.sudo?.length || 0) +
      (f.capabilities?.length || 0) +
      (f.credentials?.length || 0)
    );
  }

  function lineItem(text) {
    return el(
      "div",
      { class: "line-item" },
      el("span", { text }),
      el("button", {
        class: "copy",
        text: "copy",
        onclick: () => copyText(text, "Copied line"),
      })
    );
  }

  function findingGroup(title, items, open = false) {
    if (!items || items.length === 0) return null;
    const details = el("details", { class: "group" });
    if (open) details.open = true;
    const body = el("div", { class: "group-body line-list" });
    for (const item of items) body.append(lineItem(item));
    details.append(
      el(
        "summary",
        {},
        el("span", { text: title }),
        el("span", { class: "badge", style: "margin-left:auto", text: items.length })
      ),
      body
    );
    return details;
  }

  function isDangerFlag(flag) {
    const low = flag.toLowerCase();
    return (
      low.includes("nopasswd") ||
      low.includes("cap_setuid") ||
      low.includes("docker") ||
      low.includes("pwnkit") ||
      low.includes("alwaysinstallelevated") ||
      low.includes("seimpersonate")
    );
  }

  function renderFindings(res) {
    const body = $("findings-body");
    const f = res.findings;
    if (!f) {
      body.replaceChildren(
        el("div", { class: "empty", text: "Run a tool, then analyze its artifact." })
      );
      return;
    }

    const summary = el(
      "div",
      { class: "finding-summary" },
      f.kernel ? el("span", { class: "stat-pill" }, "kernel", el("b", { text: f.kernel })) : null,
      el("span", { class: "stat-pill" }, "SUID", el("b", { text: f.suid.length })),
      el("span", { class: "stat-pill" }, "sudo", el("b", { text: f.sudo.length })),
      el("span", { class: "stat-pill" }, "caps", el("b", { text: f.capabilities.length })),
      el("span", { class: "stat-pill" }, "cron", el("b", { text: f.cron.length })),
      el("span", { class: "stat-pill" }, "users", el("b", { text: f.users.length })),
      el("span", { class: "stat-pill" }, "lines", el("b", { text: f.lines }))
    );

    const frag = document.createDocumentFragment();
    frag.append(summary);

    const guides = Array.isArray(f.guides) ? f.guides : [];
    if (guides.length > 0) {
      for (const g of guides) {
        const sevCls =
          g.severity === "high" ? "secret" : g.severity === "medium" ? "agent" : "";
        const details = el("details", { class: "group" });
        details.open = true;
        const bodyEl = el("div", { class: "group-body" });
        bodyEl.append(
          el("div", {
            class: "panel-sub",
            style: "margin-bottom:8px",
            text: g.summary,
          })
        );
        const list = el("div", { class: "line-list" });
        (g.steps || []).forEach((step, idx) => {
          list.append(lineItem(`${idx + 1}. ${step}`));
        });
        bodyEl.append(list);
        details.append(
          el(
            "summary",
            {},
            el("span", { class: `badge ${sevCls}`.trim(), text: g.severity || "info" }),
            el("span", { text: g.title })
          ),
          bodyEl
        );
        frag.append(details);
      }
    } else {
      for (const flag of f.flags) {
        frag.append(
          el("div", { class: `flag${isDangerFlag(flag) ? " danger" : ""}` }, el("span", { text: "⚡" }), el("span", { text: flag }))
        );
      }
    }

    const groups = [
      findingGroup("Credentials", f.credentials, f.credentials.length > 0),
      findingGroup("Sudo rules", f.sudo, f.sudo.length > 0),
      findingGroup("Capabilities", f.capabilities, f.capabilities.length > 0),
      findingGroup("SUID binaries", f.suid, f.flags.length === 0 && f.suid.length > 0),
      findingGroup("Cron", f.cron, false),
      findingGroup("Interactive users", f.users, false),
    ];
    for (const g of groups) {
      if (g) frag.append(g);
    }

    if (frag.children.length === 1) {
      frag.append(
        el("div", {
          class: "empty",
          text: `Scanned ${f.lines} high-signal lines — no common PrivEsc patterns matched.`,
        })
      );
    }

    body.replaceChildren(frag);
  }

  async function analyze(artifact) {
    if (!state.current) {
      toast("Select a session first", "warn");
      return;
    }
    const path = (artifact || $("artifact-path").value).trim();
    if (!path) {
      toast("Artifact path required", "warn");
      return;
    }
    const btn = $("btn-analyze");
    btn.disabled = true;
    btn.textContent = "Analyzing…";
    try {
      const sid = state.current.id;
      const res = await api(`/api/sessions/${sid}/findings`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artifact: path, budget: 4096 }),
      });
      state.findings = res;
      sessionState(sid).findings = res;
      renderFindings(res);
      const count = countFindings(res.findings);
      const badge = $("findings-count");
      badge.textContent = String(count);
      badge.classList.toggle("hidden", count === 0);
      setTab("findings");
    } catch (e) {
      toast(`Analyze failed: ${e.message}`, "err");
    } finally {
      btn.disabled = false;
      btn.textContent = "Analyze";
    }
  }

  // --------------------------------------------------------------- target
  function renderTarget(info) {
    const body = $("target-body");
    if (!body) return;
    if (!info) {
      body.replaceChildren(el("div", { class: "empty", text: "No session selected." }));
      return;
    }
    const caps = info.caps || {};
    if (!caps.probed) {
      body.replaceChildren(
        el(
          "div",
          { class: "empty" },
          el("div", { text: "Target has not been probed yet." }),
          el("div", { style: "margin-top:10px" }, el("button", { class: "btn small primary", text: "Probe target", onclick: doProbe }))
        )
      );
      return;
    }

    const kvs = [
      ["OS", caps.os || "—"],
      ["Arch", caps.arch || "—"],
      ["Shell", caps.shell || "—"],
      ["User", caps.user || "—"],
      ["Host", caps.hostname || "—"],
      ["CWD", caps.cwd || "—"],
      ["Dialect", info.dialect],
      ["TTY", caps.tty ? "yes" : "no"],
      ["Peer", info.peer],
      ["Port", String(info.port)],
      ["I/O", `${fmtBytes(info.bytes_in)} / ${fmtBytes(info.bytes_out)}`],
      ["Driver", info.driver || "none"],
    ];

    const kvGrid = el("div", { class: "kv-grid" });
    for (const [k, v] of kvs) {
      kvGrid.append(
        el("div", { class: "kv" }, el("div", { class: "k", text: k }), el("div", { class: "v", text: v }))
      );
    }

    const bins = caps.has || {};
    const binGrid = el("div", { class: "bin-grid" });
    for (const [name, present] of Object.entries(bins).sort(([a], [b]) => a.localeCompare(b))) {
      binGrid.append(el("span", { class: `bin ${present ? "on" : "off"}`, text: name }));
    }

    body.replaceChildren(
      kvGrid,
      el("div", { class: "label", style: "margin-top:6px", text: "Available binaries" }),
      binGrid
    );
  }

  // ----------------------------------------------------------------- tabs
  function setTab(name) {
    for (const btn of document.querySelectorAll("#dock-tabs .tab")) {
      btn.classList.toggle("active", btn.dataset.tab === name);
    }
    for (const panel of document.querySelectorAll(".tab-body .panel")) {
      panel.classList.toggle("active", panel.dataset.panel === name);
    }
  }

  // ------------------------------------------------------------- splitter
  function initSplitter() {
    const splitter = $("splitter");
    const dock = $("dock");
    if (!splitter || !dock) return;
    let dragging = false;

    splitter.addEventListener("pointerdown", (e) => {
      dragging = true;
      splitter.classList.add("dragging");
      e.preventDefault();
    });

    document.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      const width = Math.min(640, Math.max(300, window.innerWidth - e.clientX));
      dock.style.width = `${width}px`;
      if (state.fit) {
        try {
          state.fit.fit();
        } catch (err) {
          /* ignore */
        }
      }
    });

    document.addEventListener("pointerup", () => {
      if (!dragging) return;
      dragging = false;
      splitter.classList.remove("dragging");
    });
  }

  // -------------------------------------------------------------- palette
  function paletteCommands() {
    const cmds = [
      { ico: "+", label: "New listener", hint: "listen", run: newListener },
      { ico: "⟳", label: "Refresh sessions", hint: "sessions", run: refreshSessions },
      { ico: "⇩", label: "Sync all arsenal tools", hint: "arsenal", run: () => syncTools(null) },
      { ico: "◫", label: "Open Tools tab", hint: "Alt+1", run: () => setTab("tools") },
      { ico: "◎", label: "Open Findings tab", hint: "Alt+2", run: () => setTab("findings") },
      { ico: "≡", label: "Open Audit tab", hint: "Alt+3", run: () => setTab("audit") },
      { ico: "⌖", label: "Open Target tab", hint: "Alt+4", run: () => setTab("target") },
    ];

    if (state.current) {
      cmds.push(
        { ico: "?", label: "Probe current target", hint: "probe", run: doProbe },
        { ico: "⌨", label: "Upgrade to interactive TTY", hint: "tty", run: doUpgrade },
        { ico: "⚑", label: "Take over session lease", hint: "lease", run: () => send({ type: "lease", action: "steal" }) },
        { ico: "●", label: "Toggle secret input", hint: "secret", run: () => send({ type: "secret", armed: !state.secretArmed }) },
        { ico: "⌫", label: "Clear terminal", hint: "clear", run: clearTerm },
        { ico: "⧉", label: "Copy session ID", hint: state.current.id, run: () => copyText(state.current.id, "Session ID copied") }
      );
      for (const t of state.arsenal) {
        if (t.present) {
          cmds.push({
            ico: "▶",
            label: `Run ${t.name}`,
            hint: t.id,
            run: () => {
              setTab("tools");
              runTool(t.id, "");
            },
          });
        }
      }
      for (const a of state.artifacts) {
        cmds.push({
          ico: "◎",
          label: `Analyze ${a.name || a.path}`,
          hint: a.path,
          run: () => {
            setTab("findings");
            $("artifact-path").value = a.path;
            analyze(a.path);
          },
        });
      }
    }
    return cmds;
  }

  function renderPalette() {
    const list = $("palette-list");
    const frag = document.createDocumentFragment();
    state.palette.items.forEach((item, idx) => {
      const li = el(
        "li",
        {
          class: `palette-item${idx === state.palette.index ? " active" : ""}`,
          onclick: () => runPaletteItem(idx),
        },
        el("span", { class: "ico", text: item.ico }),
        el("span", { text: item.label }),
        el("span", { class: "hint", text: item.hint })
      );
      frag.append(li);
    });
    list.replaceChildren(frag);
  }

  function filterPalette(query) {
    const q = query.trim().toLowerCase();
    const all = paletteCommands();
    state.palette.items = q
      ? all.filter(
          (c) => c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
        )
      : all;
    state.palette.index = 0;
    renderPalette();
  }

  function openPalette() {
    state.palette.open = true;
    $("palette").classList.remove("hidden");
    const input = $("palette-input");
    input.value = "";
    filterPalette("");
    input.focus();
  }

  function closePalette() {
    state.palette.open = false;
    $("palette").classList.add("hidden");
  }

  function runPaletteItem(idx) {
    const item = state.palette.items[idx];
    closePalette();
    if (item) item.run();
  }

  // -------------------------------------------------------------- actions
  async function newListener() {
    const portStr = await promptModal({
      title: "New reverse shell listener",
      label: "TCP port to listen on (0.0.0.0):",
      placeholder: "4444",
      value: "4444",
      confirm: "Listen",
    });
    if (!portStr) return;
    const port = parseInt(portStr, 10);
    if (!Number.isFinite(port) || port < 1 || port > 65535) {
      toast("Invalid TCP port", "err");
      return;
    }
    try {
      const result = await api("/api/listen", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ port, host: "0.0.0.0" }),
      });
      audit("shx", `listening on :${result.port}`);
      toast(`Listening on :${result.port}`, "ok");
      await refreshSessions();
    } catch (e) {
      toast(`Listen failed: ${e.message}`, "err");
    }
  }

  async function doProbe() {
    if (!state.current) return toast("Select a session first", "warn");
    try {
      const result = await api(`/api/sessions/${state.current.id}/probe`, {
        method: "POST",
      });
      audit("shx", `probe: ${JSON.stringify(result)}`);
      toast(`Probed ${result.os || "target"} (${result.shell || "shell"})`, "ok");
      await refreshSessions();
    } catch (e) {
      audit("shx", `probe failed: ${e.message}`);
      toast(`Probe failed: ${e.message}`, "err");
    }
  }

  async function doUpgrade() {
    if (!state.current) return toast("Select a session first", "warn");
    try {
      const result = await api(`/api/sessions/${state.current.id}/upgrade`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          cols: state.term ? state.term.cols : 160,
          rows: state.term ? state.term.rows : 40,
        }),
      });
      audit("shx", `tty: ${JSON.stringify(result)}`);
      toast(result.ok ? `TTY upgraded (${result.method || "pty"})` : "TTY upgrade failed", result.ok ? "ok" : "warn");
      await refreshSessions();
    } catch (e) {
      audit("shx", `tty failed: ${e.message}`);
      toast(`TTY upgrade failed: ${e.message}`, "err");
    }
  }

  function clearTerm() {
    if (state.term) state.term.clear();
    $("term-fallback").textContent = "";
  }

  // ----------------------------------------------------------------- boot
  function showGate() {
    $("token-gate").classList.remove("hidden");
    $("app").classList.add("hidden");
  }

  async function boot() {
    const url = new URL(location.href);
    const fromUrl = url.searchParams.get("token");
    if (fromUrl) {
      localStorage.setItem("shx_token", fromUrl);
      history.replaceState({}, "", "/");
    }
    state.token = localStorage.getItem("shx_token");
    if (!state.token) return showGate();

    try {
      await api("/api/health");
    } catch (e) {
      return showGate();
    }

    $("token-gate").classList.add("hidden");
    $("app").classList.remove("hidden");
    initTerminal();
    initSplitter();
    renderAudit();
    renderTarget(null);
    await loadArsenal();
    await refreshSessions();
    await refreshStats();
    setInterval(refreshSessions, 2000);
    setInterval(refreshStats, 5000);
    setInterval(() => send({ type: "ping" }), 25000);
  }

  // --------------------------------------------------------------- events
  $("token-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const token = $("token-input").value.trim();
    if (!token) return;
    localStorage.setItem("shx_token", token);
    location.reload();
  });

  $("new-listener").addEventListener("click", newListener);
  $("btn-refresh").addEventListener("click", () => {
    refreshSessions();
    refreshStats();
  });
  $("btn-probe").addEventListener("click", doProbe);
  $("btn-probe-2").addEventListener("click", doProbe);
  $("btn-upgrade").addEventListener("click", doUpgrade);
  $("btn-takeover").addEventListener("click", () => send({ type: "lease", action: "steal" }));
  $("btn-secret").addEventListener("click", () =>
    send({ type: "secret", armed: !state.secretArmed })
  );
  $("btn-clear").addEventListener("click", clearTerm);

  $("follow-toggle").addEventListener("change", (e) => {
    state.follow = e.target.checked;
  });

  $("session-filter").addEventListener("input", (e) => {
    state.sessionFilter = e.target.value;
    renderSessions();
  });

  $("audit-filter").addEventListener("input", (e) => {
    state.auditFilter = e.target.value;
    renderAudit();
  });
  $("btn-audit-clear").addEventListener("click", () => {
    state.audit = [];
    renderAudit();
  });

  $("btn-sync-all").addEventListener("click", () => syncTools(null));
  $("btn-analyze").addEventListener("click", () => analyze());
  $("artifact-select").addEventListener("change", (e) => {
    if (e.target.value) $("artifact-path").value = e.target.value;
  });

  for (const btn of document.querySelectorAll("#dock-tabs .tab")) {
    btn.addEventListener("click", () => setTab(btn.dataset.tab));
  }

  $("palette-btn").addEventListener("click", openPalette);
  $("palette").addEventListener("click", (e) => {
    if (e.target === $("palette")) closePalette();
  });
  $("modal").addEventListener("click", (e) => {
    if (e.target === $("modal")) closeModal(false);
  });

  $("palette-input").addEventListener("input", (e) => filterPalette(e.target.value));
  $("palette-input").addEventListener("keydown", (e) => {
    const items = state.palette.items;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      if (items.length) {
        state.palette.index = (state.palette.index + 1) % items.length;
        renderPalette();
      }
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      if (items.length) {
        state.palette.index = (state.palette.index - 1 + items.length) % items.length;
        renderPalette();
      }
    } else if (e.key === "Enter") {
      e.preventDefault();
      runPaletteItem(state.palette.index);
    } else if (e.key === "Escape") {
      e.preventDefault();
      closePalette();
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (state.palette.open) closePalette();
      else openPalette();
      return;
    }
    if (e.key === "Escape") {
      if (state.palette.open) closePalette();
      else if (!$("modal").classList.contains("hidden")) closeModal(false);
      return;
    }
    if (e.altKey && ["1", "2", "3", "4"].includes(e.key)) {
      e.preventDefault();
      const map = { "1": "tools", "2": "findings", "3": "audit", "4": "target" };
      setTab(map[e.key]);
    }
  });

  boot();
})();
