(function () {
  const badge = document.getElementById("wasmStatus");
  const term = document.getElementById("terminalOut");
  const targetsBody = document.getElementById("targetsBody");
  const incBadge = document.getElementById("incBadge");
  const certEl = document.getElementById("certDays");
  const viewEl = document.getElementById("viewSelect");
  let lastRes = null;

  function dispatch(payload) {
    if (typeof window.jmjDemoDispatch !== "function") return;
    const req = Object.assign({ cert_days: parseInt(certEl.value || "42", 10) }, payload);
    lastRes = JSON.parse(window.jmjDemoDispatch(JSON.stringify(req)));
    render();
  }

  function render() {
    if (!lastRes) return;
    const incs = lastRes.incidents || [];
    const openCount = incs.filter((i) => i.open).length;
    incBadge.textContent = "Incidents: " + incs.length + " (" + openCount + " open)";

    term.textContent = viewEl.value === "prom" ? lastRes.prometheus : lastRes.trace_log;

    targetsBody.innerHTML = "";
    (lastRes.targets || []).forEach((r, idx) => {
      const tr = document.createElement("tr");
      const cls = r.state === "UP" ? "pill-ok" : "pill-down";
      tr.innerHTML =
        "<td>" + r.target.id + "</td>" +
        "<td>" + r.target.kind.toUpperCase() + "</td>" +
        "<td><span class='" + cls + "'>" + r.state + "</span></td>" +
        "<td>" + r.availability_pct.toFixed(1) + "%</td>" +
        "<td>" + r.p95_latency_ms.toFixed(1) + "</td>" +
        "<td><button type='button' data-toggle='" + idx + "'>Toggle Outage</button></td>";
      targetsBody.appendChild(tr);
    });

    targetsBody.querySelectorAll("[data-toggle]").forEach((btn) => {
      btn.addEventListener("click", () => {
        dispatch({ action: "toggle_fault", toggle_index: parseInt(btn.dataset.toggle, 10), sweep_rounds: 3 });
      });
    });
  }

  viewEl.addEventListener("change", render);

  document.querySelectorAll("[data-action]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const act = btn.dataset.action;
      if (act === "sweep1") dispatch({ sweep_rounds: 1 });
      else if (act === "sweep3") dispatch({ sweep_rounds: 3 });
      else if (act === "cert-exp") {
        certEl.value = "5";
        dispatch({ cert_days: 5, sweep_rounds: 2 });
      } else if (act === "reset") {
        certEl.value = "42";
        dispatch({ action: "reset", sweep_rounds: 2 });
      }
    });
  });

  async function bootWasm() {
    try {
      const go = new Go();
      const result = await WebAssembly.instantiateStreaming(fetch("./demo.wasm"), go.importObject);
      go.run(result.instance);
      badge.textContent = "Go 1.27 WASM Active";
      badge.classList.add("ready");
      dispatch({ sweep_rounds: 3 });
    } catch (err) {
      badge.textContent = "WASM Load Failed";
      term.textContent = "Unable to load demo.wasm: " + err.message;
    }
  }

  bootWasm();
})();
