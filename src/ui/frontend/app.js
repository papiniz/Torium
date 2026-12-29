const state = {
  session: null,
  liveEvents: [],
  processes: [],
  cppRepro: ""
};

function post(obj) {
  if (window.chrome && window.chrome.webview) {
    window.chrome.webview.postMessage(obj);
  }
}

function setStatus(badge, text) {
  document.getElementById("statusBadge").textContent = badge;
  if (text !== undefined) {
    document.getElementById("statusText").textContent = text;
  }
}

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;");
}

document.querySelectorAll(".tab").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(t => t.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
  });
});

document.getElementById("btnPickExe").addEventListener("click", () => post({ cmd: "pickExe", slot: "target" }));
document.getElementById("btnPickA").addEventListener("click", () => post({ cmd: "pickTorium", slot: "diffA" }));
document.getElementById("btnPickB").addEventListener("click", () => post({ cmd: "pickTorium", slot: "diffB" }));
document.getElementById("btnRefreshDoctor").addEventListener("click", () => post({ cmd: "doctor" }));
document.getElementById("btnSaveSession").addEventListener("click", () => post({ cmd: "saveSession" }));
document.getElementById("btnExportIda").addEventListener("click", () => post({ cmd: "exportRe", format: "idapython" }));
document.getElementById("btnExportX64").addEventListener("click", () => post({ cmd: "exportRe", format: "x64dbg" }));

document.getElementById("btnPickProc").addEventListener("click", () => {
  document.getElementById("procModal").classList.remove("hidden");
  post({ cmd: "listProcesses" });
});
document.getElementById("btnCloseProc").addEventListener("click", () => {
  document.getElementById("procModal").classList.add("hidden");
});
document.getElementById("procSearch").addEventListener("input", () => renderProcesses());

document.getElementById("chkHideWrappers").addEventListener("change", () => {
  if (state.session) renderTrace(state.session);
});
document.getElementById("memFilter").addEventListener("change", () => renderMemoryMap());
document.getElementById("memSearch").addEventListener("input", () => renderMemoryMap());

document.getElementById("btnRunTrace").addEventListener("click", () => {
  const cat = document.getElementById("catFilter").value;
  const eng = document.getElementById("engineMode").value;
  state.liveEvents = [];
  document.getElementById("traceBody").innerHTML = "";
  document.getElementById("btnRunTrace").disabled = true;
  document.getElementById("btnStopTrace").disabled = false;
  setStatus("Tracing", "Capturing live events...");
  post({
    cmd: "runTrace",
    targetExe: document.getElementById("targetExe").value.trim(),
    targetArgs: document.getElementById("targetArgs").value.trim(),
    attachPid: Number(document.getElementById("attachPid").value || 0),
    categories: cat ? [cat] : [],
    ntOnly: eng === "nt",
    useHardwareBp: eng === "hwbp",
    captureStacks: document.getElementById("chkStacks").checked,
    timeoutMs: 15000
  });
});

document.getElementById("btnStopTrace").addEventListener("click", () => {
  post({ cmd: "stopTrace" });
  setStatus("Stopping", "Detaching / stopping session...");
});

document.getElementById("btnRunKernel").addEventListener("click", () => {
  const useDriver = document.getElementById("kernelMode").value === "driver";
  setStatus("Capturing", useDriver ? "Reading ToriumDrv.sys..." : "Capturing Kernel ETW...");
  post({
    cmd: "runKernel",
    useDriver,
    seconds: Number(document.getElementById("kernelSec").value || 2),
    filterPid: Number(document.getElementById("kernelPid").value || 0)
  });
});

document.getElementById("btnCopyCpp").addEventListener("click", async () => {
  if (state.cppRepro) {
    await navigator.clipboard.writeText(state.cppRepro);
    setStatus("Idle", "C++20 code copied.");
  }
});

document.getElementById("btnSaveCpp").addEventListener("click", () => {
  if (state.cppRepro) {
    post({ cmd: "saveCpp", code: state.cppRepro });
  }
});

document.getElementById("btnRunDiff").addEventListener("click", () => {
  post({
    cmd: "runDiff",
    pathA: document.getElementById("diffPathA").value.trim(),
    pathB: document.getElementById("diffPathB").value.trim()
  });
});

function appendTraceRow(ev, hideWrappers) {
  if (hideWrappers && (ev.depth || 0) > 0) return;
  const tbody = document.getElementById("traceBody");
  const summary = (ev.args || []).slice(0, 2).map(a => `${a.name}=${a.formatted}`).join(", ");
  const tr = document.createElement("tr");
  if ((ev.depth || 0) > 0) tr.classList.add("child-row");

  const retCls = ev.errorText ? "err-cell" : "ok-cell";
  const callerText = ev.callerFormatted || "?";
  const isSuspiciousCaller = callerText.includes("UNBACKED") || callerText.includes(".vmp");
  const callerCls = isSuspiciousCaller ? "warn-cell" : "";
  const indent = (!hideWrappers && (ev.depth || 0) > 0) ? "&nbsp;".repeat(ev.depth * 2) + "↳ " : "";

  tr.innerHTML = `
    <td>${ev.seq}</td>
    <td>${ev.tid}</td>
    <td class="${callerCls}" title="${esc(callerText)}">${esc(callerText)}</td>
    <td title="${esc(ev.module)}!${esc(ev.api)}">${indent}${esc(ev.module)}!${esc(ev.api)}</td>
    <td title="${esc(summary)}">${esc(summary)}</td>
    <td class="${retCls}" title="${esc(ev.returnFormatted)}">${esc(ev.returnFormatted)}</td>
    <td style="text-align:right">${ev.durationUs}</td>
  `;
  tr.addEventListener("click", () => {
    document.querySelectorAll("#traceBody tr").forEach(r => r.classList.remove("selected"));
    tr.classList.add("selected");
    renderInspector(ev);
  });
  tbody.appendChild(tr);
}

function renderTrace(session) {
  state.session = session;
  const hideWrappers = document.getElementById("chkHideWrappers").checked;
  const allEvents = session.events || [];

  const tbody = document.getElementById("traceBody");
  tbody.innerHTML = "";
  allEvents.forEach(ev => appendTraceRow(ev, hideWrappers));

  const leaks = session.leakedHandles || [];
  document.getElementById("leakCount").textContent = String(leaks.length);
  const leakList = document.getElementById("leakList");
  if (!leaks.length) {
    leakList.innerHTML = '<span class="muted">No unclosed handles detected.</span>';
  } else {
    leakList.innerHTML = leaks.map(l =>
      `<div class="arg-row"><span class="err-cell">0x${l.handle.toString(16).toUpperCase()}</span> ${esc(l.kind)} ${esc(l.resource)} (#${l.openedSeq} ${esc(l.openedByApi)})</div>`
    ).join("");
  }
  document.getElementById("btnSaveSession").disabled = allEvents.length === 0;
  renderDynamicImports(session);
  renderMemoryMap();
}

function renderDynamicImports(session) {
  const dyn = session.dynamicImports || [];
  const trans = session.codeTransitions || [];
  document.getElementById("dynSummary").textContent = `${dyn.length} resolved / direct NT call sites`;
  document.getElementById("transCount").textContent = String(trans.length);
  document.getElementById("btnExportIda").disabled = dyn.length === 0;
  document.getElementById("btnExportX64").disabled = dyn.length === 0;

  document.getElementById("dynBody").innerHTML = dyn.map(d => {
    const warn = d.callerModule === "[UNBACKED]" || (d.callerSection || "").includes("vmp");
    return `<tr>
      <td class="${warn ? "warn-cell" : ""}">${esc(d.callerModule)}</td>
      <td>${esc(d.callerSection || "-")}</td>
      <td>0x${(d.sampleCallerAddr || 0).toString(16).toUpperCase()}</td>
      <td>${esc(d.viaResolver)}</td>
      <td>${esc(d.targetModule)}!${esc(d.targetApi)}</td>
      <td>0x${(d.resolvedAddress || 0).toString(16).toUpperCase()}</td>
      <td>${d.hitCount}</td>
    </tr>`;
  }).join("");

  document.getElementById("transBody").innerHTML = trans.map(t => {
    const entCls = t.entropy >= 6.8 ? "err-cell" : (t.entropy >= 5.5 ? "warn-cell" : "");
    return `<tr>
      <td>${t.seq}</td>
      <td>${esc(t.api)}</td>
      <td>${esc(t.callerFormatted)}</td>
      <td>0x${t.baseAddress.toString(16).toUpperCase()}</td>
      <td>0x${t.size.toString(16).toUpperCase()}</td>
      <td class="warn-cell">${esc(t.protectStr)}</td>
      <td class="${entCls}">${t.entropy.toFixed(2)}</td>
      <td class="${t.hasPeHeader ? "err-cell" : "muted"}">${t.hasPeHeader ? "MZ/PE" : "-"}</td>
    </tr>`;
  }).join("");
}

function renderInspector(ev) {
  const el = document.getElementById("inspectorBody");
  let html = `<div class="arg-row"><span class="arg-k">${esc(ev.module)}!${esc(ev.api)}</span> -> ${esc(ev.returnFormatted)}</div>`;
  html += `<div class="arg-row"><span class="arg-k">Caller</span><div class="arg-v">${esc(ev.callerFormatted || "?")} (0x${(ev.callerAddress || 0).toString(16).toUpperCase()})</div></div>`;
  if (ev.errorText) {
    html += `<div class="arg-row err-cell">Error: ${esc(ev.errorText)}</div>`;
  }
  (ev.args || []).forEach(a => {
    html += `<div class="arg-row"><span class="arg-k">${esc(a.dir)} ${esc(a.type)} ${esc(a.name)}</span><div class="arg-v">${esc(a.formatted)}</div>`;
    if (a.fields && a.fields.length) {
      html += `<div class="subfields">${a.fields.map(f => `${esc(f.name)}: ${esc(f.value)}`).join("<br>")}</div>`;
    }
    html += `</div>`;
  });
  if (ev.bufferHexPreview) {
    html += `<div class="arg-row"><span class="arg-k">Buffer Preview</span><div class="hexbox">${esc(ev.bufferHexPreview)}</div></div>`;
  }
  if (ev.callStack && ev.callStack.length) {
    html += `<div class="arg-row"><span class="arg-k">CallStack</span><div class="arg-v">${ev.callStack.map(esc).join("<br>")}</div></div>`;
  }
  el.innerHTML = html;
}

function renderMemoryMap() {
  const tbody = document.getElementById("memBody");
  const regions = (state.session && state.session.memoryRegions) ? state.session.memoryRegions : [];
  const pid = state.session ? (state.session.rootPid || 0) : 0;
  const filter = document.getElementById("memFilter").value;
  const q = document.getElementById("memSearch").value.trim().toLowerCase();

  let list = regions;
  if (filter === "rwx") {
    list = list.filter(r => r.isRwx);
  } else if (filter === "interesting") {
    list = list.filter(r => r.isExec || r.isRwx || r.ownerModule === "[UNBACKED]");
  }
  if (q) {
    list = list.filter(r =>
      (r.ownerModule || "").toLowerCase().includes(q) ||
      (r.sectionName || "").toLowerCase().includes(q) ||
      ("0x" + r.baseAddress.toString(16)).toLowerCase().includes(q)
    );
  }

  document.getElementById("memSummary").textContent = `${list.length} / ${regions.length} regions`;
  tbody.innerHTML = "";
  list.slice(0, 600).forEach(r => {
    const protCls = r.isRwx ? "err-cell" : (r.isExec ? "warn-cell" : "");
    const entStr = r.entropy > 0 ? r.entropy.toFixed(2) : "-";
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>0x${r.baseAddress.toString(16).toUpperCase()}</td>
      <td>0x${r.size.toString(16).toUpperCase()}</td>
      <td class="${protCls}">${esc(r.protectStr)}</td>
      <td>${esc(r.typeStr)}</td>
      <td>${esc(r.ownerModule || "-")}</td>
      <td>${esc(r.sectionName || "-")}</td>
      <td>${entStr}</td>
      <td class="${r.hasPeHeader ? "err-cell" : "muted"}">${r.hasPeHeader ? "MZ/PE" : "-"}</td>
      <td><button class="btn sm">Dump</button></td>
    `;
    tr.querySelector("button").addEventListener("click", e => {
      e.stopPropagation();
      post({ cmd: "dumpRegion", pid, baseAddress: r.baseAddress, size: r.size });
    });
    tbody.appendChild(tr);
  });
}

function renderProcesses() {
  const q = document.getElementById("procSearch").value.trim().toLowerCase();
  const list = state.processes.filter(p =>
    !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q)
  );
  const tbody = document.getElementById("procBody");
  tbody.innerHTML = "";
  list.slice(0, 400).forEach(p => {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${p.pid}</td><td>${p.is64Bit ? "x64" : "x86"}</td><td>${esc(p.name)}</td><td title="${esc(p.path)}">${esc(p.path)}</td>`;
    tr.addEventListener("click", () => {
      document.getElementById("attachPid").value = String(p.pid);
      if (p.path) document.getElementById("targetExe").value = p.path;
      document.getElementById("procModal").classList.add("hidden");
    });
    tbody.appendChild(tr);
  });
}

function renderDoctor(d) {
  const items = [
    ["OS Version", d.osVersion],
    ["Architecture", d.architecture],
    ["Privilege", d.isAdmin ? "Elevated" : "Standard User"],
    ["Test-Signing", d.testSigningEnabled ? "Enabled" : "Disabled"],
    ["HVCI", d.hvciStatus],
    ["Secure Boot", d.secureBootStatus],
    ["WebView2", d.webView2Installed ? d.webView2Version : "Missing"],
    ["ToriumDrv.sys", d.driverLoaded ? "Loaded" : (d.driverPresentOnDisk ? "Built (Not Loaded)" : "Not Built")]
  ];
  document.getElementById("doctorGrid").innerHTML = items.map(([k, v]) =>
    `<div class="kv-item"><span class="kv-label">${esc(k)}</span><span class="kv-val">${esc(v)}</span></div>`
  ).join("");
}

if (window.chrome && window.chrome.webview) {
  window.chrome.webview.addEventListener("message", event => {
    const msg = event.data;
    if (!msg || !msg.type) return;

    if (msg.type === "init") {
      if (msg.logoDataUrl) document.getElementById("brandLogo").src = msg.logoDataUrl;
      if (msg.doctor) renderDoctor(msg.doctor);
      if (msg.apis) document.getElementById("schemaMeta").textContent = `${msg.apis.length} APIs`;
      setStatus("Idle", "Diagnostics ready.");
    } else if (msg.type === "processes") {
      state.processes = msg.items || [];
      renderProcesses();
    } else if (msg.type === "pickedFile" && msg.path) {
      if (msg.slot === "target") document.getElementById("targetExe").value = msg.path;
      else if (msg.slot === "diffA") document.getElementById("diffPathA").value = msg.path;
      else if (msg.slot === "diffB") document.getElementById("diffPathB").value = msg.path;
    } else if (msg.type === "traceBatch") {
      const hideWrappers = document.getElementById("chkHideWrappers").checked;
      (msg.events || []).forEach(ev => {
        state.liveEvents.push(ev);
        appendTraceRow(ev, hideWrappers);
      });
      setStatus("Tracing", `${state.liveEvents.length} events streamed...`);
    } else if (msg.type === "traceResult") {
      document.getElementById("btnRunTrace").disabled = false;
      document.getElementById("btnStopTrace").disabled = true;
      if (!msg.ok) {
        setStatus("Error", msg.error || "Trace failed.");
        return;
      }
      renderTrace(msg.session);
      state.cppRepro = msg.cppRepro || "";
      document.getElementById("cppCode").textContent = state.cppRepro;
      setStatus("Idle", `${msg.session.engineMode}: ${(msg.session.events || []).length} calls, ${(msg.session.dynamicImports || []).length} dyn imports, exit=${msg.session.exitCode}`);
    } else if (msg.type === "kernelResult") {
      if (!msg.ok) {
        setStatus("Error", msg.error || "Kernel capture failed.");
        document.getElementById("kernelMeta").textContent = msg.error || "";
        return;
      }
      const evs = msg.events || [];
      document.getElementById("kernelMeta").textContent = `${msg.mode}: ${evs.length} events`;
      document.getElementById("kernelBody").innerHTML = evs.map(e => {
        const det = (e.args || []).map(a => `${a.name}=${a.formatted}`).join(", ");
        return `<tr><td>${e.seq}</td><td>${esc(e.source)}</td><td>${e.pid}</td><td>${e.tid}</td><td>${esc(e.category)}</td><td>${esc(e.api)}</td><td>${esc(det)}</td></tr>`;
      }).join("");
      setStatus("Idle", `${msg.mode}: ${evs.length} events`);
    } else if (msg.type === "diffResult") {
      document.getElementById("diffOut").textContent = msg.ok ? JSON.stringify(msg.diff, null, 2) : ("Error: " + msg.error);
      setStatus(msg.ok ? "Idle" : "Error", msg.ok ? "Diff complete." : msg.error);
    } else if (msg.type === "toast") {
      setStatus("Idle", msg.message);
    } else if (msg.type === "error") {
      setStatus("Error", msg.message);
    }
  });
  post({ cmd: "init" });
}
