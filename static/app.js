const state = {
  processes: [],
  counts: { total: 0, windows: 0, third_party: 0, suspicious: 0 },
  isAdmin: false,
  filter: "all",
  search: "",
  sort: "risk_mem",
  selectedPid: null,
  selectedDetails: null,
  autoRefreshTimer: null,
};

const els = {
  adminBadge: document.getElementById("adminBadge"),
  relaunchAdminBtn: document.getElementById("relaunchAdminBtn"),
  autoRefreshToggle: document.getElementById("autoRefreshToggle"),
  refreshBtn: document.getElementById("refreshBtn"),
  deepScanBtn: document.getElementById("deepScanBtn"),
  searchAllSuspiciousBtn: document.getElementById("searchAllSuspiciousBtn"),
  vtAllSuspiciousBtn: document.getElementById("vtAllSuspiciousBtn"),
  countTotal: document.getElementById("countTotal"),
  countWindows: document.getElementById("countWindows"),
  countThirdParty: document.getElementById("countThirdParty"),
  countSuspicious: document.getElementById("countSuspicious"),
  searchInput: document.getElementById("searchInput"),
  sortSelect: document.getElementById("sortSelect"),
  tableBody: document.getElementById("processTableBody"),
  inspectorPanel: document.getElementById("inspectorPanel"),
  closeInspectorBtn: document.getElementById("closeInspectorBtn"),
  inspName: document.getElementById("inspName"),
  inspCategoryBadge: document.getElementById("inspCategoryBadge"),
  inspRisk: document.getElementById("inspRisk"),
  inspPid: document.getElementById("inspPid"),
  inspMem: document.getElementById("inspMem"),
  inspCompany: document.getElementById("inspCompany"),
  inspDesc: document.getElementById("inspDesc"),
  inspSize: document.getElementById("inspSize"),
  inspEntropy: document.getElementById("inspEntropy"),
  inspSig: document.getElementById("inspSig"),
  inspSigner: document.getElementById("inspSigner"),
  inspIntelBox: document.getElementById("inspIntelBox"),
  inspNetBox: document.getElementById("inspNetBox"),
  inspPath: document.getElementById("inspPath"),
  inspHash: document.getElementById("inspHash"),
  inspReasons: document.getElementById("inspReasons"),
  inspThreatIntelBtn: document.getElementById("inspThreatIntelBtn"),
  inspSearchGoogleBtn: document.getElementById("inspSearchGoogleBtn"),
  inspSearchVtBtn: document.getElementById("inspSearchVtBtn"),
  inspStopBtn: document.getElementById("inspStopBtn"),
  inspDeleteBtn: document.getElementById("inspDeleteBtn"),
  confirmModal: document.getElementById("confirmModal"),
  modalTitle: document.getElementById("modalTitle"),
  modalMessage: document.getElementById("modalMessage"),
  modalPermanentWrap: document.getElementById("modalPermanentWrap"),
  modalPermanentCheck: document.getElementById("modalPermanentCheck"),
  modalCancelBtn: document.getElementById("modalCancelBtn"),
  modalConfirmBtn: document.getElementById("modalConfirmBtn"),
  toastContainer: document.getElementById("toastContainer"),
};

function showToast(message, type = "info") {
  const toast = document.createElement("div");
  toast.className = `toast ${type}`;
  toast.textContent = message;
  els.toastContainer.appendChild(toast);
  setTimeout(() => toast.remove(), 4500);
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function categoryLabel(cat) {
  if (cat === "windows") return "Windows OS";
  if (cat === "suspicious") return "Suspicious";
  return "Third-Party";
}

function openConfirmModal({ title, message, confirmText = "Confirm", showPermanent = false, onConfirm }) {
  els.modalTitle.textContent = title;
  els.modalMessage.textContent = message;
  els.modalConfirmBtn.textContent = confirmText;
  els.modalPermanentCheck.checked = false;
  els.modalPermanentWrap.classList.toggle("hidden", !showPermanent);
  els.confirmModal.classList.remove("hidden");

  const cleanup = () => {
    els.confirmModal.classList.add("hidden");
    els.modalConfirmBtn.onclick = null;
    els.modalCancelBtn.onclick = null;
  };

  els.modalCancelBtn.onclick = cleanup;
  els.modalConfirmBtn.onclick = async () => {
    const permanent = els.modalPermanentCheck.checked;
    cleanup();
    await onConfirm(permanent);
  };
}

async function fetchProcesses(deep = false) {
  try {
    const url = deep ? "/api/processes?deep=1" : "/api/processes";
    const res = await fetch(url);
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || "Failed to load processes");

    state.processes = data.processes;
    state.counts = data.counts;
    state.isAdmin = data.is_admin;

    updateHeader();
    renderCounts();
    renderTable();
    if (deep) {
      showToast(
        `Deep Threat Scan complete: ${state.counts.suspicious} suspicious process(es) flagged.`,
        state.counts.suspicious > 0 ? "error" : "success"
      );
    }
  } catch (err) {
    showToast(err.message, "error");
  }
}

function updateHeader() {
  if (state.isAdmin) {
    els.adminBadge.textContent = "Admin Mode";
    els.adminBadge.className = "badge badge-third_party";
    els.relaunchAdminBtn.classList.add("hidden");
  } else {
    els.adminBadge.textContent = "Standard User";
    els.adminBadge.className = "badge badge-neutral";
    els.relaunchAdminBtn.classList.remove("hidden");
  }
}

function renderCounts() {
  els.countTotal.textContent = state.counts.total;
  els.countWindows.textContent = state.counts.windows;
  els.countThirdParty.textContent = state.counts.third_party;
  els.countSuspicious.textContent = state.counts.suspicious;
}

function getFilteredSortedProcesses() {
  const q = state.search.trim().toLowerCase();
  let list = state.processes.filter((p) => {
    if (state.filter !== "all" && p.category !== state.filter) return false;
    if (!q) return true;
    return (
      p.name.toLowerCase().includes(q) ||
      String(p.pid).includes(q) ||
      (p.path || "").toLowerCase().includes(q) ||
      (p.company || "").toLowerCase().includes(q) ||
      (p.description || "").toLowerCase().includes(q)
    );
  });

  const order = { suspicious: 0, third_party: 1, windows: 2 };
  list.sort((a, b) => {
    if (state.sort === "mem_desc") return b.memory_mb - a.memory_mb;
    if (state.sort === "name_asc") return a.name.localeCompare(b.name);
    if (state.sort === "pid_asc") return a.pid - b.pid;
    return (
      (order[a.category] ?? 3) - (order[b.category] ?? 3) ||
      b.memory_mb - a.memory_mb ||
      a.name.localeCompare(b.name)
    );
  });
  return list;
}

function renderTable() {
  const list = getFilteredSortedProcesses();
  if (!list.length) {
    els.tableBody.innerHTML = `<tr><td colspan="8" class="empty-state">No matching running processes found.</td></tr>`;
    return;
  }

  els.tableBody.innerHTML = list
    .map((p) => {
      const selectedClass = p.pid === state.selectedPid ? "selected" : "";
      const pathText = p.path || (p.access_denied ? "Access denied (run as Admin to view)" : "System / Kernel");
      const pubText = p.company || (p.category === "windows" ? "Microsoft Windows" : "-");
      const stopDisabled = p.pid === 0 || p.pid === 4 ? "disabled" : "";
      const delDisabled = p.can_delete ? "" : "disabled";
      const delTitle = p.can_delete
        ? "Stop process & delete executable"
        : "Windows OS or protected file cannot be deleted";
      const sev = p.severity || "clean";
      const score = p.risk_score ?? 0;

      return `
        <tr data-pid="${p.pid}" class="${selectedClass}">
          <td>
            <div class="proc-name">${escapeHtml(p.name)}</div>
            <div class="proc-desc">${escapeHtml(p.description || "")}</div>
          </td>
          <td>${p.pid}</td>
          <td><span class="badge badge-${p.category}">${categoryLabel(p.category)}</span></td>
          <td><span class="badge sev-${sev}">${score}/100 (${sev.toUpperCase()})</span></td>
          <td>${p.memory_mb.toFixed(1)} MB</td>
          <td>${escapeHtml(pubText)}</td>
          <td class="path-cell" title="${escapeHtml(pathText)}">${escapeHtml(pathText)}</td>
          <td class="actions-col">
            <div class="row-actions">
              <button class="btn btn-sm btn-secondary action-search" data-pid="${p.pid}" title="Search on Google">Web</button>
              <button class="btn btn-sm btn-outline-warning action-vt" data-pid="${p.pid}" title="Scan file on VirusTotal">VT</button>
              <button class="btn btn-sm btn-danger-outline action-stop" data-pid="${p.pid}" ${stopDisabled}>Stop</button>
              <button class="btn btn-sm btn-danger action-delete" data-pid="${p.pid}" ${delDisabled} title="${delTitle}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    })
    .join("");
}

async function selectProcess(pid) {
  const proc = state.processes.find((p) => p.pid === pid);
  if (!proc) return;
  state.selectedPid = pid;
  renderTable();

  els.inspectorPanel.classList.remove("hidden");
  els.inspName.textContent = proc.name;
  els.inspCategoryBadge.textContent = categoryLabel(proc.category);
  els.inspCategoryBadge.className = `badge badge-${proc.category}`;
  const sev = (proc.severity || "clean").toUpperCase();
  els.inspRisk.textContent = `${proc.risk_score ?? 0}/100 (${sev})`;
  els.inspPid.textContent = `${proc.pid} (Parent: ${proc.parent_name || proc.ppid})`;
  els.inspMem.textContent = `${proc.memory_mb.toFixed(1)} MB (${proc.threads} threads)`;
  els.inspCompany.textContent = proc.company || "-";
  els.inspDesc.textContent = proc.description || "-";
  els.inspPath.textContent = proc.path || (proc.access_denied ? "Access denied (Run as Admin)" : "System / Kernel");
  els.inspSize.textContent = "-";
  els.inspEntropy.textContent = proc.max_entropy ? `${proc.max_entropy} / 8.0` : "-";
  els.inspSig.textContent = "Checking...";
  els.inspSigner.textContent = "-";
  els.inspIntelBox.textContent = 'Click "Free Threat Intel Check" below to query SHA-256';
  els.inspNetBox.textContent = proc.net_count ? "Loading connections..." : "None detected";
  els.inspHash.textContent = proc.path ? "Computing..." : "Unavailable";

  els.inspReasons.innerHTML = proc.reasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join("");

  els.inspStopBtn.disabled = proc.pid === 0 || proc.pid === 4;
  els.inspDeleteBtn.disabled = !proc.can_delete;
  els.inspThreatIntelBtn.disabled = !proc.path;

  state.selectedDetails = null;
  if (proc.path) {
    try {
      const qs = new URLSearchParams({ pid: String(proc.pid), path: proc.path });
      const res = await fetch(`/api/process/details?${qs.toString()}`);
      const data = await res.json();
      if (data.ok && state.selectedPid === pid) {
        const d = data.details;
        state.selectedDetails = d;
        els.inspSize.textContent = d.file_size_kb ? `${d.file_size_kb} KB` : "-";
        const ent = d.pe_analysis?.max_entropy;
        if (ent) els.inspEntropy.textContent = `${ent} / 8.0`;
        els.inspSig.textContent = d.signature_status || "Unknown";
        els.inspSigner.textContent = d.signer || "-";
        els.inspHash.textContent = d.sha256 || "Unavailable";
        if (d.net_connections && d.net_connections.length) {
          els.inspNetBox.innerHTML = d.net_connections
            .slice(0, 8)
            .map((c) => {
              const line = escapeHtml(`${c.proto} ${c.local} -> ${c.remote} (${c.state})`);
              const remoteHost = String(c.remote || "").split(":")[0].replace(/^\[|\]$/g, "");
              const isExternal =
                remoteHost &&
                !["0.0.0.0", "127.0.0.1", "::", "::1", "*"].includes(remoteHost);
              const vtBtn = isExternal
                ? ` <a href="https://www.virustotal.com/gui/ip-address/${encodeURIComponent(remoteHost)}" target="_blank" rel="noopener" style="color:#f0b72f;margin-left:6px;">[Scan IP on VT]</a>`
                : "";
              return `<div>${line}${vtBtn}</div>`;
            })
            .join("");
        } else {
          els.inspNetBox.textContent = "None detected";
        }
      }
    } catch {
      els.inspSig.textContent = "Check failed";
      els.inspHash.textContent = "Unavailable";
    }
  } else {
    els.inspSig.textContent = "N/A";
  }
}

async function handleStopProcess(proc) {
  const warn = proc.is_protected
    ? `WARNING: "${proc.name}" (PID ${proc.pid}) is a critical Windows system process. Stopping it may freeze or crash your PC.`
    : `Stop "${proc.name}" (PID ${proc.pid})? Unsaved work in this program will be lost.`;

  openConfirmModal({
    title: `Stop ${proc.name}?`,
    message: warn,
    confirmText: proc.is_protected ? "Force Stop Anyway" : "Stop Process",
    onConfirm: async () => {
      const res = await fetch("/api/process/stop", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid: proc.pid, force: proc.is_protected }),
      });
      const data = await res.json();
      showToast(data.message || data.error, data.ok ? "success" : "error");
      await fetchProcesses();
    },
  });
}

async function handleDeleteProcess(proc) {
  if (!proc.can_delete) {
    showToast("Cannot delete Windows OS or protected system files.", "error");
    return;
  }

  openConfirmModal({
    title: `Stop & Delete ${proc.name}?`,
    message: `This will stop "${proc.name}" (PID ${proc.pid}) and remove its executable:\n${proc.path}`,
    confirmText: "Stop & Delete",
    showPermanent: true,
    onConfirm: async (permanent) => {
      const res = await fetch("/api/process/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pid: proc.pid, path: proc.path, permanent }),
      });
      const data = await res.json();
      showToast(data.message || data.error, data.ok ? "success" : "error");
      if (data.ok && state.selectedPid === proc.pid) {
        els.inspectorPanel.classList.add("hidden");
        state.selectedPid = null;
      }
      await fetchProcesses();
    },
  });
}

async function searchWeb(items, engine = "google") {
  if (!items.length) {
    showToast("No matching processes to search.", "error");
    return;
  }
  const res = await fetch("/api/search-web", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ engine, items, open_in_browser: true }),
  });
  const data = await res.json();
  if (data.ok) {
    showToast(`Opened ${data.opened} ${engine} search tab(s) in your browser.`, "success");
  } else {
    showToast(data.error || "Web search failed.", "error");
  }
}

function setFilter(filter) {
  state.filter = filter;
  document.querySelectorAll(".summary-card").forEach((el) => {
    el.classList.toggle("active", el.dataset.filter === filter);
  });
  document.querySelectorAll(".tab").forEach((el) => {
    el.classList.toggle("active", el.dataset.filter === filter);
  });
  renderTable();
}

// Event Listeners
document.querySelectorAll(".summary-card, .tab").forEach((el) => {
  el.addEventListener("click", () => setFilter(el.dataset.filter));
});

els.searchInput.addEventListener("input", (e) => {
  state.search = e.target.value;
  renderTable();
});

els.sortSelect.addEventListener("change", (e) => {
  state.sort = e.target.value;
  renderTable();
});

els.refreshBtn.addEventListener("click", () => fetchProcesses(false));

els.deepScanBtn.addEventListener("click", async () => {
  els.deepScanBtn.disabled = true;
  els.deepScanBtn.textContent = "Scanning...";
  try {
    await fetchProcesses(true);
  } finally {
    els.deepScanBtn.disabled = false;
    els.deepScanBtn.textContent = "Deep Threat Scan";
  }
});

els.autoRefreshToggle.addEventListener("change", (e) => {
  if (e.target.checked) {
    state.autoRefreshTimer = setInterval(fetchProcesses, 5000);
  } else if (state.autoRefreshTimer) {
    clearInterval(state.autoRefreshTimer);
    state.autoRefreshTimer = null;
  }
});

els.relaunchAdminBtn.addEventListener("click", async () => {
  const res = await fetch("/api/relaunch-admin", { method: "POST" });
  const data = await res.json();
  showToast(data.message || data.error, data.ok ? "info" : "error");
});

els.searchAllSuspiciousBtn.addEventListener("click", () => {
  const suspicious = state.processes.filter((p) => p.category === "suspicious");
  if (!suspicious.length) {
    showToast("No suspicious processes are currently flagged!", "success");
    return;
  }
  searchWeb(suspicious.map((p) => ({ name: p.name, path: p.path })), "google");
});

els.vtAllSuspiciousBtn.addEventListener("click", () => {
  const suspicious = state.processes.filter((p) => p.category === "suspicious");
  if (!suspicious.length) {
    showToast("No suspicious processes are currently flagged!", "success");
    return;
  }
  searchWeb(suspicious.map((p) => ({ name: p.name, path: p.path })), "virustotal");
});

els.tableBody.addEventListener("click", (e) => {
  const btn = e.target.closest("button");
  if (btn) {
    e.stopPropagation();
    const pid = Number(btn.dataset.pid);
    const proc = state.processes.find((p) => p.pid === pid);
    if (!proc) return;

    if (btn.classList.contains("action-search")) {
      searchWeb([{ name: proc.name, path: proc.path }], "google");
    } else if (btn.classList.contains("action-vt")) {
      searchWeb([{ name: proc.name, path: proc.path }], "virustotal");
    } else if (btn.classList.contains("action-stop")) {
      handleStopProcess(proc);
    } else if (btn.classList.contains("action-delete")) {
      handleDeleteProcess(proc);
    }
    return;
  }

  const row = e.target.closest("tr[data-pid]");
  if (row) {
    selectProcess(Number(row.dataset.pid));
  }
});

els.closeInspectorBtn.addEventListener("click", () => {
  els.inspectorPanel.classList.add("hidden");
  state.selectedPid = null;
  renderTable();
});

els.inspThreatIntelBtn.addEventListener("click", async () => {
  const proc = state.processes.find((p) => p.pid === state.selectedPid);
  if (!proc || !proc.path) return;
  els.inspThreatIntelBtn.disabled = true;
  els.inspIntelBox.textContent = "Querying CIRCL Hashlookup & MalwareBazaar (free)...";
  try {
    const res = await fetch("/api/process/threat-intel", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        sha256: state.selectedDetails?.sha256 || "",
        path: proc.path,
      }),
    });
    const data = await res.json();
    if (!data.ok) {
      els.inspIntelBox.textContent = data.error || "Lookup failed.";
    } else {
      els.inspIntelBox.textContent =
        `Verdict: ${data.verdict.toUpperCase()}\n` +
        `CIRCL Hashlookup: ${data.circl_status}${data.circl_info ? " (" + data.circl_info + ")" : ""}\n` +
        `MalwareBazaar: ${data.malwarebazaar_status}${data.malwarebazaar_info ? " (" + data.malwarebazaar_info + ")" : ""}`;
    }
  } catch (err) {
    els.inspIntelBox.textContent = `Lookup error: ${err.message}`;
  } finally {
    els.inspThreatIntelBtn.disabled = false;
  }
});

els.inspSearchGoogleBtn.addEventListener("click", () => {
  const proc = state.processes.find((p) => p.pid === state.selectedPid);
  if (proc) searchWeb([{ name: proc.name, path: proc.path }], "google");
});

els.inspSearchVtBtn.addEventListener("click", () => {
  const proc = state.processes.find((p) => p.pid === state.selectedPid);
  if (proc) {
    searchWeb(
      [{ name: proc.name, path: proc.path, sha256: state.selectedDetails?.sha256 || "" }],
      "virustotal"
    );
  }
});

els.inspStopBtn.addEventListener("click", () => {
  const proc = state.processes.find((p) => p.pid === state.selectedPid);
  if (proc) handleStopProcess(proc);
});

els.inspDeleteBtn.addEventListener("click", () => {
  const proc = state.processes.find((p) => p.pid === state.selectedPid);
  if (proc) handleDeleteProcess(proc);
});

// Initial load
fetchProcesses();
