const $ = (id) => document.getElementById(id);

function appendLog(line) {
  const box = $("logBox");
  box.textContent += line + "\n";
  box.scrollTop = box.scrollHeight;
}

async function api(path, body = null) {
  const opts = body === null ? {} : {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  };
  const r = await fetch(path, opts);
  const d = await r.json();
  if (!r.ok || d.error) throw new Error(d.error || `HTTP ${r.status}`);
  return d;
}

function selectedSerial() {
  return $("deviceSelect").value || $("ipInput").value.trim();
}

async function refreshDevices() {
  try {
    const d = await api("/api/devices");
    const sel = $("deviceSelect");
    const prev = sel.value;
    sel.innerHTML = "";
    for (const dev of d.devices || []) {
      const opt = document.createElement("option");
      opt.value = dev.serial;
      opt.textContent = `${dev.serial} (${dev.state})`;
      sel.appendChild(opt);
    }
    if (prev) sel.value = prev;
    $("acsState").textContent = d.acs?.running ? `Running (${d.acs.series})` : "Stopped";
  } catch (e) {
    appendLog("Scan error: " + e.message);
  }
}

async function probeSelected() {
  const s = selectedSerial();
  if (!s) return appendLog("No device selected.");
  try {
    const info = await api("/api/probe", { serial: s });
    if (info.unauthorized) {
      $("dAdb").textContent = "UNAUTHORIZED (click Allow on TV)";
      return appendLog(info.error);
    }
    if (!info.ok) return appendLog("Probe failed: " + (info.error || "unreachable"));
    $("dModel").textContent = `${info.MODEL || "?"} (${info.DISPLAY_ID || "?"})`;
    $("dSerial").textContent = `${info.SERIAL || "?"} / slot=${info.SLOT || "non-A/B"}`;
    $("dBootloader").textContent = `${info.VBOOT || "?"} (${info.unlocked ? "unlocked" : "locked"})`;
    $("dSelinux").textContent = info.SELINUX || "?";
    $("dMagisk").textContent = info.has_magisk ? `Active (${info.MAGISK_VER})` : "Not installed";
    $("dAdb").textContent = `RSA=${info.adb_rsa_auth ? "1" : "0"} | UDC=${info.UDC || "none"}`;
    $("dHome").textContent = info.HOME_ACT || "?";
  } catch (e) {
    appendLog("Probe error: " + e.message);
  }
}

let defaultModuleUrls = [];

async function loadModuleUrls() {
  try {
    const d = await api("/api/module_urls");
    defaultModuleUrls = Array.isArray(d.urls) ? d.urls : [];
    const box = $("moduleUrls");
    if (box && !box.value.trim()) {
      box.value = defaultModuleUrls.join("\n");
    }
  } catch (e) {
    appendLog("Failed loading default module URLs: " + e.message);
  }
}

function getModuleUrls() {
  return $("moduleUrls")
    .value.split(/\r?\n/)
    .map((s) => s.trim())
    .filter((s) => s && !s.startsWith("#"));
}

$("btnScan").onclick = refreshDevices;
$("btnProbe").onclick = probeSelected;
$("btnConnect").onclick = async () => {
  try {
    const res = await api("/api/connect", { ip: $("ipInput").value.trim() });
    await refreshDevices();
    if (res.ok) await probeSelected();
  } catch (e) { appendLog("Connect error: " + e.message); }
};
$("btnAcsStart").onclick = async () => {
  try {
    await api("/api/acs/start", { series: $("acsSeries").value, pc_ip: $("pcIp").value, stb_ip: $("stbIp").value });
    await refreshDevices();
  } catch (e) { appendLog("MicroACS error: " + e.message); }
};
$("btnAcsStop").onclick = async () => {
  try {
    await api("/api/acs/stop", {});
    await refreshDevices();
  } catch (e) { appendLog(e.message); }
};
$("btnS1").onclick = () => api("/api/stage1", { serial: selectedSerial(), force_asb: $("chkForceAsb").checked }).catch((e) => appendLog(e.message));
$("btnStepReAcs").onclick = () => $("btnAcsStart").click();
$("btnStepProbe").onclick = async () => { await refreshDevices(); await probeSelected(); };
$("btnS2").onclick = () => api("/api/stage2", { serial: selectedSerial() }).catch((e) => appendLog(e.message));
$("btnS3").onclick = () => api("/api/stage3", { serial: selectedSerial(), module_urls: getModuleUrls() }).catch((e) => appendLog(e.message));
$("btnUrlsDefault").onclick = () => { $("moduleUrls").value = defaultModuleUrls.join("\n"); };
$("btnUrlsClear").onclick = () => { $("moduleUrls").value = ""; };
$("btnInstallApk").onclick = async () => {
  const f = $("apkFile").files[0];
  if (!f) return appendLog("Select an .apk file first.");
  const s = selectedSerial();
  if (!s) return appendLog("No device selected.");
  try {
    appendLog(`Uploading & installing ${f.name} (${(f.size / (1024 * 1024)).toFixed(2)} MB)...`);
    const r = await fetch("/api/install_apk", {
      method: "POST",
      headers: { "X-Serial": s, "X-Filename": f.name },
      body: f,
    });
    const d = await r.json();
    if (!r.ok || d.error) throw new Error(d.error || `HTTP ${r.status}`);
    appendLog(`APK install started: ${f.name}`);
  } catch (e) { appendLog("APK install error: " + e.message); }
};
$("btnDisableMods").onclick = () => {
  if (confirm("Disable/remove all Magisk modules on the STB?")) {
    api("/api/recover/disable_modules", { serial: selectedSerial() }).catch((e) => appendLog(e.message));
  }
};
$("btnRestoreBoot").onclick = () => {
  if (confirm("Full stock revert: remove all Magisk modules, restore backed-up bootlogo + stock boot<slot>.img, and reboot?")) {
    api("/api/recover/restore_boot", { serial: selectedSerial() }).catch((e) => appendLog(e.message));
  }
};
$("btnCopyLog").onclick = async () => {
  try {
    await navigator.clipboard.writeText($("logBox").textContent);
    const btn = $("btnCopyLog");
    btn.textContent = "Copied";
    setTimeout(() => (btn.textContent = "Copy"), 1200);
  } catch (e) { appendLog("Copy failed: " + e.message); }
};
$("btnClearLog").onclick = () => ($("logBox").textContent = "");

const es = new EventSource("/api/logs");
es.onmessage = (ev) => appendLog(ev.data);

async function rebootMode(mode) {
  try {
    const r = await api("/api/reboot", { serial: selectedSerial(), mode });
    appendLog(`Reboot (${mode}): ${r.message || "OK"}`);
  } catch (e) { appendLog("Reboot error: " + e.message); }
}

refreshDevices();
loadModuleUrls();
