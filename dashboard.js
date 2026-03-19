const SAFE = "Safe";
const MODERATE = "Moderate";
const DANGEROUS = "Dangerous";

const els = {
  body: document.body,
  siteUrl: document.getElementById("siteUrl"),
  badge: document.getElementById("statusBadge"),
  statusText: document.getElementById("statusText"),
  reasonText: document.getElementById("reasonText"),
  reasonsList: document.getElementById("reasonsList"),
  alternativesBox: document.getElementById("alternativesBox"),
  httpsChip: document.getElementById("httpsChip"),
  domainChip: document.getElementById("domainChip"),
  scoreChip: document.getElementById("scoreChip"),
  apiList: document.getElementById("apiList"),
  refreshBtn: document.getElementById("refreshBtn")
};

function setTheme(status) {
  els.body.classList.remove("theme-safe", "theme-moderate", "theme-danger");
  els.badge.classList.remove("safe", "moderate", "danger");

  if (status === SAFE) {
    els.body.classList.add("theme-safe");
    els.badge.classList.add("safe");
  } else if (status === DANGEROUS) {
    els.body.classList.add("theme-danger");
    els.badge.classList.add("danger");
  } else {
    els.body.classList.add("theme-moderate");
    els.badge.classList.add("moderate");
  }
}

function getHostname(url) {
  try { return new URL(url).hostname; } catch (e) { return ""; }
}

function render(result) {
  const url = result?.url || "";
  const host = getHostname(url);

  els.siteUrl.textContent = url || "Unable to detect the current website.";
  els.domainChip.textContent = host ? "Domain: " + host : "Domain unavailable";
  els.httpsChip.textContent = /^https:/i.test(url) ? "HTTPS" : "No HTTPS";
  els.scoreChip.textContent = "Score: " + String(result?.score ?? 0);

  setTheme(result.status);
  els.badge.textContent = result.status;
  els.statusText.textContent = result.status;

  if (result.status === SAFE) {
    els.reasonText.textContent = "This website appears safe based on the available checks.";
  } else if (result.status === MODERATE) {
    els.reasonText.textContent = "This website has some caution signs. Please browse carefully.";
  } else {
    els.reasonText.textContent = "This website shows dangerous indicators and may be unsafe.";
  }

  els.reasonsList.innerHTML = "";
  (result.reasons || []).forEach((reason) => {
    const li = document.createElement("li");
    li.textContent = reason;
    els.reasonsList.appendChild(li);
  });

  els.alternativesBox.innerHTML = "";
  if (result.status === SAFE) {
    els.alternativesBox.innerHTML = '<div class="empty-state">This site looks safe, so no alternative is needed.</div>';
  } else {
    (result.alternatives || []).forEach((item) => {
      const card = document.createElement("div");
      card.className = "alt-card";
      card.innerHTML = '<div><a href="' + item.url + '" target="_blank" rel="noreferrer">' + item.name + '</a></div><div class="alt-domain">' + item.url + '</div>';
      els.alternativesBox.appendChild(card);
    });
  }

  els.apiList.innerHTML = "";
  const apiSummary = result.apiSummary && result.apiSummary.length ? result.apiSummary : ["No live API configured. Rule engine and local phishing dataset are active."];
  apiSummary.forEach((item) => {
    const li = document.createElement("li");
    li.textContent = item;
    els.apiList.appendChild(li);
  });
}

async function refreshAnalysis() {
  const result = await chrome.runtime.sendMessage({ type: "refreshCurrentTab" });
  render(result);
}

async function loadAnalysis() {
  const result = await chrome.runtime.sendMessage({ type: "analyzeCurrentSite" });
  render(result);
}

els.refreshBtn.addEventListener("click", refreshAnalysis);
loadAnalysis();
