const SAFE = "Safe";
const MODERATE = "Moderate";
const DANGEROUS = "Dangerous";

let phishingDataset = null;

async function loadDataset() {
  if (phishingDataset) return phishingDataset;
  const url = chrome.runtime.getURL("data/phishing_samples.json");
  const res = await fetch(url);
  phishingDataset = await res.json();
  return phishingDataset;
}

function encodeBase64Url(str) {
  return btoa(str).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function isExtensionPage(url) {
  return url && url.startsWith(chrome.runtime.getURL(""));
}

async function saveCurrentTab(tab) {
  if (!tab || !tab.url || isExtensionPage(tab.url)) return;
  let host = "";
  try { host = new URL(tab.url).hostname; } catch (e) {}
  await chrome.storage.local.set({
    currentSiteUrl: tab.url,
    currentTabId: tab.id || null,
    currentHost: host,
    openedAt: Date.now()
  });
}

chrome.action.onClicked.addListener(async (tab) => {
  await saveCurrentTab(tab);
  await chrome.tabs.create({ url: chrome.runtime.getURL("dashboard.html") });
});

chrome.tabs.onActivated.addListener(async (activeInfo) => {
  try {
    const tab = await chrome.tabs.get(activeInfo.tabId);
    await saveCurrentTab(tab);
  } catch (e) {}
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (tab && tab.active && changeInfo.status === "complete") {
    await saveCurrentTab(tab);
  }
});

async function callGoogleSafeBrowsing(url, apiKey) {
  if (!apiKey) return null;
  try {
    const res = await fetch(
      "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + encodeURIComponent(apiKey),
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "safeweb-extension", clientVersion: "6.0.1" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }]
          }
        })
      }
    );
    if (!res.ok) return { error: "Google Safe Browsing request failed: " + res.status };
    const data = await res.json();
    return { matches: data.matches || [] };
  } catch (e) {
    return { error: "Google Safe Browsing error" };
  }
}

async function callVirusTotal(url, apiKey) {
  if (!apiKey) return null;
  try {
    const urlId = encodeBase64Url(url);
    const res = await fetch("https://www.virustotal.com/api/v3/urls/" + urlId, {
      headers: { "x-apikey": apiKey }
    });

    if (res.status === 404) {
      const submit = await fetch("https://www.virustotal.com/api/v3/urls", {
        method: "POST",
        headers: {
          "x-apikey": apiKey,
          "Content-Type": "application/x-www-form-urlencoded"
        },
        body: "url=" + encodeURIComponent(url)
      });
      if (!submit.ok) return { error: "VirusTotal submit failed: " + submit.status };
      return { notFound: true, submitted: true };
    }

    if (!res.ok) return { error: "VirusTotal request failed: " + res.status };
    const data = await res.json();
    const stats = data?.data?.attributes?.last_analysis_stats || {};
    return {
      malicious: Number(stats.malicious || 0),
      suspicious: Number(stats.suspicious || 0),
      harmless: Number(stats.harmless || 0),
      undetected: Number(stats.undetected || 0)
    };
  } catch (e) {
    return { error: "VirusTotal error" };
  }
}

function officialPatternCheck(host) {
  const officialPatterns = {
    amazon: ["amazon.in", "amazon.com"],
    flipkart: ["flipkart.com"],
    paytm: ["paytm.com", "paytm.in"],
    google: ["google.com", "google.co.in"],
    facebook: ["facebook.com"],
    instagram: ["instagram.com"],
    netflix: ["netflix.com"],
    sbi: ["sbi.co.in"],
    hdfc: ["hdfcbank.com"],
    icici: ["icicibank.com"],
    yono: ["sbi.co.in"]
  };
  const brands = Object.keys(officialPatterns);
  const found = brands.find((b) => host.includes(b));
  if (!found) return null;
  const allowed = officialPatterns[found];
  const matches = allowed.some((dom) => host === dom || host.endsWith("." + dom));
  return { brand: found, isOfficial: matches };
}

function addReason(reasons, msg) {
  if (!reasons.includes(msg)) reasons.push(msg);
}

async function localDatasetAnalysis(url) {
  const dataset = await loadDataset();
  const reasons = [];
  let score = 0;

  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();

    const exactMatch = (dataset.exact_hosts || []).find((item) => host === item.host);
    if (exactMatch) {
      score += 6;
      addReason(reasons, "Local phishing dataset matched this exact host.");
    }

    const patternHits = (dataset.host_patterns || []).filter((item) => {
      return item.patterns.some((p) => host.includes(p));
    });

    if (patternHits.length) {
      score += Math.min(4, patternHits.length * 2);
      patternHits.forEach((hit) => addReason(reasons, hit.reason));
    }

    return { score, reasons };
  } catch (e) {
    return { score: 0, reasons: [] };
  }
}

function ruleBasedAnalysis(url) {
  const reasons = [];
  let score = 0;

  if (!url) {
    addReason(reasons, "No active website URL could be detected.");
    return { status: MODERATE, score: 2, reasons };
  }

  if (/^(chrome|edge|about):/i.test(url)) {
    addReason(reasons, "This is a browser-internal page, so full safety analysis is limited.");
    return { status: MODERATE, score: 2, reasons };
  }

  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const path = (parsed.pathname + parsed.search).toLowerCase();

    if (parsed.protocol === "https:") {
      addReason(reasons, "Website uses HTTPS encryption.");
    } else {
      addReason(reasons, "Website is not using HTTPS encryption.");
      score += 2;
    }

    const suspiciousKeywords = [
      "login","verify","secure","update","account","banking",
      "free","gift","reward","wallet","bonus","kyc","otp","signin","payment"
    ];
    const keywordHits = suspiciousKeywords.filter((k) => host.includes(k) || path.includes(k));
    if (keywordHits.length) {
      addReason(reasons, "Suspicious keywords found: " + keywordHits.join(", ") + ".");
      score += Math.min(4, keywordHits.length);
    }

    const hyphenCount = (host.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      addReason(reasons, "Domain contains multiple hyphens, which is common in phishing websites.");
      score += 2;
    }

    const subdomainCount = host.split(".").length - 2;
    if (subdomainCount >= 2) {
      addReason(reasons, "Domain has many subdomains, which can be suspicious.");
      score += 1;
    }

    const suspiciousTlds = [".xyz", ".top", ".click", ".shop", ".site", ".info", ".cn", ".ru"];
    if (suspiciousTlds.some((tld) => host.endsWith(tld))) {
      addReason(reasons, "Domain ends with a high-risk or commonly abused TLD.");
      score += 2;
    }

    if (/xn--/i.test(host)) {
      addReason(reasons, "Punycode domain detected. This can be used for lookalike phishing attacks.");
      score += 3;
    }

    const shorteners = ["bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "goo.gl"];
    if (shorteners.some((d) => host === d || host.endsWith("." + d))) {
      addReason(reasons, "Shortened URL service detected. Final destination may be hidden.");
      score += 2;
    }

    const officialCheck = officialPatternCheck(host);
    if (officialCheck && !officialCheck.isOfficial) {
      addReason(reasons, "This domain mentions a known brand but does not match its official domain.");
      score += 4;
    } else if (officialCheck && officialCheck.isOfficial) {
      addReason(reasons, "Domain matches a known official brand pattern.");
    }

    if (url.length > 120) {
      addReason(reasons, "URL is unusually long.");
      score += 1;
    }

    let status = SAFE;
    if (score >= 6) status = DANGEROUS;
    else if (score >= 2) status = MODERATE;
    else addReason(reasons, "No strong phishing indicators were found.");

    return { status, score, reasons };
  } catch (e) {
    return { status: MODERATE, score: 2, reasons: ["Unable to parse the current URL properly."] };
  }
}

function getAlternatives(url) {
  const lower = String(url || "").toLowerCase();
  const officialAlternatives = [
    { keyword: "amazon", name: "Amazon India", url: "https://www.amazon.in" },
    { keyword: "flipkart", name: "Flipkart", url: "https://www.flipkart.com" },
    { keyword: "paytm", name: "Paytm", url: "https://paytm.com" },
    { keyword: "google", name: "Google", url: "https://www.google.com" },
    { keyword: "facebook", name: "Facebook", url: "https://www.facebook.com" },
    { keyword: "instagram", name: "Instagram", url: "https://www.instagram.com" },
    { keyword: "netflix", name: "Netflix India", url: "https://www.netflix.com/in" },
    { keyword: "sbi", name: "SBI", url: "https://sbi.co.in" },
    { keyword: "hdfc", name: "HDFC Bank", url: "https://www.hdfcbank.com" },
    { keyword: "icici", name: "ICICI Bank", url: "https://www.icicibank.com" }
  ];
  const hits = officialAlternatives.filter((item) => lower.includes(item.keyword));
  if (hits.length) return hits.slice(0, 3);
  return [
    { name: "Search the official website", url: "https://www.google.com/search?q=official+website" },
    { name: "Google Safe Browsing report", url: "https://transparencyreport.google.com/safe-browsing/search" }
  ];
}

async function analyzeUrl(url) {
  const settings = await chrome.storage.local.get([
    "googleSafeBrowsingApiKey",
    "virusTotalApiKey",
    "enableGoogleSafeBrowsing",
    "enableVirusTotal"
  ]);

  const rules = ruleBasedAnalysis(url);
  const dataset = await localDatasetAnalysis(url);

  let finalScore = rules.score + dataset.score;
  const reasons = [...rules.reasons, ...dataset.reasons];
  const apiSummary = [];

  let status = rules.status;
  if (finalScore >= 6) status = DANGEROUS;
  else if (finalScore >= 2) status = MODERATE;
  else status = SAFE;

  if (settings.enableGoogleSafeBrowsing && settings.googleSafeBrowsingApiKey && /^https?:/i.test(url || "")) {
    const gsb = await callGoogleSafeBrowsing(url, settings.googleSafeBrowsingApiKey);
    if (gsb?.matches?.length) {
      status = DANGEROUS;
      finalScore += 10;
      addReason(reasons, "Google Safe Browsing reported this URL as unsafe.");
      apiSummary.push("Google Safe Browsing: flagged");
    } else if (gsb && !gsb.error) {
      apiSummary.push("Google Safe Browsing: no match");
    } else if (gsb?.error) {
      apiSummary.push(gsb.error);
    }
  }

  if (settings.enableVirusTotal && settings.virusTotalApiKey && /^https?:/i.test(url || "")) {
    const vt = await callVirusTotal(url, settings.virusTotalApiKey);
    if (vt?.malicious > 0 || vt?.suspicious > 0) {
      status = DANGEROUS;
      finalScore += 8;
      addReason(reasons, `VirusTotal reported detections (malicious: ${vt.malicious}, suspicious: ${vt.suspicious}).`);
      apiSummary.push(`VirusTotal: ${vt.malicious} malicious, ${vt.suspicious} suspicious`);
    } else if (vt?.submitted) {
      apiSummary.push("VirusTotal: submitted URL for analysis, report may appear shortly");
    } else if (vt && vt.notFound) {
      apiSummary.push("VirusTotal: no existing report");
    } else if (vt && !vt.error) {
      apiSummary.push("VirusTotal: no malicious detections");
    } else if (vt?.error) {
      apiSummary.push(vt.error);
    }
  }

  if (!reasons.length) reasons.push("No strong phishing indicators were found.");
  if (status === SAFE && finalScore < 2) reasons.push("No dataset or API checks flagged this URL.");

  return {
    url,
    status,
    score: finalScore,
    reasons,
    alternatives: getAlternatives(url),
    apiSummary
  };
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "analyzeCurrentSite") {
    chrome.storage.local.get(["currentSiteUrl"]).then(async ({ currentSiteUrl }) => {
      const result = await analyzeUrl(currentSiteUrl || "");
      sendResponse(result);
    });
    return true;
  }

  if (message?.type === "refreshCurrentTab") {
    chrome.tabs.query({ active: true, lastFocusedWindow: true }).then(async (tabs) => {
      const tab = tabs && tabs[0];
      await saveCurrentTab(tab);
      const result = await analyzeUrl(tab?.url || "");
      sendResponse(result);
    });
    return true;
  }
});
