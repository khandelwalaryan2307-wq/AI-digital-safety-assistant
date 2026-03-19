document.addEventListener("DOMContentLoaded", () => {
  const gsbKey = document.getElementById("gsbKey");
  const vtKey = document.getElementById("vtKey");
  const enableGsb = document.getElementById("enableGsb");
  const enableVt = document.getElementById("enableVt");
  const saveBtn = document.getElementById("saveBtn");
  const notice = document.getElementById("notice");

  async function loadSettings() {
    try {
      const data = await chrome.storage.local.get([
        "googleSafeBrowsingApiKey",
        "virusTotalApiKey",
        "enableGoogleSafeBrowsing",
        "enableVirusTotal"
      ]);

      gsbKey.value = data.googleSafeBrowsingApiKey || "";
      vtKey.value = data.virusTotalApiKey || "";
      enableGsb.checked = !!data.enableGoogleSafeBrowsing;
      enableVt.checked = !!data.enableVirusTotal;

      notice.textContent = "Settings loaded.";
      notice.className = "notice";
    } catch (err) {
      notice.textContent = "Could not load settings.";
      notice.className = "notice error";
      console.error("Load settings error:", err);
    }
  }

  async function saveSettings() {
    notice.textContent = "Saving...";
    notice.className = "notice";

    try {
      await chrome.storage.local.set({
        googleSafeBrowsingApiKey: gsbKey.value.trim(),
        virusTotalApiKey: vtKey.value.trim(),
        enableGoogleSafeBrowsing: enableGsb.checked,
        enableVirusTotal: enableVt.checked
      });

      const verify = await chrome.storage.local.get([
        "googleSafeBrowsingApiKey",
        "virusTotalApiKey",
        "enableGoogleSafeBrowsing",
        "enableVirusTotal"
      ]);

      const ok =
        verify.googleSafeBrowsingApiKey === gsbKey.value.trim() &&
        verify.virusTotalApiKey === vtKey.value.trim() &&
        !!verify.enableGoogleSafeBrowsing === enableGsb.checked &&
        !!verify.enableVirusTotal === enableVt.checked;

      if (ok) {
        notice.textContent = "Settings saved successfully.";
        notice.className = "notice success";
      } else {
        notice.textContent = "Save completed, but verification failed.";
        notice.className = "notice error";
      }
    } catch (err) {
      notice.textContent = "Save failed. Open extension console for details.";
      notice.className = "notice error";
      console.error("Save settings error:", err);
    }
  }

  saveBtn.addEventListener("click", saveSettings);
  loadSettings();
});
