
"use strict";

const $ = (id) => document.getElementById(id);
const reports = [];

function addReport(type, result) {
  const item = {
    type,
    result,
    date: new Date().toISOString()
  };

  reports.unshift(item);
  $("scanCount").textContent = String(reports.length).padStart(2, "0");
  renderReports();
}

function renderReports() {
  $("reportList").innerHTML = "";

  if (!reports.length) {
    $("reportList").textContent = "No reports yet.";
    return;
  }

  reports.forEach((report) => {
    const card = document.createElement("div");
    card.className = "result";
    card.textContent =
      report.type + "\n" +
      report.date + "\n" +
      report.result;

    $("reportList").appendChild(card);
  });
}

function openPage(page) {
  document.querySelectorAll(".page").forEach((item) => {
    item.classList.toggle("active", item.id === page);
  });

  document.querySelectorAll(".nav").forEach((item) => {
    item.classList.toggle("active", item.dataset.page === page);
  });

  const titles = {
    dashboard: "Dashboard",
    website: "Website Security Audit",
    hash: "Hash Analyzer",
    cve: "CVE Intelligence",
    lab: "Security Simulation Lab",
    reports: "Security Reports"
  };

  $("pageTitle").textContent = titles[page] || "Dashboard";
}

document.querySelectorAll(".nav").forEach((button) => {
  button.addEventListener("click", () => {
    openPage(button.dataset.page);
  });
});

document.querySelectorAll("[data-open]").forEach((card) => {
  card.addEventListener("click", () => {
    openPage(card.dataset.open);
  });
});

// URL structure analysis: no connection is made to the target.
$("urlScan").addEventListener("click", () => {
  const raw = $("urlInput").value.trim();

  try {
    const url = new URL(raw);

    if (!["http:", "https:"].includes(url.protocol)) {
      throw new Error("Only HTTP and HTTPS URLs are supported.");
    }

    const result = [
      "URL STRUCTURE ANALYSIS",
      "Hostname: " + url.hostname,
      "Protocol: " + url.protocol,
      "Port: " + (url.port || "Default"),
      "Path: " + url.pathname,
      "HTTPS: " + (url.protocol === "https:" ? "Enabled" : "Not enabled"),
      "Credentials in URL: " +
        (url.username || url.password ? "Present - review this URL" : "None"),
      "",
      "Note: This is local URL parsing, not a live security scan."
    ].join("\n");

    $("urlResult").textContent = result;
    addReport("URL Analysis", result);
  } catch (error) {
    $("urlResult").textContent = "Invalid URL: " + error.message;
  }
});

// SHA-256 using browser cryptography.
$("hashButton").addEventListener("click", async () => {
  const input = $("hashInput").value;

  if (!input) {
    $("hashResult").textContent = "Enter text first.";
    return;
  }

  try {
    const data = new TextEncoder().encode(input);
    const digest = await crypto.subtle.digest("SHA-256", data);

    const hash = Array.from(new Uint8Array(digest))
      .map((byte) => byte.toString(16).padStart(2, "0"))
      .join("");

    $("hashResult").textContent = hash;
    addReport("SHA-256", hash);
  } catch {
    $("hashResult").textContent =
      "Web Crypto unavailable. Use HTTPS or localhost.";
  }
});

// CVE search through the public NVD API.
// Browser access may be restricted by CORS or API rate limits.
$("cveButton").addEventListener("click", async () => {
  const id = $("cveInput").value.trim().toUpperCase();

  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) {
    $("cveResult").textContent = "Enter a valid CVE identifier.";
    return;
  }

  $("cveResult").textContent = "Searching public CVE database...";

  try {
    const response = await fetch(
      "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" +
      encodeURIComponent(id)
    );

    if (!response.ok) {
      throw new Error("Database returned HTTP " + response.status);
    }

    const data = await response.json();
    const item = data.vulnerabilities?.[0]?.cve;

    if (!item) {
      $("cveResult").textContent = "No matching CVE record found.";
      return;
    }

    const description =
      item.descriptions?.find((entry) => entry.lang === "en")?.value ||
      "No English description available.";

    const metrics = item.metrics || {};
    const cvss =
      metrics.cvssMetricV31?.[0]?.cvssData ||
      metrics.cvssMetricV30?.[0]?.cvssData ||
      metrics.cvssMetricV2?.[0]?.cvssData;

    const result = [
      "CVE: " + item.id,
      "Status: " + item.vulnStatus,
      "CVSS Score: " + (cvss?.baseScore ?? "Not available"),
      "Severity: " + (cvss?.baseSeverity ?? "Not available"),
      "",
      "Description:",
      description,
      "",
      "Reference: https://nvd.nist.gov/vuln/detail/" + item.id
    ].join("\n");

    $("cveResult").textContent = result;
    addReport("CVE Lookup", result);
  } catch (error) {
    $("cveResult").textContent =
      "Could not retrieve CVE data.\n" +
      error.message +
      "\nTry again later or use the NVD website.";
  }
});

// Safe, local training simulations.
const simulations = {
  password: {
    title: "Weak Password Policy",
    severity: "HIGH",
    finding: "The simulated policy allows short passwords.",
    recommendation: "Require long unique passwords and MFA."
  },
  headers: {
    title: "Missing Security Headers",
    severity: "MEDIUM",
    finding: "The simulated website is missing recommended headers.",
    recommendation: "Review CSP, HSTS, X-Content-Type-Options and frame protections."
  },
  permissions: {
    title: "Excessive User Permissions",
    severity: "HIGH",
    finding: "The simulated account has more privileges than necessary.",
    recommendation: "Apply least privilege and review access regularly."
  }
};

document.querySelectorAll("[data-test]").forEach((button) => {
  button.addEventListener("click", () => {
    const simulation = simulations[button.dataset.test];

    if (!simulation) return;

    const result = [
      "SIMULATION RESULT",
      "Scenario: " + simulation.title,
      "Severity: " + simulation.severity,
      "Finding: " + simulation.finding,
      "Recommendation: " + simulation.recommendation,
      "",
      "This is a training simulation, not a test of a real system."
    ].join("\n");

    $("labResult").textContent = result;
    addReport("Security Lab", result);
  });
});

// Export the local report history.
$("exportButton").addEventListener("click", () => {
  const content = JSON.stringify(reports, null, 2);
  const blob = new Blob([content], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "leonar-security-report.json";
  link.click();

  URL.revokeObjectURL(url);
});

renderReports();
