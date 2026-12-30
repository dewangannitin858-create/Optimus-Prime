"use strict";

(function () {
  function safeText(value) {
    if (value === null || value === undefined) {
      return "";
    }
    return String(value).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "");
  }

  function makeEl(tag, className, text) {
    const el = document.createElement(tag);
    if (className) {
      el.className = className;
    }
    if (text !== undefined) {
      el.textContent = safeText(text);
    }
    return el;
  }

  const dataNode = document.getElementById("optimus-report-data");
  if (!dataNode) {
    return;
  }

  let report;
  try {
    report = JSON.parse(dataNode.textContent || "{}");
  } catch (_err) {
    const root = document.getElementById("findings-root");
    if (root) {
      root.appendChild(makeEl("p", "sev-high", "Report payload could not be parsed."));
    }
    return;
  }

  const meta = document.getElementById("report-meta");
  const audit = report.container_audit || {};
  const sbom = report.sbom || {};
  const summary = audit.summary || {};

  if (meta) {
    const schema = safeText(sbom.schema_version || "unknown");
    const pyVer = safeText(sbom.python_version || "unknown");
    meta.textContent = "Offline read-only snapshot | Schema: " + schema + " | Python: " + pyVer;
  }

  const grid = document.getElementById("summary-grid");
  if (grid) {
    const metrics = [
      ["Status", audit.ok ? "OK" : "FINDINGS", audit.ok ? "status-ok" : "sev-high"],
      ["Files Scanned", Array.isArray(audit.scanned_files) ? audit.scanned_files.length : 0, ""],
      ["Critical", summary.critical || 0, summary.critical ? "sev-critical" : ""],
      ["High", summary.high || 0, summary.high ? "sev-high" : ""],
      ["Medium", summary.medium || 0, summary.medium ? "sev-medium" : ""],
      ["Low", summary.low || 0, ""],
    ];
    for (const [label, value, cls] of metrics) {
      const box = makeEl("div", "metric");
      box.appendChild(makeEl("span", "metric-label", label));
      box.appendChild(makeEl("span", "metric-value " + cls, value));
      grid.appendChild(box);
    }
  }

  const findingsRoot = document.getElementById("findings-root");
  if (findingsRoot) {
    const findings = Array.isArray(audit.findings) ? audit.findings : [];
    if (findings.length === 0) {
      findingsRoot.appendChild(makeEl("p", "status-ok", "No static findings reported."));
    } else {
      const table = makeEl("table");
      const thead = makeEl("thead");
      const headRow = makeEl("tr");
      for (const col of ["Rule", "Severity", "File", "Line", "Message", "Snippet"]) {
        headRow.appendChild(makeEl("th", "", col));
      }
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = makeEl("tbody");
      for (const item of findings) {
        const tr = makeEl("tr");
        const sev = safeText(item.severity || "low").toLowerCase();
        tr.appendChild(makeEl("td", "mono", item.rule_id));
        tr.appendChild(makeEl("td", "sev-" + sev, sev.toUpperCase()));
        tr.appendChild(makeEl("td", "mono", item.file));
        tr.appendChild(makeEl("td", "mono", item.line));
        tr.appendChild(makeEl("td", "", item.message));
        tr.appendChild(makeEl("td", "mono", item.snippet));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      findingsRoot.appendChild(table);
    }
  }

  const sbomRoot = document.getElementById("sbom-root");
  if (sbomRoot) {
    const files = sbom.critical_files && typeof sbom.critical_files === "object" ? sbom.critical_files : {};
    const keys = Object.keys(files).sort();
    const pkgCount = Array.isArray(sbom.packages) ? sbom.packages.length : 0;
    sbomRoot.appendChild(makeEl("p", "meta", "Installed packages recorded: " + pkgCount));
    if (keys.length === 0) {
      sbomRoot.appendChild(makeEl("p", "meta", "No critical files recorded."));
    } else {
      const table = makeEl("table");
      const thead = makeEl("thead");
      const headRow = makeEl("tr");
      headRow.appendChild(makeEl("th", "", "Critical File"));
      headRow.appendChild(makeEl("th", "", "SHA-256 Digest"));
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = makeEl("tbody");
      for (const relPath of keys) {
        const tr = makeEl("tr");
        tr.appendChild(makeEl("td", "mono", relPath));
        tr.appendChild(makeEl("td", "mono", files[relPath]));
        tbody.appendChild(tr);
      }
      table.appendChild(tbody);
      sbomRoot.appendChild(table);
    }
  }
})();
