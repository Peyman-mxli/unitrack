/* Shared live entry/exit event timeline for student, teacher and staff.
 * Polling is read-only. Only authorized operator QR submissions write visits.
 * Do not rotate or regenerate the QR displayed by the current page.
 */
(() => {
  "use strict";
  const start = () => {
    const history = document.querySelector("[data-live-campus-history]");
    if (!history || !window.fetch) return;

    const spanish = document.documentElement.lang.toLowerCase().startsWith("es");
    const insideLabel = spanish ? "Dentro del campus" : "Inside campus";
    const outsideLabel = spanish ? "Fuera del campus" : "Outside campus";
    const entryLabel = spanish ? "Entrada" : "Check-in";
    const exitLabel = spanish ? "Salida" : "Check-out";
    const selectedDate = new URLSearchParams(window.location.search).get("date");
    const endpoint = new URL(history.dataset.liveUrl || "/api/access-control/live", window.location.origin);
    if (endpoint.origin !== window.location.origin) return;
    if (selectedDate) endpoint.searchParams.set("date", selectedDate);
    const sync = history.querySelector("[data-access-sync]");
    const roles = spanish
      ? { estudiante: "Estudiante", docente: "Docente", personal: "Trabajador", administrativo: "Administrador", visitante: "Visitante" }
      : { estudiante: "Student", docente: "Teacher", personal: "Worker", administrativo: "Administrator", visitante: "Visitor" };
    const sources = spanish
      ? { visitor: "Pase de visitante", self_report: "Autoregistro no verificado", self_service: "Autoregistro local", manual: "Código", qr: "QR" }
      : { visitor: "Visitor pass", self_report: "Unverified self-report", self_service: "Local self-report", manual: "Manual code", qr: "QR" };
    const tbody = history.querySelector("[data-access-event-rows]");
    const tableWrap = history.querySelector("[data-access-table-wrap]");
    const empty = history.querySelector("[data-access-empty]");
    const summaryValues = [...document.querySelectorAll(".summary-card .summary-mini-value")];
    let lastSnapshot = "";
    let pending = false;

    const setStatus = (inside) => {
      for (const badge of [
        document.querySelector(".summary-status-wrap .status-badge"),
        document.querySelector("[data-live-campus-status] .status-badge")
      ]) {
        if (!badge) continue;
        badge.classList.toggle("status-green", inside);
        badge.classList.toggle("status-red", !inside);
        badge.textContent = inside ? insideLabel : outsideLabel;
      }
    };

    const appendCell = (row, value) => {
      const cell = document.createElement("td");
      cell.textContent = value == null || value === "" ? "--" : String(value);
      row.appendChild(cell);
      return cell;
    };
    const appendTag = (row, value, isIn) => {
      const cell = document.createElement("td");
      const tag = document.createElement("span");
      tag.className = `access-events-tag ${isIn ? "in" : "out"}`;
      tag.textContent = value;
      cell.appendChild(tag);
      row.appendChild(cell);
    };

    const update = (payload) => {
      const status = payload.status;
      if (!status || !["checked_in", "checked_out"].includes(status.status) ||
          !Array.isArray(payload.events) || !payload.event_counts) throw new Error("Invalid snapshot");
      const pairs = Array.isArray(payload.records) ? payload.records : [];
      const latest = pairs[0] || {};
      setStatus(status.status === "checked_in");
      const report = payload.self_report_status;
      const reportBadge = document.querySelector("[data-self-report-status]");
      if (report && reportBadge) {
        const inside = report.status === "checked_in";
        reportBadge.classList.toggle("status-green", inside);
        reportBadge.classList.toggle("status-red", !inside);
        reportBadge.textContent = inside ? (spanish ? "Dentro (autoregistro)" : "Inside (self-reported)")
          : report.has_records ? (spanish ? "Fuera (autoregistro)" : "Outside (self-reported)")
          : (spanish ? "Sin autoregistros" : "No self-reports");
        for (const [key, value] of Object.entries({date:report.date, in:report.last_check_in,
          out:report.last_check_out, hours:report.hours_today})) {
          const node = document.querySelector(`[data-self-report-${key}]`);
          if (node) node.textContent = value || "--";
        }
      }

      [latest.date, latest.check_in, latest.check_out, latest.hours].forEach((value, index) => {
        if (summaryValues[index]) summaryValues[index].textContent = value || "--";
      });
      for (const [key, value] of Object.entries({
        "last-in": status.last_check_in,
        "last-out": status.last_check_out,
        "hours": status.hours_today
      })) {
        const node = document.querySelector(`[data-live-${key}]`);
        if (node) node.textContent = value || "--";
      }

      // The server applies the same date filter on every refresh.

      const events = Array.isArray(payload.events) ? payload.events : [];
      const counts = payload.event_counts || {};
      const countIn = history.querySelector("[data-access-count-in]");
      const countOut = history.querySelector("[data-access-count-out]");
      const countTotal = history.querySelector("[data-access-count-total]");
      const countPill = history.querySelector("[data-access-total-label]");
      const inCount = Number(counts.check_ins) || 0;
      const outCount = Number(counts.check_outs) || 0;
      const total = Number(counts.total) || (inCount + outCount);

      if (countIn) countIn.textContent = String(inCount);
      if (countOut) countOut.textContent = String(outCount);
      if (countTotal) countTotal.textContent = String(total);
      if (countPill) countPill.textContent = spanish
        ? `${total} movimiento${total === 1 ? "" : "s"}`
        : `${total} event${total === 1 ? "" : "s"}`;

      if (tableWrap) tableWrap.hidden = events.length === 0;
      if (empty) empty.hidden = events.length > 0;
      if (!tbody) return;

      const snapshot = JSON.stringify(events.map(event => [
        event.access_log_id, event.action, event.date, event.time, event.duration,
        event.name, event.role, event.user_id_code, event.access_method, event.status,
        event.user_check_ins, event.user_check_outs
      ]));
      if (lastSnapshot === snapshot) return;
      lastSnapshot = snapshot;
      const fragment = document.createDocumentFragment();
      events.forEach((event, index) => {
        const row = document.createElement("tr");
        appendCell(row, index + 1);
        appendCell(row, event.name || payload.name || payload.username);
        appendCell(row, roles[event.role] || event.role);
        appendCell(row, event.user_id_code || payload.user_id_code || payload.username);
        appendCell(row, event.date);
        appendCell(row, event.time);
        appendTag(row, event.action === "check_in" ? entryLabel : exitLabel, event.action === "check_in");
        appendCell(row, sources[event.access_method] || event.access_method);
        appendCell(row, event.duration);
        const isIn = event.status === "checked_in";
        const eventStatus = event.access_method === "self_report"
          ? (isIn ? (spanish ? "Dentro (autoregistro)" : "Inside (self-reported)")
            : (spanish ? "Fuera (autoregistro)" : "Outside (self-reported)"))
          : (isIn ? insideLabel : outsideLabel);
        appendTag(row, eventStatus, isIn);
        appendCell(row, `${event.user_check_ins} / ${event.user_check_outs}`);
        fragment.appendChild(row);
      });
      tbody.replaceChildren(fragment);
    };

    const poll = async () => {
      if (pending || document.hidden) return;
      pending = true;
      try {
        const response = await fetch(endpoint.href, {
          credentials: "same-origin", cache: "no-store", redirect: "error"
        });
        if (!response.ok || !(response.headers.get("content-type") || "").includes("application/json")) {
          throw new Error("Unavailable");
        }
        update(await response.json());
        if (sync) sync.textContent = spanish ? "Historial actualizado automáticamente" : "History updated automatically";
      } catch (_) {
        // Keep the last successful snapshot and explicitly indicate it may be stale.
        if (sync) sync.textContent = spanish ? "No se pudo actualizar. Se muestran los últimos datos disponibles." : "Unable to refresh. Showing last available data.";
      } finally {
        pending = false;
      }
    };
    poll();
    window.setInterval(poll, 5000);
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) poll();
    });
  };
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start, { once: true });
  } else {
    start();
  }
})();
