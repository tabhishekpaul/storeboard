// Storeboard client glue. Loaded before Alpine (CSP build), so components
// register on alpine:init. No inline scripts anywhere: the CSP forbids them.
"use strict";

document.addEventListener("alpine:init", () => {
  // Account dropdown in the top bar.
  Alpine.data("menu", () => ({
    open: false,
    toggle() { this.open = !this.open; },
    close() { this.open = false; },
  }));

  // Dismissable flash message.
  Alpine.data("dismissable", () => ({
    open: true,
    close() { this.open = false; },
  }));

  // uPlot line chart fed by data-series='{"x":[unix…],"y":[n…]}'.
  Alpine.data("lineChart", () => ({
    chart: null,
    ro: null,
    init() {
      const el = this.$el;
      let data;
      try { data = JSON.parse(el.dataset.series); } catch { return; }
      if (!window.uPlot || !data?.x?.length) return;
      this.chart = new uPlot(chartOptions(el), [data.x, data.y], el);
      this.ro = new ResizeObserver(() => {
        this.chart?.setSize({ width: el.clientWidth, height: el.clientHeight });
      });
      this.ro.observe(el);
    },
    destroy() {
      this.ro?.disconnect();
      this.chart?.destroy();
    },
  }));
});

const dateFmt = new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", timeZone: "UTC" });

function chartOptions(el) {
  const axis = {
    stroke: "#8e8e98",
    font: "12px Poppins, system-ui, sans-serif",
    ticks: { show: false },
  };
  return {
    width: el.clientWidth,
    height: el.clientHeight || 300,
    legend: { show: false },
    padding: [24, 12, 0, 0],
    cursor: {
      y: false,
      drag: { x: false, y: false },
      points: { size: 12, width: 3, fill: "#fff", stroke: "#8b5cff" },
    },
    scales: {
      x: { time: true },
      y: { range: (_u, _min, max) => [0, Math.max(4, Math.ceil(max * 1.25))] },
    },
    axes: [
      { ...axis, grid: { show: false }, values: (_u, vals) => vals.map((v) => dateFmt.format(v * 1000)) },
      { ...axis, size: 40, grid: { stroke: "rgba(255,255,255,0.06)", width: 1, dash: [3, 5] } },
    ],
    series: [
      {},
      {
        label: "Events",
        stroke: "#c9b6ff",
        width: 2.5,
        paths: uPlot.paths.spline(),
        points: { show: false },
        fill: (u) => {
          const { top, height } = u.bbox;
          const g = u.ctx.createLinearGradient(0, top, 0, top + height);
          g.addColorStop(0, "rgba(139,92,255,0.45)");
          g.addColorStop(1, "rgba(139,92,255,0)");
          return g;
        },
      },
    ],
    plugins: [tooltipPlugin()],
  };
}

// White pill above the hovered point, e.g. "12 events · Dec 2".
function tooltipPlugin() {
  let tip;
  return {
    hooks: {
      init(u) {
        tip = document.createElement("div");
        tip.className = "chart-tip";
        tip.hidden = true;
        u.over.appendChild(tip);
      },
      setCursor(u) {
        const i = u.cursor.idx;
        if (i == null) { tip.hidden = true; return; }
        const x = u.data[0][i];
        const y = u.data[1][i];
        tip.textContent = `${y} event${y === 1 ? "" : "s"} · ${dateFmt.format(x * 1000)}`;
        tip.style.left = `${u.valToPos(x, "x")}px`;
        tip.style.top = `${u.valToPos(y, "y")}px`;
        tip.hidden = false;
      },
    },
  };
}

// Proportional segments (e.g. the day-part bar): data-pct → flex-grow.
// Done in JS because the CSP forbids inline style attributes.
function applyPct(root) {
  root.querySelectorAll?.("[data-pct]").forEach((el) => {
    const n = Number(el.dataset.pct) || 0;
    el.style.flexGrow = String(n);
    el.hidden = n === 0;
  });
}
document.addEventListener("DOMContentLoaded", () => applyPct(document));
document.addEventListener("htmx:load", (e) => applyPct(e.detail.elt));
