// Draws the dashboard charts. The data comes from <script type="application/json"> tags (no inline code).
(function () {
  function data(id) { var el = document.getElementById(id); return el ? JSON.parse(el.textContent) : null; }
  if (typeof Chart === "undefined") { return; }
  function css(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }
  Chart.defaults.color = css("--muted");
  Chart.defaults.borderColor = css("--line");
  var sev = data("chart-severity");
  if (sev && document.getElementById("severityChart")) {
    new Chart(document.getElementById("severityChart"), {
      type: "doughnut",
      data: { labels: sev.labels, datasets: [{ data: sev.values, borderColor: css("--panel"), borderWidth: 2,
        backgroundColor: [css("--critical"), css("--high"), css("--medium"), css("--low"), css("--info")] }] },
      options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } }
    });
  }
  var rules = data("chart-rules");
  if (rules && document.getElementById("rulesChart")) {
    new Chart(document.getElementById("rulesChart"), {
      type: "bar",
      data: { labels: rules.labels, datasets: [{ data: rules.values, backgroundColor: css("--maroon"), borderRadius: 3 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
                 scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
    });
  }
})();
