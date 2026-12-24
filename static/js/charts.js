// Draws the dashboard charts. The data comes from <script type="application/json"> tags (no inline code).
(function () {
  function data(id) { var el = document.getElementById(id); return el ? JSON.parse(el.textContent) : null; }
  if (typeof Chart === "undefined") { return; }
  Chart.defaults.color = "#9aa6bd";
  Chart.defaults.borderColor = "#26324a";
  var sev = data("chart-severity");
  if (sev && document.getElementById("severityChart")) {
    new Chart(document.getElementById("severityChart"), {
      type: "doughnut",
      data: { labels: sev.labels, datasets: [{ data: sev.values, borderColor: "#0f1623", borderWidth: 2,
        backgroundColor: ["#b3261e", "#e5484d", "#f5a623", "#3e8ede", "#8a94a6"] }] },
      options: { maintainAspectRatio: false, plugins: { legend: { position: "bottom" } } }
    });
  }
  var rules = data("chart-rules");
  if (rules && document.getElementById("rulesChart")) {
    new Chart(document.getElementById("rulesChart"), {
      type: "bar",
      data: { labels: rules.labels, datasets: [{ data: rules.values, backgroundColor: "#3e8ede", borderRadius: 3 }] },
      options: { maintainAspectRatio: false, plugins: { legend: { display: false } },
                 scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } }
    });
  }
})();
