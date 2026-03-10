// frontend/js/reports.js
fetch("/reports/auto_guardian_report.json")
  .then(res => res.json())
  .then(report => console.log(report));
