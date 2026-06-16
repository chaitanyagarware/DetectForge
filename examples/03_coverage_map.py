"""Generate an ATT&CK coverage report for a rules directory."""

from detectforge.cli.coverage import coverage_to_dict, run_coverage

report = run_coverage("./rules", "output/coverage.html")
print(coverage_to_dict(report))
