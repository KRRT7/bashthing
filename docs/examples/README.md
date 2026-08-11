# Examples

These scripts are intentionally inefficient workloads for trying `bashthing optimize`.

| Script | Optimization signals |
| --- | --- |
| `repeated_external_commands.sh` | Repeated `grep`, `sed`, and command substitutions |
| `repeated_subshells.sh` | Repeated normalization and timestamp subprocesses |
| `slow_function.sh` | A deliberately slow function called serially |
| `config_report.sh` | Repeated configuration scans across nested functions |
| `log_dashboard.sh` | Repeated scans and sorting of the same log file |
| `nested_pipeline.sh` | Nested functions, pipelines, and repeated timestamps |
| `serial_workers.sh` | Serial slow work and repeated transformations |
| `csv_aggregator.sh` | Repeated aggregation of unchanged CSV data |
| `filesystem_inventory.sh` | Repeated filesystem scans, sorting, and counting |
| `cache_refresh.sh` | Serial cache refreshes with repeated parsing and waits |

Run any example with:

```bash
bashthing optimize docs/examples/config_report.sh -n 1
```
