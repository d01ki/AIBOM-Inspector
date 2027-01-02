# Scan performance

840 files, 1.2 MB, 512 components, 0 file(s) not analyzed. Python 3.12.3, Linux x86_64, 4 CPUs; median of 5 processes.

| Run | Seconds | Range | Peak memory (MB) | Files reused | Same result as a full scan |
|---|---:|---:|---:|---:|---|
| without a cache | 2.71 | 2.61-2.83 | 129 | 0/840 | - |
| empty cache | 2.86 | 2.81-3.00 | 136 | 0/840 | yes |
| nothing changed | 0.75 | 0.75-0.98 | 61 | 840/840 | yes |
| one file changed, imported by none | 0.77 | 0.77-0.84 | 61 | 839/840 | yes |
| one file changed, in a group of 4 | 0.79 | 0.77-0.96 | 61 | 836/840 | yes |

Size of the cache after all runs: 2.8 MB.
