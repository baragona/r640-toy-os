# Benchmarks

Recorded performance measurements from the Dell R640. These are data files,
not benchmark code.

- r640_ipc.csv: peer IPC latency in CPU ticks (min, median, p99, max) per
  round, by vCPU placement (`single`, `local`, `cross`) and transfer method
  (`copy`, `register`, `shared-pause`, `shared-poll`).
