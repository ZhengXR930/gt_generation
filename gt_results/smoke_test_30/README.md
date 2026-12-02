# GT vulnerability smoke-test set

This manifest contains 30 canonical vulnerability GT packages: 10 C/C++, 10 Python, and 10 Java. Each entry points to its canonical directory under `gt_results/`.

A sample is included only when its checkpoint/assertion package is complete and the same PoC has a confirmed vulnerable/fixed differential. The C/C++ slot formerly occupied by GPAC is `c_secbench_cve_libjpeg-turbo.cve-2020-13790`, whose compact source package avoids the GPAC build footprint. The failed `py_CVE-2025-10157` package is quarantined under `gt_results_invalid_archive/` and is not part of this set.
