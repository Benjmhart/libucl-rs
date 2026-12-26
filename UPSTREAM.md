# Upstream source

- Project: [vstakhov/libucl](https://github.com/vstakhov/libucl)
- Release: 0.9.4
- Commit: `058286f4f85e2a66130e8bdaddf402d9c78d259c`
- License: BSD-2-Clause; identical copy retained at crate-root `LICENSE` and
  `upstream/COPYING`.

The `upstream/` directory is the unmodified upstream source with its top-level
directory removed. Copied from `upstream/` are `src/`, `include/`, `klib/`,
`uthash/`, `COPYING` and `tests/`. C sources are used only for the differential
oracle; they are not linked into the Rust library.
