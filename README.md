<p align="center">
  <img src="assets/falcon.png" alt="Falcon PE Loader" width="280" />
</p>

<h1 align="center">Falcon</h1>

<p align="center">
  <strong>A lightweight, from-scratch Windows PE (Portable Executable) loader built to demystify how executables are mapped and run in memory.</strong>
</p>

---

## Overview

**Falcon** is a manual PE loader written in C that parses, maps, resolves, and executes Windows Portable Executable files directly in memory. By replicating the core responsibilities of the Windows OS loader step by step, Falcon serves as a clear, readable reference for developers and systems programmers looking to understand what happens between double-clicking an `.exe` and reaching its entry point.

> **Disclaimer:** This project is created strictly for **educational and research purposes** to study Windows internals and executable file formats. Do not use it for unauthorized or malicious activities.

---

## Features

- **XOR Encryption - Encrypts the some section's data to hide the actual code and data.
- **PE Header & Section Mapping** — Parses DOS/NT headers and maps individual sections into virtual memory according to their virtual addresses and alignments.
- **Base Relocations (`.reloc`)** — Patches hardcoded addresses when the image cannot be loaded at its preferred `ImageBase`.
- **Import Address Table (IAT) Resolution** — Dynamically loads required DLLs and resolves imported functions by name and ordinal.
- **Delay-Load Imports** — Handles delayed DLL dependencies so modules can be resolved on demand.
- **TLS (Thread Local Storage) Callbacks** — Discovers and executes TLS callback routines prior to invoking the main entry point (`AddressOfEntryPoint`).
- **x86 & x64 Support** — Supports both 32-bit (PE32) and 64-bit (PE32+) architectures.

---

## Loading Pipeline

Under the hood, Falcon walks through the standard Windows loader sequence:

1. **Read & Validate** — Reads the target PE file from disk and verifies the `MZ` and `PE` signatures. Also, decrypts the encrypted parts.
2. **Allocate & Map** — Reserves/commits virtual memory for `SizeOfImage`, copies the PE headers, and maps each section to its target RVA.
3. **Apply Relocations** — Walks the base relocation directory and adjusts addresses using the delta between the actual base and preferred `ImageBase`.
4. **Resolve Imports** — Walks the Import Directory and Delay-Load Import Directory, loading dependencies via `LoadLibrary` and populating thunks via `GetProcAddress`.
5. **Execute TLS & Entry Point** — Triggers any registered TLS callbacks with `DLL_PROCESS_ATTACH` before jumping to the executable's entry point.

---

## Building

Falcon uses a standard `Makefile` for compilation. For general usage, the release build is sufficient.

### Release Build (Recommended)
```bash
make release
