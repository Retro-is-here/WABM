<div align="center">

<img src="Assets/wabm.png" alt="WinAPI Behavior Mapper" width="100%">

<br>

![IDA Pro](https://img.shields.io/badge/IDA%20Pro-9.x-1f6feb?style=flat-square)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-444?style=flat-square)
![Native](https://img.shields.io/badge/native-v1.8.3-c0392b?style=flat-square)
![Python](https://img.shields.io/badge/python-v1.7.0-3776ab?style=flat-square)

**Open a binary in IDA, press `Ctrl-Shift-W`, see what it actually does.**

[Screenshots](#screenshots) · [Install](#install) · [Usage](#usage) · [Report](#the-report) · [Limits](#limits)

</div>

<br>

WABM reads the Windows API usage of whatever you have loaded in IDA and sorts it by behavior. Instead of scrolling a 600-line import table and guessing, you get one HTML report that shows which functions touch processes, memory, the registry, the network and so on, which combinations of calls look like known techniques (injection, hollowing, keylogging, persistence), and a rough risk score out of 100.

I made it for the first ten minutes with an unknown sample, when the only question is "where do I start reading?"

It comes in two editions. The native C++ plugin (v1.8.3) is the one I'd use: it is faster and has the full feature set. The Python script (v1.7.0) needs no compiler, which is handy if you just want to try it.

<br>

## Screenshots

<p align="center">
  <img src="Assets/wabm-orbit-map.png" alt="Quick Orbit graph" width="100%">
  <br>
  <sub>Quick Orbit. APIs on the left, the functions that call them to the right, colored by category.</sub>
</p>

<p align="center">
  <img src="Assets/wabm-interface.png" alt="WABM running inside IDA Pro" width="100%">
  <br>
  <sub>Inside IDA after a run: counts, detected patterns, risk score and where the reports went.</sub>
</p>

<br>

## What you get

Every import is put into one of 17 categories (process, thread, memory, registry, networking, files, crypto, anti-analysis, services, COM and so on) with a risk level from low to critical. Native `Nt*`, `Zw*`, `Ldr*` and `Rtl*` calls are covered, A/W variants are merged, and imports that only exist by ordinal are picked up too.

For each API you can see which functions call it and how many times. If the binary resolves functions at runtime with `GetProcAddress` or `LdrGetProcedureAddress`, that gets flagged on its own, since it is usually done to hide something.

On top of that sit about 30 behavior patterns that look at combinations of calls rather than single ones. Each hit lists the functions and APIs involved and what I would check next.

<details>
<summary>Full list of patterns</summary>

<br>

Process hollowing, classic DLL injection, APC injection, thread hijacking, cross-process memory writes, process memory scraping, self-modifying code, keylogging, keyboard polling, anti-debugging (single and layered), system discovery, registry persistence, service manipulation, driver loading, raw socket C2, HTTP fetching, download and drop, DNS resolution, screen capture, clipboard monitoring, token and privilege manipulation, cryptography, anti-forensics on files, self-deletion, process and file enumeration, runtime API resolution, single-instance mutex, process creation.

</details>

The score maps to one of five labels, from *Unremarkable* up to *Malicious behavior profile*. Please treat it as a hint. Installers and security tools score high for perfectly good reasons.

<br>

## Install

### Native plugin

You need 64-bit IDA Pro 9.x on Windows (built against 9.4), Visual Studio 2022 with the C++ tools, and the IDA SDK.

```bat
git clone https://github.com/HexRaysSA/ida-sdk C:\idasdk94
set IDA_SDK=C:\idasdk94
```

Open the **x64 Native Tools Command Prompt for VS 2022**, `cd` into the `native` folder and run:

```bat
build_windows.bat
```

The script finds the SDK, builds `winapi_behavior_mapper.dll` and copies it to `%APPDATA%\Hex-Rays\IDA Pro\plugins`. If the copy fails, drop the DLL into your plugins folder yourself and restart IDA.

### Python script

Copy `winapi_behavior_mapper.py` into IDA's `plugins` folder, or run it from *File > Script file*. It uses the same hotkey.

Want to see what a report looks like before installing anything?

```
python winapi_behavior_mapper.py --demo sample_report.html
```

<br>

## Usage

Load a binary and wait for auto-analysis to finish. Press `Ctrl-Shift-W` (or *Edit > Plugins > WinAPI Behavior Mapper*), choose where to save the report, and it opens in your browser when it's done. A summary also goes to IDA's output window.

The native edition lets you pick the file name and uses it for every output. The Python edition always writes `WinAPI_Behavior_Report.*` next to the database, which is what you see in the screenshot above.

<br>

## The report

One self-contained HTML file, so you can open it offline or send it to a colleague. Tabs: Overview, Orbit, Chains, Functions, Imports, About.

The Orbit graph is capped at 40 nodes (up to 22 APIs and 18 functions) on purpose. Big binaries would otherwise turn it into a hairball. Nothing is lost: the Functions and Imports tabs list everything, and the graph search can pull any item in with its neighbors.

Shortcuts: `1`-`6` switch tabs, `/` searches the graph, `F` fits it to the window, `C` toggles chains, `P` saves a PNG, `T` changes the theme, `Esc` clears the selection.

The native edition also writes these next to the HTML:

```
report.json            everything, machine-readable
report.csv             API summary
report.imports.csv     full import inventory
report.functions.csv   full function inventory
report.md              short summary
report.dot             call graph for Graphviz
```

<br>

## Limits

This is static analysis. A pattern hit means the APIs are there and connected, not that the code runs or that the file is malicious. Packed samples will mostly show the packer's imports, so unpack first and run it again. Runtime-resolved APIs are flagged but not recovered, you still have to read what gets passed to `GetProcAddress`. And the native build is Windows and 64-bit IDA only.

<br>

## Source layout

```
Assets/                      logo and screenshots
winapi_behavior_mapper.py    Python edition
native/
  build_windows.bat          MSVC build script
  src/wabm_ida.cpp           plugin glue, collects imports and call sites
  src/wabm_core.cpp          scoring, chains, graph, report writers
  src/wabm_tables.cpp        API table and pattern definitions
```

To reclassify an API or add a pattern, edit `wabm_tables.cpp` (`build_patterns()` for chains).

<br>

<div align="center">

Made by **Retro** · [GitHub](https://github.com/Retro-is-here) · Telegram [@AreYou_Lost](https://t.me/AreYou_Lost)

</div>
