<p align="center">

&#x20; <img src="Assets/wabm.png" alt="WinAPI Behavior Mapper (WABM) - IDA Pro plugin" width="100%">

</p>



\# WABM - WinAPI Behavior Mapper



An IDA Pro plugin that reads a binary's Windows API usage and tells you what the program \*does\*, not just what it imports.



Open a database, press `Ctrl-Shift-W`, and a few seconds later you get an interactive HTML report: every API grouped by behavior, the functions that call them, known malicious patterns (injection, hollowing, keylogging, persistence...), and a risk score from 0 to 100. It is meant for the first pass of triage, when you have an unknown sample and want to know where to start reading.



It comes in two flavors:



| Edition | Version | File | Notes |

|---|---|---|---|

| Native C++ | 1.8.3 | `native/` | Full-featured, faster, built against the IDA SDK |

| Python | 1.7.0 | `winapi\_behavior\_mapper.py` | Drop-in script, no compiler needed |



<p align="center">

&#x20; <img src="Assets/wabm-orbit-map.png" alt="Quick Orbit graph: 40 nodes, 111 links" width="100%">

&#x20; <br>

&#x20; <sub>Quick Orbit view from a real report: APIs on the left, the functions that use them on the right, colored by behavior category.</sub>

</p>



\## What it does



\- \*\*Classifies APIs by behavior.\*\* Each import is mapped to one of 17 categories (Process, Thread, Memory, Registry, Networking, File, Synchronization, Security \& Tokens, Cryptography, GUI \& Input, Anti-Analysis, Dynamic Loading, Information Discovery, Services, COM/OLE, Dynamically Resolved, Other) with a sub-type and a risk level (`LOW` to `CRITICAL`). Native `Nt\*`/`Zw\*`/`Ldr\*`/`Rtl\*` calls are covered as well as the usual Win32 ones, and A/W variants are folded together.

\- \*\*Finds the callers.\*\* For every tracked API you can see which functions use it and how many call sites there are. Imports that are only available by ordinal are handled too.

\- \*\*Spots runtime API resolution.\*\* `GetProcAddress` / `LdrGetProcedureAddress` together with `LoadLibrary\*` / `LdrLoadDll` are flagged, since that is the usual way to hide what a binary really calls.

\- \*\*Detects behavior chains.\*\* About 30 patterns are matched on combinations of APIs rather than single calls. A few examples:

&#x20; - Process hollowing, classic DLL injection, APC injection, thread hijacking, cross-process memory writes

&#x20; - Keylogging, clipboard monitoring, screen capture

&#x20; - Registry persistence, service manipulation, driver loading

&#x20; - Raw-socket C2, HTTP fetching, download-and-drop

&#x20; - Layered anti-debugging, self-deletion, anti-forensics on files

&#x20; - Token/privilege manipulation, crypto usage, system recon



&#x20; Each hit comes with a short description, the functions and APIs involved, and a hint on what to check next.

\- \*\*Scores the binary.\*\* A 0-100 score maps to one of five verdicts: \*Unremarkable\*, \*Mild indicators\*, \*Suspicious\*, \*Highly suspicious\*, \*Malicious behavior profile\*. Treat it as a triage hint, not a detection verdict.



\## The report



The HTML report is a single self-contained file. You can open it offline and send it to someone as-is.



Tabs: \*\*Overview\*\*, \*\*Orbit\*\*, \*\*Chains\*\*, \*\*Functions\*\*, \*\*Imports\*\*, \*\*About\*\*.



\*\*Quick Orbit\*\* is the graph view (the screenshot at the top). Big binaries can have thousands of functions, so the graph is deliberately capped at 40 nodes (up to 22 priority APIs and 18 functions) to stay readable and open fast. Nothing is dropped, though: the Functions and Imports tabs hold the complete inventories, and the graph search can pull up any item together with its local context.



Keyboard shortcuts inside the report:



| Key | Action |

|---|---|

| `1` - `6` | Switch tabs |

| `/` | Search in the graph |

| `F` | Fit graph to view |

| `C` | Toggle chain overlay |

| `P` | Export graph as PNG |

| `T` | Switch theme |

| `Esc` | Clear selection |



Besides the HTML file, the native edition writes these next to it (same base name):



```

report.html            interactive report

report.json            everything, machine-readable

report.csv             API summary

report.imports.csv     full import inventory

report.functions.csv   full function inventory

report.md              short markdown summary

report.dot             call graph for Graphviz

```



\## Installation



\### Native plugin (recommended)



Requirements: Windows, 64-bit IDA Pro 9.x (built and tested against 9.4), Visual Studio 2022 with the C++ toolchain, and the IDA SDK.



```bat

git clone https://github.com/HexRaysSA/ida-sdk C:\\idasdk94

set IDA\_SDK=C:\\idasdk94

```



Open \*\*x64 Native Tools Command Prompt for VS 2022\*\*, go to the `native` folder and run:



```bat

build\_windows.bat

```



The script looks for the SDK via `IDA\_SDK` (falling back to a few common paths), builds `winapi\_behavior\_mapper.dll`, and copies it to `%APPDATA%\\Hex-Rays\\IDA Pro\\plugins`. If the copy fails, put the DLL in your IDA `plugins` folder by hand and restart IDA.



\### Python version



Copy `winapi\_behavior\_mapper.py` into IDA's `plugins` folder, or run it through \*File > Script file...\*. It registers itself as a plugin with the same `Ctrl-Shift-W` hotkey.



You can also try the report without IDA at all:



```

python winapi\_behavior\_mapper.py --demo sample\_report.html

```



This generates a sample report from built-in demo data, so you can see what the output looks like before installing anything.



\## Usage



1\. Load a binary in IDA and let auto-analysis finish (the plugin waits for it anyway).

2\. Press `Ctrl-Shift-W`, or go to \*Edit > Plugins > WinAPI Behavior Mapper\*.

3\. Pick where to save the HTML report. The other formats go in the same folder.

4\. The report opens in your browser when it is done. A summary is also printed to IDA's output window.



<p align="center">

&#x20; <img src="Assets/wabm-interface.png" alt="WABM inside IDA Pro: summary dialog and output window" width="100%">

&#x20; <br>

&#x20; <sub>Running on a real executable: the summary dialog shows function and import counts, detected patterns, the risk score, and where each report was saved.</sub>

</p>



The Python edition writes its files with fixed names (`WinAPI\_Behavior\_Report.html`, `.json`, `.csv`, `\_Summary.md`, and `WinAPI\_Call\_Graph.dot`) next to the database, as in the screenshot above. The native edition lets you pick the name and uses it for every file.



\## Project layout



```

Assets/                      logo and screenshots used in this README

winapi\_behavior\_mapper.py    Python edition

native/

&#x20; build\_windows.bat          build script (MSVC)

&#x20; Usage.txt                  short build notes

&#x20; src/

&#x20;   wabm\_ida.cpp             IDA plugin glue: collects imports, functions, call sites

&#x20;   wabm\_core.cpp/.h         scoring, chain detection, graph, report writers

&#x20;   wabm\_tables.cpp/.h       API classification table and pattern definitions

```



Adding or re-classifying an API means editing the table in `wabm\_tables.cpp` (or the matching dictionaries in the Python file). New behavior chains go in the same place, in `build\_patterns()`.



\## Limitations



\- It is static analysis. A pattern match means the APIs are present and connected, not that the code path is reachable or that the sample is malicious. Plenty of legitimate software installs services, enumerates processes or uses crypto.

\- Heavily packed or obfuscated samples will mostly show the unpacker's imports until you unpack them. Run it again on the unpacked dump.

\- Dynamically resolved APIs are flagged, but the real targets are not recovered. You still need to look at the strings passed to `GetProcAddress`.

\- The native edition targets 64-bit IDA on Windows only.



\## Contributing



Issues and pull requests are welcome, especially for missing API classifications, false positives in the chain detection, and new patterns.



\## Author



Retro - \[github.com/Retro-is-here](https://github.com/Retro-is-here) - Telegram: \[@AreYou\_Lost](https://t.me/AreYou\_Lost)



