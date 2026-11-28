/dist contains an .exe file that is the intended run path of this project

CAPTURE ANALYZER Report

1. Summary:  

The Network Capture Analyzer is a tool for analyzing Wireshark packet captures (.pcap / .pcapng). A user submits a capture and the program parses it, stores the results, and lets the user explore them: protocol breakdowns, top talkers, individual packets, heuristic anomaly checks, and side-by-side comparison of two captures. Analyses are saved, so past work can be searched, revisited, tagged, exported, and compared.
The project began as a single command-line script and has grown into three layers: a Python core with a command-line menu, a FastAPI HTTP API, and a React + TypeScript + Tailwind web front end.

2. Architecture  

Layer
Files
Responsibility
Core + CLI
capture_analyzer.py
Parsing with PyShark, SQLite storage, analysis logic, text menu
API
server.py
FastAPI endpoints, upload handling, serves the built front end
Front end
frontend/ (Vite, React, TypeScript, Tailwind v4)
Browser UI that talks only to the API
Storage
analysis_history.db (SQLite)
Persistent analyses; uploaded captures kept in uploads/
Both the CLI and the API call the same core functions, so analyses created in one appear in the other. PyShark drives Wireshark's tshark, which must be installed separately.

3. Features  

Persistence and history
• Every analysis is saved to SQLite with its packets, so nothing is lost between runs.
• Each file is hashed (SHA-256). Re-submitting a known capture opens the saved analysis instead of re-parsing, with an option to re-analyze.
• Packets are inserted in batches of 1,000, so large captures don't exhaust memory. If parsing fails partway, the partial analysis is rolled back.
• Older databases are upgraded automatically on startup (schema migrations for ports and notes).
Analysis
• Protocol breakdown (packets and bytes per protocol).
• Top talkers (busiest hosts by bytes sent plus received) and top conversations (host pairs, both directions combined).
• Specific packet analysis: filter stored packets by protocol, IP, port, transport, and length. Opening a packet re-reads it from the original file and shows every layer and field. The stored timestamp and length are checked against the file first, so the wrong packet is never shown.
• Heuristic anomaly checks, listed below.
Comparison, organization, export
• Compare two analyses: packet and byte changes, per-protocol deltas (marking new and disappeared protocols), the biggest per-host traffic changes, and hosts present in only one capture.
• Tags, a per-analysis note, and search across file names, tags, and notes.
• Export an analysis as CSV (packets) or JSON (metadata, protocol summary, findings, packets, tags).
Anomaly checks
These are simple heuristics with thresholds defined as constants at the top of capture_analyzer.py:
Check
Default rule
Port scan
One source contacts 20 or more distinct ports on one host
Host sweep
One source contacts the same port on 20 or more hosts
Chatty host
A source sends at least 50% of all packets, with at least 100 packets
Traffic burst
A second with packets/sec above the mean plus 3 standard deviations and above 50 (needs at least 10 seconds of data)
Findings are leads for a human to investigate, not verdicts. Scan checks depend on TCP/UDP port data, which only exists for analyses made after ports were added; older analyses must be re-analyzed to enable them.

4. Data model  

• captures: id, file name and path, SHA-256, analyzed-at timestamp, total packets, total bytes, optional note.
• packets: capture id, packet number, timestamp, protocol, source, destination, length, transport (TCP/UDP), source port, destination port. Deleting a capture cascades to its packets and tags.
• tags: capture id and tag (unique per capture, normalized to lowercase).

5. API  

Endpoint
Purpose
GET /api/captures
List analyses, optional search query
POST /api/captures
Upload and analyze a capture (force re-analyzes a duplicate)
GET /api/captures/{id}
Overview: protocols, top talkers, conversations, tags
DELETE /api/captures/{id}
Delete an analysis and its stored upload
GET /api/captures/{id}/findings
Anomaly findings
GET /api/captures/{id}/packets
Filtered, paginated packet list
GET /api/captures/{id}/packets/{n}
Full layer and field detail for one packet
GET /api/compare?a=&b=
Comparison of two analyses
A CSV/JSON export endpoint was drafted separately and is not yet part of the delivered server.py.

6. Front end  

A Vite project using React 18, TypeScript, and Tailwind v4. App.tsx holds the sidebar (upload, search, history) and tab switching. Each tab is its own component: Overview, Findings, Packets (filters, pagination, packet detail panel), and Compare. types.ts mirrors the API responses and api.ts wraps every endpoint with those types. In development, Vite proxies /api calls to the Python server; in production the built app is served by FastAPI. Dark mode follows the system setting.

7. Running the project  

• Requirements: Python 3.10+, Node 18+, Wireshark (for tshark).
• Development: run python server.py and, in a second terminal, npm run dev inside frontend/, then open localhost:5173.
• Single server: npm run build in frontend/, then python server.py and open 127.0.0.1:8000.
• CLI only: python capture_analyzer.py.
Packaging as a single Windows executable is possible with PyInstaller. It needs the database and uploads moved to a persistent folder, and tshark cannot be bundled practically, so Wireshark must still be installed.

8. Testing status  

The database layer, migrations, ingest, filtering, packet detail logic, comparison, tags, and search were tested with a stubbed PyShark and fake packets. The FastAPI server and the React front end were written but not executed in the authoring environment, and nothing has been verified against real tshark output. These should be treated as untested until run against real captures.

9. Known limitations  

• Analysis runs inside the upload request, so large captures block the request until finished.
• No authentication; the server binds to localhost only and should not be exposed on a network.
• Tags and notes can be viewed in the web UI but not yet edited there (the data layer supports it).
• Anomaly thresholds are fixed constants, not configurable at runtime.
• Packet detail relies on PyShark's field naming, which may vary by version.
• There is no automated test suite.

10. Next Steps

1.  Background analysis with live progress: return immediately from upload and show a progress bar.
2.  Tag and note editing in the UI (API routes plus front end).
3.  Charts: traffic over time and protocol mix.
4.  DNS and HTTP summary: queried domains and requested hosts and paths.
5.  Configurable anomaly thresholds and an automated test suite.
6.  Authentication before any use beyond a single local machine.
