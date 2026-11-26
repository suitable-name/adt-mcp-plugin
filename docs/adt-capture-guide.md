# ADT capture guide (phase 3 spike, plan C4)

The new Java tools are built against ADT request and response bodies that nobody has captured yet. This guide
shows how to record them once on S2D with Eclipse's **ABAP Communication Log**, so the tools can be written and
tested against real documents. Use only `$TMP` or a Z test package, and only objects you create for this purpose.

## 1. Set up

1. In Eclipse with the ADT project for S2D open **Window > Show View > Other > ABAP > ABAP Communication Log**
   (if the name differs in your ADT version, search the view list for "Communication").
2. In the view's menu or toolbar enable recording (the exact label depends on the version: "Start recording" or
   "Enable logging"). Set the detail level to the highest one, so request and response **bodies** are kept.
3. Work in a throwaway package, for example `ZMCP_SPIKE`, with a transport request you may release or delete.
4. Clear the log before each operation (the view's "Clear" action). One operation, one capture. This keeps each
   file small and makes it clear which request belongs to which action.

## 2. Capture one operation

1. Clear the log, perform the action in ADT (for example "New > Domain"), finish the wizard, save, activate if
   the checklist says so.
2. In the log, select the request lines that belong to the action. Ignore `GET /sap/bc/adt/discovery`, CSRF token
   fetches (`X-CSRF-Token: Fetch`), `core/http/sessions`, and repeated `GET` calls ADT makes only to refresh the UI.
3. For each relevant request save the **request** (method, URL with query string, headers, body) and the
   **response** (status, headers, body). Copy from the log's detail pane. Save locking requests too
   (`?_action=LOCK`, `?_action=UNLOCK`) when they appear: the tools replay the whole sequence.
4. Note which request ADT sent first, in a line such as `order: 1 lock, 2 put, 3 activation, 4 unlock`, in a
   `NOTES.txt` next to the files for that area.

If a body is shown truncated or as binary, use the log's "Copy" or "Save as" action for the body instead of
selecting text.

## 3. Redact before you save

Replace in every file, request and response, headers included:

| Real value | Replace with |
|---|---|
| Your SAP user name, in any case (also in `adtcore:responsible`, `owner`, `lastChangedBy`, `user=` parameters) | `DEVELOPER` |
| Other user names | `OTHERUSER` |
| System ID, hostnames, ports, client | `ZZZ`, `sap.example.invalid`, `44300`, `100` |
| Transport numbers (`S2DK900123`) | `ZZZK900001`, `ZZZK900002`, ... in order of appearance |
| Your test package | keep a Z name such as `ZMCP_SPIKE`, but never a customer package |
| Lock handles (`lockHandle=...`, `LOCK_HANDLE`) | `LOCKHANDLE` (or `H1`, consistently) |
| `Cookie`, `Set-Cookie`, `Authorization`, `X-CSRF-Token`, `sap-contextid` | delete the whole header |
| Time stamps | leave them; they are harmless |
| Mail addresses, names in descriptions | `developer@example.invalid`, neutral text |

Do not reformat or pretty-print the XML. The tools must cope with the exact document ADT sends, and the tests
check that unknown elements survive. After redacting, search every file for your user name, the system ID and
`Authorization` as a last check.

## 4. File naming

```
java-plugin/sap-adt-mcp-server/tests/fixtures/adt/<area>/<operation>.request.xml
java-plugin/sap-adt-mcp-server/tests/fixtures/adt/<area>/<operation>.request.headers
java-plugin/sap-adt-mcp-server/tests/fixtures/adt/<area>/<operation>.response.xml
java-plugin/sap-adt-mcp-server/tests/fixtures/adt/<area>/<operation>.response.headers
```

- `<area>`: `discovery`, `transports`, `ddic`, `messageclass`, `auth`, `refactoring`, `tabu`, `datapreview`, `errors`.
- `<operation>`: verb plus object, lower case with underscores: `create_domain`, `lock_domain`,
  `put_domain_length`, `activate_domain`, `list_transport_requests`. For a sequence of several requests of one
  operation add a number: `change_package_01_evaluate`, `change_package_02_preview`, `change_package_03_execute`.
- Always use the `.xml` suffix for a body, even when it is plain text (the SQL of a data preview) or JSON: the
  replay code looks for exactly these four file names.
- A GET has no `.request.xml`.
- Header files: first the pseudo header lines, then the real headers, one `Name: value` per line.
  `.request.headers`: `Method: POST`, `Path: /sap/bc/adt/...?query`, then `Content-Type`, `Accept`,
  `X-sap-adt-sessiontype`. `.response.headers`: `Status: 200`, then `Content-Type` and any `Location`.
  Full format: `java-plugin/sap-adt-mcp-server/tests/fixtures/adt/README.md`.
- Also record the answer to "what does ADT send for ...?" in `NOTES.txt` per area when it is not obvious from the
  files (for example "ADT sent `lockobject`, not `addobject`").

Hand the folders to the developer, or put them under that path in the repository.

## 5. Checklist

Tick each line when its files are saved. The right column is the phase that needs it.

| Done | Area | What to do once by hand | Needed by |
|---|---|---|---|
| [ ] | discovery | Save `GET /sap/bc/adt/discovery` (Accept `application/atomsvc+xml`), the whole response. Needed for the real collection list and content types | 3, all |
| [ ] | transports | **List** transport requests for your user (Transport Organizer view, refresh). Save the request that fills the list; note whether ADT used `/cts/transportrequests?user=...&targets=true` or the `searchconfiguration/configurations` form | 4 |
| [ ] | transports | **Open** one request with tasks and objects (double-click), save `GET /cts/transportrequests/{nr}` | 4 |
| [ ] | transports | Create a transport request, **Workbench** (K): from "New > Transport Request" or while creating an object. Save the `POST /cts/transports` request and response | 4 |
| [ ] | transports | Create a **Customizing** request (W): try the same dialog and pick a customizing request, or use "Transport Organizer > New". If ADT cannot do it, write that in `NOTES.txt` | 4 |
| [ ] | transports | **Create a task** in a request (context menu "Create Task"/"Add User") | 4 |
| [ ] | transports | **Which request holds an object** (add an object to a request: ADT asks first; save the `transportchecks` call) | 4 |
| [ ] | transports | **Add object** to a request and **lock object** (drag an object into the request, or "Add to Transport"). Note whether ADT used `lockobject` or `addobject` | 4 |
| [ ] | transports | **Remove object** from a request. Try an object that is locked and one that is not; save both outcomes (an error is a valid capture) | 4 |
| [ ] | transports | **Consistency check** and **Release** of a task and then of the request (use a test request). Save the release report | 4 |
| [ ] | ddic | **Domain**: create, change the length (up), add a fixed value. Save lock, PUT, activation for each | 5 |
| [ ] | ddic | **Data element**: create, then change the domain and the field labels | 5 |
| [ ] | ddic | **Structure** and **table type**: create each, save the creation request and the GET afterwards | 5 |
| [ ] | ddic | **Table**: create, append a field (save the `source/main` PUT), change technical settings (`/ddic/db/settings/{n}`) | 5, 6 |
| [ ] | ddic | **GET** each of TABL, STRU, DOMA, DTEL, TTYP active and inactive (`?version=inactive` after an unsaved change) | 5 |
| [ ] | ddic | **CDS view**: a change that fails activation (a typo in a field name), the failed activation response, and the GET of the active source after it | 5 |
| [ ] | messageclass | Create a message class, add a message, change a text | 5 |
| [ ] | auth | **Authorization field** and **authorization object**: create each, add a field to the object, add activities (`ACTVT`). If ADT cannot maintain activities, write that down; that decides SUSO activities | 7 |
| [ ] | refactoring | **Change package** of a test class from one Z package to another: every request ADT sends (evaluate, preview, execute) with order, plus the final GET of the object | 7 |
| [ ] | tabu | **Transport object keys** (TABU): open the object key editor of a request, add a key `R3TR TABU <table>`, remove it. Save every request | 7 |
| [ ] | errors | An `exc:exception` for a **lock conflict**, a **missing authorization** and a **failed activation**. Phase 1 already has synthetic versions; replace them with real ones if you have them | 1 |

### Transport package scoping (needed by phase 4)

Transport tools prove the package of every request entry. Two sources are needed, in this order of preference.

1. **Does the organizer XML carry the package?** Look at the response of `GET /cts/transportrequests/{nr}` you saved
   above. Search it for `package`, `devclass` and `packageRef`. Write one line in
   `fixtures/adt/transports/NOTES.txt`: "entries carry the package: yes/no, in element/attribute ...".
2. **TADIR lookup**. Open the ADT **SQL console** (Data Preview, "Open SQL Console" on the project) and run:

   ```sql
   SELECT pgmid, object, obj_name, devclass FROM tadir
   WHERE pgmid = 'R3TR' AND ( ( object = 'CLAS' AND obj_name = 'ZCL_MCP_SPIKE' )
                           OR ( object = 'TABL' AND obj_name = 'ZMCP_SPIKE_T' ) )
   ```

   (use names of your test objects). In the log save the `POST /sap/bc/adt/datapreview/freestyle?rowNumber=...`
   request and response as `datapreview/tadir_lookup.request.xml` (the request body is plain text, keep the `.xml` suffix) and
   `.response.xml`. Run it a second time with an object that does **not** exist, and save that too: the tools must
   treat a missing row as "unverifiable".
3. If a request holds LIMU entries (a class method, an include, a report source), note which `object` values appear
   for them in the organizer XML; the mapping list in the plan (METH and CINC to CLAS, REPS to PROG, TABD and TABT
   to TABL) is confirmed or corrected from that.

## 6. Which phase needs what

| Phase | Captures needed |
|---|---|
| 3 (now) | discovery, and the decisions: `removeobject` on unlocked entries, SUSO activities, W requests, `lockobject` versus `addobject`, transport list form, package in organizer XML |
| 4 Transport tools | all `transports` rows, `datapreview/tadir_lookup` |
| 5 DDIC, message classes, CDS | `ddic` (domain, data element, structure, table type, CDS restore), `messageclass` |
| 6 Table source changes | table GET, `source/main` PUT, technical settings, plus the source text of at least 15 real S2D tables saved as plain `.abap` files under `fixtures/adt/ddic/table_sources/` (user-chosen, redacted of comments you do not want public) |
| 7 Authorization, change package, object keys | `auth`, `refactoring`, `tabu` |

When a capture is missing for a phase, that phase's tool can only be tested against a synthetic fixture; the
harness then names the file as `..._SYNTHETIC` and the live acceptance on S2D is the first real check.
