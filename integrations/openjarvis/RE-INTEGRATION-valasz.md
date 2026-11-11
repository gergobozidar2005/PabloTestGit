# Válasz az RE-integrációs specifikációra

Ez a reforge oldala: mit teljesít a specifikációból a `--profile jarvis` eszközkészlet,
és mi maradt nyitva. Indítás:

```
python -m reforge mcp --profile jarvis --home workspace/re/.reforge
```

## A 10. pont nyitott kérdései

| Kérdés | Válasz |
|---|---|
| 1. Formátumok, architektúrák | Natív: PE, ELF, Mach-O; x86, x86-64, ARM64. Emellett .NET szerelvények és Electron `app.asar`. Más processzoron csak alapadatok és sztringek. |
| 2. Ghidra-alapú vagy önálló | Önálló motor (függvénykeresés, disassembly, xref). A dekompiláláshoz Ghidra vagy angr kell; mindkettő választható. |
| 3. MCP | Igen, stdio. Hálózati portot nem nyit. |
| 4. Sebesség | Első átvizsgálás: 6 MB kb. 12 mp, 32 MB kb. 80 mp, utána gyorsítótárból azonnali. Dekompilálás függvényenként néhány mp. A Ghidra első teljes elemzése nagy programnál akár egy óra, háttérben fut. |
| 5. Mentés, visszavonás | Minden író hívás visszaadja az előző állapotot, és bekerül a módosítási naplóba (`list_changes`). Visszavonás: ugyanaz a hívás az előző értékkel. Pillanatkép nincs. |
| 6. Dinamikus rész | Van (`trace_run`, `project_check`, `screen_capture`), de ebben a profilban alapból nem érhető el; csak `--allow-run` kapcsolóval. |
| 7. Hol fut | Ahol a Jarvis elindítja. Minden adatát a `--home` mappába írja. |

## A szerződés pontjai

| Pont | Állapot |
|---|---|
| 3. Csak stdio vagy 127.0.0.1 | Teljesül (stdio). |
| 3. Időkorlát minden híváson | Teljesül: alapból 120 mp (`REFORGE_TIMEOUT`), utána `TIMEOUT` hiba. A munka a háttérben befejeződik, az ismételt kérés általában sikerül. |
| 3. Lapozható, korlátos kimenet | Teljesül: minden lista lapozott, egy válasz legfeljebb 20 kB, különben `TOO_LARGE`. |
| 3. Olvasó és író műveletek külön | Teljesül: az írók `readOnlyHint: false` jelölést kapnak a `tools/list` válaszban. |
| 4.1 Olvasó eszközök | Mind megvan a specifikáció nevével: `program_info`, `list_functions`, `get_function`, `decompile`, `disassemble`, `xrefs_to`, `xrefs_from`, `list_strings`, `list_imports`, `list_exports`, `list_segments`, `read_bytes`, `search`. |
| 4.2 Író eszközök | Mind megvan: `rename_function`, `rename_variable`, `rename_data`, `set_comment`, `set_prototype`. |
| 4.3 Hibaforma | Teljesül: `{"error": {"code": ..., "message": ...}}`, a specifikáció öt kódjával. |
| 5. Gyorsítótár | A reforge oldalán megvan (hash + cím). |
| 6.1 A bináris tartalma adat | A szerver utasítása és az érintett eszközök leírása jelzi; a tartalom mindig JSON-mezőben érkezik. A végrehajtás megtagadása a Jarvis dolga. |
| 6.2 Csak statikus | Teljesül alapból. |
| 6.4 Írások naplója | Teljesül: cím, régi érték, új érték, időpont. Azt, hogy ki engedélyezte, a Jarvis tudja, a reforge nem. |
| 6.5 Nincs kitalált cím | A reforge oldalán teszt ellenőrzi, hogy minden visszaadott cím a program képén belül van. A Jarvis válaszainak ellenőrzése a Jarvis oldalán marad. |
| 6.6 Semmi a projektmappán kívül | Teljesül, ha a `--home` a munkamappába mutat. A Ghidra saját beállításai a felhasználói mappában maradnak. |

## Eltérések és kiegészítések

- **`load_program(path)`**: a specifikációban nincs, de kell, mert a többi eszköz egy betöltött
  programon dolgozik. Indításkor a `--program <fájl>` kapcsoló is betölt egyet.
- **`decompile`** kap egy `offset` paramétert a lapozáshoz, és visszaadja a `total_lines` értéket.
- **`rename_variable`** a reforge által visszaadott dekompilált szövegre érvényes; a Ghidra saját
  projektjébe nem ír.
- **`set_prototype`** a prototípust eltárolja és megmutatja, de a dekompiler típusait nem állítja át.
- Plusz olvasó eszközök: `list_classes` (C++ osztályok), `list_changes` (napló), `target_scan`,
  `folder_inventory` (minden fájl a mappában), `dotnet_types` / `dotnet_read` (.NET programok
  C#-ra visszafejtve), `asar_list` / `asar_read` (Electron), `file_carve`, `visual_check`.
- A specifikáció natív binárisra készült. Sok program (például a Terraria és a Razer szoftverek
  nagy része) .NET vagy Electron: ezeknél a `decompile` és társai csak az indító csonkot látják,
  a logikát a `dotnet_*` és `asar_*` eszközök adják. A `program_info` ezt a `managed` mezőben jelzi.
- Plusz munkafolyamat-eszközök a teljes program végigdolgozásához: `work_plan`, `work_next`,
  `work_submit`, `work_status`, `work_report`; az újraírás követéséhez: `rebuild_plan`,
  `rebuild_next`, `rebuild_submit`, `rebuild_status`. Ezek a projektmappába írnak (terv, állapot,
  dokumentáció), ezért írónak vannak jelölve.

## Ami a Jarvis oldalán marad

- az engedélykérés az író eszközök előtt, és annak naplózása, hogy ki engedélyezte;
- a bináris szövegében elhelyezett utasítások figyelmen kívül hagyása (9. pont, injekciós teszt);
- a "nincs kitalált cím" teszt a Jarvis saját válaszaira;
- a `notes.md` és a `renames.json` vezetése a munkamappában.

## Kipróbálva valódi programokon

A teljes kör (leltár, terv, minden egység kiadása és rögzítése, jelentés) lefutott négy nyílt
forráskódú program Windowsra kiadott változatán, Linuxon elemezve, futtatás nélkül:

| Program | Fajta | Eredmény |
|---|---|---|
| OpenRA (2550 fájl, 129 MB) | .NET játék | Terv 31 mp alatt; a 260 kódfájlból a 10 saját szerelvény kiválasztva; 3203 egység (kb. 200 000 sor C# és 204 Lua-szkript) végig kiadva és rögzítve. |
| DevilutionX | natív C++ (x64) | 8099 függvény pontos határokkal; a játék saját `main`-je megtalálva; 2983 függvény sorban. |
| Chocolate Doom | natív C (x86) | `main` megtalálva; 771 + 221 függvény sorban; 18 külső DLL félretéve. |
| LOVE | natív C++ (Visual C++) | DLL `main` nélkül; az exportokon és a saját osztályain át bejárva. |

Windowson magán semmi nem futott: a Windows-specifikus részek (telepítő, ablakrögzítés, követés,
hosszú útvonalak) megírva és átnézve vannak, kipróbálva nincsenek.
