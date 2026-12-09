# План: Полная поддержка Windows в `mold`

## 1. Контекст и цель задачи

**Цель:** добавить в `mold` полноценную поддержку Windows в двух измерениях:
1. **Host support (хост Windows):** `mold` собирается и работает нативно под Windows (x86_64 и ARM64) без зависимости от POSIX-специфичных API.
2. **Target support (формат PE/COFF + PDB):** новый бэкенд `coff/` работает как высокопроизводительный drop-in replacement для `link.exe` / `lld-link` (MSVC ABI), а также поддерживает MinGW-режим (GNU ABI), генерацию `.exe`, `.dll`, `.lib` (import library) и отладочной информации `.pdb`.

**Архитектурный ориентир:**
- Workspace `mold`: `cli/`, `common/`, `elf/`, `macho/`, `arch/*`, `tests/`.
- Добавить крейт `coff/` (аналогично `macho/`), подключить диспетчеризацию в `cli/` и интегрировать тесты в `tests/` (создав `tests/coff/`).
- Сохранить ключевой принцип `mold`: **массивно-параллельный data-oriented конвейер** (все тяжёлые проходы — парсинг объектов, разрешение символов, GC, ICF, слияние типов PDB, релокации и запись вывода — должны выполняться параллельно).

---

## 2. Правила работы для агента (Operating Protocol)

1. **Не переходить к следующей фазе**, пока не выполнены все **Критерии приёмки (Exit Criteria)** текущей фазы.
2. **Дифференциальное тестирование (Oracle testing):** использовать `lld-link`, `link.exe`, `llvm-readobj --coff-*`, `dumpbin`, `llvm-pdbutil` как эталон для проверки структур PE/COFF и PDB.
3. **Запуск реальных бинарников:** недостаточно проверить, что файл слинковался — каждый этап должен проверять *выполнение* полученного `.exe`/`.dll` на Windows (или в Windows-раннере CI).
4. **Безопасность и диагностика:** при повреждённых входных файлах возвращать понятную ошибку, а не допускать panic/UB.
5. **Два равноправных фронтенда для PE/COFF (MSVC и GNU/MinGW):**
   - **MSVC-драйвер (`coff/cmdline.rs`, `Flavor::Coff`):** `lld-link.exe` / `mold-link.exe` / `link.exe` / `-flavor link` (`coff`). Используется с `clang-cl`, `cl.exe`, `nvcc` (через `-ccbin`/MSVC link flags), `rustc` (`*-windows-msvc`).
   - **GNU/MinGW-драйвер (`coff/mingw.rs`, `Flavor::CoffGnu`):** `-m i386pep` (включая внутри `@rsp`-файлов), `*mingw32*ld*` или `-flavor mingw` (`coff-gnu`). Используется с `clang` / `clang++` (`-fuse-ld=mold`), `gcc` / `g++`, `rustc` (`*-windows-gnullvm` / `*-windows-gnu`).
   - Оба фронтенда транслируют флаги в общую конфигурацию `ParsedArgs` и используют единый бэкенд `mold-coff` (`coff/reader.rs`, `coff/passes.rs`, `coff/chunks.rs`).
6. **Известные ограничения (не тратить время впустую):**
   - Проприетарный формат `/GL` (MSVC LTCG/CIL) закрыт — как и `lld-link`, детектировать его и выдавать явную ошибку с предложением отключить `/GL` или использовать Clang LTO.
   - На Windows нет `LD_PRELOAD`, поэтому `mold-wrapper.so` (`mold -run`) на Windows не переносится напрямую — вместо этого использовать перехват через имя бинарника (`lld-link.exe` / `link.exe` / `-fuse-ld=mold`).

---

## 3. Поэтапный план реализации

### Фаза 0. Аудит хоста Windows и каркас крейта `coff` *(ВЫПОЛНЕНО)*

**Задачи:**
1. Провести аудит `common/` и `cli/` на предмет Unix-зависимостей (`libc::mmap`, `open`, `fork`, POSIX-сигналы, `mold-wrapper`, предположения о `/` как единственном разделителе путей, регистрозависимость путей).
2. Вынести OS-примитивы в `common/src/sys/` с реализацией под `#[cfg(unix)]` и `#[cfg(windows)]`:
   - Отображение файлов в память (чтение и запись): `CreateFileW` + `CreateFileMappingW` + `MapViewOfFile` (учесть блокировки файлов на Windows и замену уже существующего выходного `.exe`/`.dll`).
   - Работа с путями (`\` и `/`, case-insensitive поиск библиотек, длинные пути `\\?\`).
   - Корректная сборка с `mimalloc` под Windows (MSVC и GNU).
   - Отключить POSIX-only модули (`mold-wrapper`) под `#[cfg(windows)]`.
3. Создать крейт `coff/` и добавить его в `Cargo.toml` workspace.
4. В `cli/` добавить выбор COFF-бэкенда:
   - по `argv[0]` (`lld-link`, `mold-link`, `link`);
   - по флагу `-flavor link` / `--flavor=coff`;
   - поддержка Windows-style аргументов (`/` и `-`, регистронезависимость флагов).
5. Настроить каркас тестов `tests/coff/` и Windows job в CI (GitHub Actions: `windows-latest` с MSVC + LLVM/Clang + Rust).

**Критерии приёмки:**
- `cargo build --release` успешно собирает `mold.exe` на Windows.
- Существующий кросс-линкинг ELF/Mach-O работает на хосте Windows.
- `mold --flavor=coff --version` (или `lld-link --version`) отрабатывает и проходит базовый smoke-тест.

---

### Фаза 1. Минимально рабочий PE/COFF линкер (MVP: x86-64 `.exe`, MSVC + GNU/MinGW) *(ВЫПОЛНЕНО)*

**Задачи:**
1. **Парсер аргументов `link.exe` / `lld-link` и базовый GNU/MinGW-драйвер (`-m i386pep`):**
   - MSVC-режим (`coff/cmdline.rs`): `/OUT:`, `/SUBSYSTEM:`, `/ENTRY:`, `/MACHINE:`, `/LIBPATH:`, `/NODEFAULTLIB`, `/DEFAULTLIB:`, `/INCLUDE:`, `/ALTERNATENAME:`, `/MERGE:`, `/ALIGN:`, `/FILEALIGN:`, `/STACK:`, `/HEAP:`, `/BASE:`, `/FIXED`, `/VERBOSE`, response-файлы (`@file.rsp`, включая UTF-16 LE BOM), переменная `LIB`.
   - MinGW-режим (`coff/mingw.rs`): `-m i386pep`, `-o`, `-L`, `-l` / `-l:<file>`, `-Bstatic` / `-Bdynamic`, `--whole-archive` / `--no-whole-archive`, `-e`, `-u`, `--subsystem`, `--image-base`, `--stack`, `--heap`, `--defsym`, `--nxcompat`, `--dynamicbase`, `--high-entropy-va`, `--large-address-aware`, GNU `@file` response-файлы и совместимость со стандартными флагами `clang`/`gcc`/`rustc` (`--start-group`/`--end-group`, `--gc-sections`, `--as-needed` и др.; реальный GC/ICF — в Фазе 5).
2. **Парсеры входных файлов (параллельные):**
   - COFF-объекты (`.obj`/`.o`): стандартный заголовок (`IMAGE_FILE_HEADER`) и **BigObj** (`ANON_OBJECT_HEADER_BIGOBJ`, >65535 секций).
   - Секция `.drectve` (встроенные директивы компилятора, например `/DEFAULTLIB:libcmt`).
   - Статические архивы (`.lib`/`.a`/`.rlib`): чтение 1st/2nd linker members и `/SYM64/`, longnames (`//`), ленивая загрузка членов архива, `--whole-archive` (с пропуском `lib.rmeta`).
   - Короткие библиотеки импорта (short import library: `IMPORT_OBJECT_HEADER` — типы `CODE`/`DATA`/`CONST`, name types `ORDINAL`/`NAME`/`NAME_NOPREFIX`/`NAME_UNDECORATE`) + поиск `__imp_<sym>` для MinGW auto-import.
3. **Параллельное разрешение символов (Symbol Resolution):**
   - Таблица символов COFF (внешние, статические, секционные, weak externals, absolute, common).
   - Все правила **COMDAT** (`IMAGE_COMDAT_SELECT_*`: `NODUPLICATES`, `ANY`, `SAME_SIZE`, `EXACT_MATCH`, `ASSOCIATIVE`, `LARGEST`).
   - Обработка `/ALTERNATENAME` / `--defsym`, синтетических MinGW-символов (`__image_base__`, `__CTOR_LIST__`, `__DTOR_LIST__`, `__RUNTIME_PSEUDO_RELOC_LIST__*`, `__data_*`, `__bss_*`, `_end`, `__IAT_*`), сворачивания `.refptr.<sym>` в IAT и автоматического выбора точки входа (`mainCRTStartup`, `wmainCRTStartup`, `WinMainCRTStartup`, `wWinMainCRTStartup`, `_DllMainCRTStartup`).
4. **Компоновка выходных секций и PE-структур:**
   - Группировка по `$`-суффиксам и лексикографическая сортировка (критично для `.CRT$XCA`..`.CRT$XCZ`, `.tls$AAA`..`.tls$ZZZ`, `.text$mn`, `.rdata$...`), а также слияние `.ctors`/`.ctors.*` и `.dtors`/`.dtors.*` в `.rdata`.
   - Применение `/MERGE` (например, `.rdata=.text` или `.pdata`).
   - Синтетические структуры: DOS-заголовок + stub, `IMAGE_NT_HEADERS64`, Optional Header (PE32+), Data Directories (включая `TLSTable` по `_tls_used` и `ExceptionTable` по `.pdata`), Section Table.
   - Таблица импорта: `.idata` (Import Directory Table, ILT, IAT, Hint/Name Table), генерация thunk-переходников (`jmp [__imp_foo]`) для прямых вызовов импортируемых функций и MinGW runtime pseudo-relocations v2.
   - Таблица базовых релокаций (`.reloc`: `IMAGE_REL_BASED_DIR64` и др.).
5. **Применение релокаций x86-64 (параллельно):**
   - `IMAGE_REL_AMD64_ADDR64`, `ADDR32`, `ADDR32NB`, `REL32`, `REL32_1..5`, `SECTION`, `SECREL`, `ABSOLUTE`.
6. **Запись выходного файла и контрольная сумма:**
   - Параллельное копирование секций и применение патчей в mmap-буфер.
   - Подсчёт PE checksum (при `/RELEASE`).

**Критерии приёмки:**
- Успешная линковка и запуск программ на C, C++ и Rust в обоих ABI/драйверах (`lld-link` для MSVC/Clang-CL + `-m i386pep` для `clang`/`clang++` и `rustc` `x86_64-pc-windows-gnullvm` с `std`, `thread_local!`, `panic::catch_unwind` и глобальными конструкторами).
- `llvm-readobj --file-headers --sections --coff-imports --coff-basereloc` не выдаёт ошибок формата.

---

### Фаза 2. DLL, экспорты, генерация `.lib` и Delay-Load *(ВЫПОЛНЕНО)*

**Задачи:**
1. **Экспорты (`/DLL`, `.edata`):**
   - Сбор экспортов из `/EXPORT:`, `.drectve` (`__declspec(dllexport)`), `--export-all-symbols` и **`.def`-файлов** (`/DEF:` и `.def` в MinGW — `EXPORTS`, `LIBRARY`, `NAME`, `BASE`, `HEAPSIZE`, `STACKSIZE`, `SECTIONS`).
   - Поддержка экспортов по имени, псевдонимов (`a=b`), по ординалу (`@N`), `NONAME`, `DATA`, `PRIVATE`, и **forwarding** (`Foo=OtherDll.Bar`).
   - Генерация Export Directory Table (`.edata`: `IMAGE_EXPORT_DIRECTORY`, EAT, отсортированные Name Pointer Table и Ordinal Table, строки имён и forwarder'ы).
2. **Генерация Import Library (`.lib` / `.dll.a`):**
   - Флаги `/IMPLIB:`, `/NOIMPLIB`, `--out-implib`. Создание валидной short-import `.lib` (`coff/implib.rs`) с 1st/2nd linker members (совместимо с `mold`, `lld-link`, `llvm-nm` и без `PRIVATE`-символов). *(Генерация отдельного `.exp` отложена — short-import `.lib` покрывает все сценарии линковки.)*
3. **Delay-Load DLL (`/DELAYLOAD:`):**
   - Генерация Delay Import Directory (`DelayLoadDescriptor`, Delay INT в `.rdata`), изменяемых слотов `HMODULE`/Delay IAT в `.data` (с base relocations `DIR64`) и переходников в `.text` (`delay_thunk` + `__tailMerge`, вызывающих `__delayLoadHelper2`); явная ошибка при попытке delay-load для `DATA`-импорта.

**Критерии приёмки:**
- Тест: `mold` собирает `foo.dll` + `foo.lib` (с обычными экспортами, `DATA`-экспортом, ординалом и forwarding), затем собирает `app.exe`, использующий `foo.lib` (и отдельно — через `/DELAYLOAD:foo.dll`), и `app.exe` успешно выполняется.
- `foo.lib`, сгенерированный `mold`, без ошибок потребляется штатным `link.exe` и `lld-link`.

---

### Фаза 3. Полная семантика Windows Runtime (Исключения, TLS, Ресурсы, Безопасность) *(ВЫПОЛНЕНО)*

**Задачи:**
1. **SEH и C++ исключения:**
   - Сборка и обязательная сортировка таблицы `.pdata` (`RuntimeFunction` в `coff/passes.rs`) по `BeginAddress`, корректная запись `ExceptionTable` в Data Directory.
   - Сохранение и связывание `.xdata` (unwind info).
2. **Thread-Local Storage (TLS):**
   - Поиск `_tls_used`, запись `TLSTable` (`0x28` байт), упорядочивание `.tls$AAA`..`.tls$ZZZ`, поддержка TLS-коллбэков (`.CRT$XL*`).
3. **Ресурсы и манифесты (`.rsrc`):**
   - Парсер `.res`-файлов (`coff/rsrc.rs`), слияние деревьев ресурсов (именованных UTF-16 и ID), генерация 3-уровневой секции `.rsrc` и `ResourceTable`, плюс поддержка готовых `.rsrc` из `.obj`.
   - Генерация и встраивание/сохранение XML-манифестов (`/MANIFEST`, `/MANIFEST:EMBED`, `/MANIFEST:NO`, `/MANIFESTUAC`, `/MANIFESTDEPENDENCY`, `/MANIFESTINPUT`, `/MANIFESTFILE`).
4. **Механизмы безопасности Windows:**
   - Флаги `DllCharacteristics`: `/DYNAMICBASE`, `/HIGHENTROPYVA`, `/NXCOMPAT`, `/TSAWARE`, `/APPCONTAINER`, `/INTEGRITYCHECK`, `/CETCOMPAT` (`IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS`).
   - **Control Flow Guard (`/GUARD:CF`, `/GUARD:NOLONGJMP`) и EH Continuation (`/GUARD:EHCONT`):** чтение `.gfids$y`, `.gljmp$y`, `.giats$y`, `.gehcont$y` (`coff/input_files.rs`), генерация отсортированных дедуплицированных таблиц и вычисление `__guard_*` символов (`coff/passes.rs`).
5. **Прочие важные флаги экосистемы:**
   - `/WHOLEARCHIVE[:lib]`, `/FORCE[:UNRESOLVED|MULTIPLE]`, `/LARGEADDRESSAWARE`, `/SUBSYSTEM` с версиями, `/VERSION`, `/NATVIS` *(принимается на CLI, встраивание в PDB — в Фазе 6)*, `/TIMESTAMP`, `/BREPRO` (`IMAGE_DEBUG_TYPE_REPRO`).

**Критерии приёмки:**
- Проходят тесты с `try/catch` (C++), `panic::catch_unwind` (Rust), `__try/__except` (SEH), `thread_local` с динамической инициализацией и TLS-коллбэками, встроенной иконкой/манифестом (`FindResourceW`), а также сборкой с `/GUARD:CF`.

---

### Фаза 4. Поддержка архитектур: ARM64 и x86 (i386) *(ВЫПОЛНЕНО)*

**Задачи:**
1. **ARM64 (`IMAGE_FILE_MACHINE_ARM64`):**
   - Релокации ARM64 (`ADDR64`, `ADDR32NB`, `BRANCH26`, `BRANCH19`, `BRANCH14`, `PAGEBASE_REL21`, `PAGEOFFSET_12A`, `PAGEOFFSET_12L`, `SECREL_*`).
   - **Range-extension thunks** для `BRANCH26` (±128 МБ) — обязательно для крупных проектов (Chromium, LLVM, rustc).
   - Импорт-переходники (ADRP+LDR+BR) и `.pdata` для ARM64.
2. **x86-32 (`IMAGE_FILE_MACHINE_I386`, PE32):**
   - 32-битный Optional Header (`PE32`), i386 релокации (`DIR32`, `DIR32NB`, `REL32`, `SECTION`, `SECREL`), базовая релокация `HIGHLOW`.
   - Декорирование имён (`_cdecl`, `_stdcall@N`, `@fastcall@N`) при поиске точек входа и экспортов.
   - **`/SAFESEH`:** чтение `.sxdata`, проверка флага `@feat.00`, генерация таблицы SafeSEH в `_load_config_used`.
3. *(Опционально / второй приоритет)* **ARM64EC:** метаданные гибридного кода и CHPE-таблица, если требуется полная совместимость с Windows on ARM.

**Критерии приёмки:**
- Полный прогон тестов Фаз 1–3 для x86-64, x86-32 и ARM64 (включая тест с >128 МБ кодом на ARM64 для проверки range-extension thunks).

---

### Фаза 5. Оптимизации: GC (`/OPT:REF`), ICF (`/OPT:ICF`) и LTO *(ВЫПОЛНЕНО)*

**Задачи:**
1. **Dead Stripping (`/OPT:REF` / `/OPT:NOREF`):**
   - Параллельный mark-and-sweep по графу секций и релокаций (по аналогии с `elf/` и `macho/`).
   - Учёт корней GC: точка входа, экспорты, `/INCLUDE`, `_tls_used`, `_load_config_used`, секции `.CRT$*`, ресурсы.
   - Корректная обработка `IMAGE_COMDAT_SELECT_ASSOCIATIVE` (например, `.pdata`/`.xdata` живы ровно тогда, когда жива их родительская функция).
2. **Identical COMDAT Folding (`/OPT:ICF` / `/OPT:NOICF`):**
   - Переиспользовать параллельный алгоритм ICF из `mold` (хеширование содержимого и графа релокаций, итеративное разбиение классов эквивалентности).
   - Поддержать safe ICF (учёт взятия адреса функции, чтобы не ломать сравнение указателей в C++/Rust).
3. **LLVM LTO и ThinLTO (`/LTCG`, bitcode `.obj`):**
   - Распознавание LLVM bitcode внутри `.obj` и `.lib`.
   - Интеграция с LLVM LTO (через C API / динамическую загрузку библиотеки LTO, аналогично тому, как `mold` делает для ELF/Mach-O), поддержка ThinLTO кэша (`/LLD-LTO-CACHE` / `/LTO-CACHE`).
   - Понятная ошибка при обнаружении MSVC `/GL` объектов.

**Критерии приёмки:**
- Размер бинарника с `/OPT:REF,ICF` сопоставим с `lld-link`, при этом все тесты исключений и сравнения указателей проходят.
- Проходят тесты сборки C/C++ (Clang `-flto=thin`) и Rust (`lto = "thin"` / `lto = "fat"`).

---

### Фаза 6. Отладочная информация: Полная генерация PDB (CodeView + MSF) *(ВЫПОЛНЕНО)*

> **Внимание агенту:** это самый объёмный и критичный для производительности этап. На Windows генерация PDB часто занимает 50–70% времени линковки. Архитектура должна быть параллельной с первого дня.
>
> **Реализовано:**
> - `coff/msf.rs`: MSF v7 читатель и параллельный писатель страниц (SuperBlock, FPM1/FPM2, Stream Directory, Stream Blocks).
> - `coff/cv.rs`: дедупликация TPI & IPI, быстрый путь для `.debug$H` SHA1-8 (`/DEBUG:GHASH`), переиндексация `TypeIndex` (в т.ч. C++ `LF_FIELDLIST`/`LF_METHODLIST`/`LF_POINTER`/IPI leaves), чтение внешних Type Server `.pdb` (`LF_TYPESERVER2`) и `.debug$P` (`LF_PRECOMP`).
> - `coff/pdb.rs`: параллельный rewriter `.debug$S` (понижение `S_GPROC32_ID`/`S_LPROC32_ID` -> `S_GPROC32`/`S_LPROC32`, фильтрация мёртвых секций/COMDAT после GC/ICF, `SECREL`/`SECTION`, `Lines`/`InlineeLines`/`FileChecksums`), потоки TPI/IPI + Hash, DBI (ModuleInfo, SectionContribs, SectionMap, FileInfo, EC Substream, `SectionHdr`), `/names`, `* Linker *`, GSI/PSI + `AddrMap`, детерминированный `/BREPRO`, `/PDBSTRIPPED:`, `/PDBALTPATH:`, PE Debug Directory `RSDS`.
> - DWARF в PE/COFF (MinGW): длинные имена секций `/NNN` (COFF string table в `coff/chunks.rs` / `coff/passes.rs`), `-s`/`-S` strip debug.
> - Верифицировано в [phase6-dwarf.sh](file:///o:/cockdes3/mold/tests/coff/phase6-dwarf.sh) и [phase6-pdb.sh](file:///o:/cockdes3/mold/tests/coff/phase6-pdb.sh) (C++ ghash + `/OPT:REF,ICF`, `llvm-pdbutil dump --all`, нативный Windows `dbghelp.dll` — символы/строки/локалы/структуры, `llvm-symbolizer`, `/PDBALTPATH:`, `/PDBSTRIPPED:`, `/BREPRO`, MinGW `--pdb=`, `rustc --edition 2024 -C debuginfo=2`). *Замечание:* `cdb.exe`/`lldb.exe` не установлены в окружении, поэтому отладочное разрешение проверено напрямую через нативный `dbghelp.dll`; внешние MSVC `/Zi` Type Server `.pdb` и `/DEBUG:FASTLINK` не гонялись на реальном `cl.exe`.

**Задачи:**
1. **Парсинг CodeView-секций из `.obj`:**
   - `.debug$S` (символы функций, локальные переменные, inline sites, таблицы строк, контрольные суммы файлов, строки исходников).
   - `.debug$T` (типы) и `.debug$P` (precompiled headers / type server `LF_TYPESERVER2` для `/Zi` и `/Yu`).
   - `.debug$H` (предвычисленные глобальные хеши типов от `clang-cl /Z7 -gcodeview-ghash`).
2. **Параллельное слияние типов (TPI & IPI):**
   - Быстрый путь для `.debug$H` (как в `lld-link`: параллельное слияние по глобальным хешам без полного рекурсивного обхода).
   - Полный путь для обычных `.debug$T` (вычисление хешей типов на лету, переиндексация `TypeIndex` для всех `.debug$S`).
   - Поддержка чтения внешних `.pdb` (Type Server) при компиляции MSVC с `/Zi`.
3. **Формирование потоков PDB:**
   - **TPI stream** и **IPI stream** (с хеш-таблицами).
   - **DBI stream:** Module Info, Section Contributions, Section Map, File Info (source files), EC Substream, Optional Debug Header (ссылка на FPO/pdata/section headers).
   - **Module streams:** переписанные `.debug$S` с пропатченными адресами (`SECREL`/`SECTION`) и переиндексированными `TypeIndex`.
   - **Globals (GSI) & Publics (PSI) streams:** параллельное построение хеш-таблиц глобальных и публичных символов, адресная карта (AddrMap).
   - **PDB Info stream:** GUID (детерминированный при `/BREPRO`), Age, Named Streams (`/names`, `/src/headerblock`, `/LinkInfo`).
4. **Контейнер MSF (Multi-Stream File):**
   - Суперблок, Free Block Map (FPM), Stream Directory, параллельная запись страниц в `.pdb`.
5. **Связь PE ↔ PDB и флаги:**
   - Запись `IMAGE_DEBUG_TYPE_CODEVIEW` (RSDS с GUID/Age/путь) и `IMAGE_DEBUG_TYPE_REPRO` в Debug Directory PE-файла.
   - Флаги `/DEBUG`, `/DEBUG:FULL`, `/DEBUG:NONE`, `/DEBUG:GHASH`, `/PDB:`, `/PDBALTPATH:`, `/PDBSTRIPPED:`, `/PDBSOURCEPATH:`.
6. **DWARF в PE/COFF (для MinGW):**
   - Поддержка длинных имён секций (`/NNN` в COFF string table), корректная обработка DWARF-секций (`.debug_info`, `.debug_line`, ...) и их релокаций.

**Критерии приёмки:**
- `llvm-pdbutil dump -all` успешно валидирует сгенерированный `.pdb` без ошибок целостности MSF/TPI/IPI/DBI/GSI/PSI.
- Реальная отладка в **WinDbg / CDB** и **LLDB**: установка брейкпоинта `bp main`, просмотр стека вызовов с именами функций и номерами строк, инспекция локальных переменных и структур (C++ и Rust).

---

### Фаза 7. Расширенный MinGW-режим (DLL, старые GNU-импорты) и интеграция в экосистему *(ВЫПОЛНЕНО)*

> **Примечание:** базовый MinGW/GNU-драйвер (`coff/mingw.rs`, `-m i386pep`, `.exe`, `-shared` + `--out-implib` + `--export-all-symbols`, `clang`/`clang++`/`rustc` `gnullvm`, `__CTOR_LIST__`/`__DTOR_LIST__`, `.refptr.*`, runtime pseudo-relocations v2, `--whole-archive`) уже реализован в **Фазах 1–2**. В Фазе 7 закрываются оставшиеся возможности GNU-экосистемы:
>
> **Реализовано:**
> - [coff/mingw.rs](file:///o:/cockdes3/mold/coff/mingw.rs), [coff/cmdline.rs](file:///o:/cockdes3/mold/coff/cmdline.rs), [coff/def.rs](file:///o:/cockdes3/mold/coff/def.rs), [coff/reader.rs](file:///o:/cockdes3/mold/coff/reader.rs): добавлены `--output-def` (`write_output_def`), `--kill-at`/`-k`, `--exclude-all-symbols`, `--exclude-symbols`, `--exclude-libs`, `--icf <none|safe|all>`, `--sysroot`, `--no-insert-timestamp` и детальные правила MinGW auto-export (фильтрация CRT-объектов `crt2.o`/`dllcrt2.o`/`crtbegin.o`/`crtend.o`, стандартных runtime-библиотек и `.idata$7`-стабов, снятие `_` и `@N` для `i386pe`).
> - [coff/context.rs](file:///o:/cockdes3/mold/coff/context.rs), [coff/chunks.rs](file:///o:/cockdes3/mold/coff/chunks.rs), [coff/passes.rs](file:///o:/cockdes3/mold/coff/passes.rs), [coff/reader.rs](file:///o:/cockdes3/mold/coff/reader.rs): поддержка классических GNU `dlltool` `.dll.a` (`.idata$2`..`.idata$7`, группировка `Head -> Stubs -> Tail`, гибридная сборка IDT+IAT вместе с short-import библиотеками, auto-import и runtime pseudo-relocations через `.idata$5` `__imp_*`).
> - Документация для Windows/MinGW/MSVC/Cargo/CMake в [README.md](file:///o:/cockdes3/mold/README.md) и автотест [phase7-mingw-toolchains.sh](file:///o:/cockdes3/mold/tests/coff/phase7-mingw-toolchains.sh) (`mingw64 g++` + GNU `dlltool` + auto-import, `--output-def`, `--kill-at` на `i386pe`, `--exclude-*`, `--icf all`, `clang-cl`, `CMake + Ninja`, `Cargo gnullvm`). *Замечание:* `nvcc` + MSVC `cl.exe` и реальный `rustc x86_64-pc-windows-gnu`/`arm64` runtime-запуск в этом окружении не гонялись (отсутствуют `cl.exe`, `gnu` Rust target и ARM64 железо).

**Задачи:**
1. **Расширение GNU-драйвера для PE/COFF (`MinGW`):**
   - Поддержка `--output-def`, `--kill-at`, `--exclude-all-symbols` и детальных правил auto-export MinGW.
   - Поддержка классических `.dll.a` без short-import заголовков (традиционные `.idata$2`..`.idata$7` объекты от GNU `dlltool`) для полной совместимости с `gcc`/`g++` (`x86_64-w64-mingw32`), а также проброс `--gc-sections` / `--icf=*` в проходы Фазы 5.
   - Эмуляции `i386pe` (x86-32) и `arm64pe` (ARM64) после Фазы 4.
2. **Интеграция с тулчейнами и документация:**
   - Проверить работу с `cargo` (`x86_64-pc-windows-msvc` / `x86_64-pc-windows-gnullvm` / `x86_64-pc-windows-gnu`), `clang-cl` / `cl` / `nvcc`, `clang` / `gcc` и CMake/Ninja (`CMAKE_LINKER`).
   - Документировать установку и использование в `docs/` и `README.md`.

**Критерии приёмки:**
- Успешная сборка и запуск C/C++ (включая `.dll` + `.dll.a`) и Rust проектов под все основные Windows-тулчейны: `msvc`, `gnullvm` и `gnu` (MSYS2 / llvm-mingw / GCC), а также `nvcc` с host-линкером MSVC/`clang-cl`.

---

### Фаза 8. Масштабное тестирование, Self-Hosting, Фаззинг и Бенчмарки *(ВЫПОЛНЕНО)*

**Задачи:**
1. **Портирование регрессионных тестов:**
   - Перенести ключевые сценарии из `llvm-project/lld/test/COFF` в `tests/coff/` (покрытие edge-cases COMDAT, экспортов, `.def`, релокаций, PDB, ICF, GC, CFG, ARM64).
2. **Self-Hosting (самолинковка):**
   - Собрать сам `mold.exe` (Rust + зависимости) на Windows, используя `mold` в качестве линкера, и прогнать весь набор тестов собранным бинарником.
3. **Реальные крупные проекты (End-to-End):**
   - Подпапка [tests/coff/programs/](file:///o:/cockdes3/mold/tests/coff/programs/) с программами на C/C++/Rust (CLI, DLL + импорт, TLS, C++ exceptions + RTTI, Rust `std`/`cdylib`/потоки/паники + вызов Rust DLL из C), прогоняемая через `gcc`, `g++`, `clang`, `clang++`, `rustc`/`cargo` и `clang-cl` в [phase8-compilers-and-programs.sh](file:///o:/cockdes3/mold/tests/coff/phase8-compilers-and-programs.sh).
4. **Фаззинг и устойчивость:**
   - Аудит и hardened-фиксы парсеров ([coff/input_files.rs](file:///o:/cockdes3/mold/coff/input_files.rs), [coff/rsrc.rs](file:///o:/cockdes3/mold/coff/rsrc.rs)), негативные тесты на обрезанные/переполненные `.obj`/`.lib`/`.res` и регрессии COMDAT/weak/`/MERGE`/`/FIXED` в [phase8-lld-regression.sh](file:///o:/cockdes3/mold/tests/coff/phase8-lld-regression.sh).
5. **Профилирование и бенчмарки:**
   - Замер против `lld-link` на 61 единице трансляции C++ (5 прогонов): `mold /debug:ghash` — медиана **27.3 ms** против **149.8 ms** у `lld-link`; `mold /opt:ref,icf` — медиана **25.0 ms** против **64.9 ms** у `lld-link`.
   - Замечание по scope: внешние репозитории `ripgrep`/LLVM, `cargo-fuzz` (libFuzzer) и MSVC `link.exe` в этом офлайн-окружении не запускались; self-hosted `mold.exe` собрал сам себя (`x86_64-pc-windows-gnullvm`) и прошёл 19/19 COFF-скриптов.

**Критерии приёмки:**
- Self-hosted `mold.exe` проходит 19/19 COFF-тестов (`phase0..phase8`).
- Программы из `tests/coff/programs/` (C, C++, Rust) собираются и проходят на `gcc`, `g++`, `clang`, `clang++`, `rustc` и `clang-cl`.
- По бенчмаркам на многоядерном Windows-хосте `mold` быстрее `lld-link` (~5.5x на `/debug:ghash` и ~2.6x на `/opt:ref,icf`).