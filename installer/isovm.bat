@echo off
chcp 65001 >nul 2>&1
setlocal EnableExtensions DisableDelayedExpansion

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"

set "NATIVE_EXE=%APP_DIR%\bin\isovm.exe"
set "HTML_FILE=%APP_DIR%\isovm.html"
set "PY_SCRIPT=%APP_DIR%\isovm.py"
set "SETUP_X86_PS1=%APP_DIR%\scripts\setup-x86.ps1"

set "HAS_NATIVE=0"
if exist "%NATIVE_EXE%" set "HAS_NATIVE=1"

set "PY_CMD="
set "HAS_PYTHON=0"
call :detect_python

if defined ISOVM_DATA_DIR goto :use_env_data_dir
set "_WRITE_TEST=%APP_DIR%\.isovm_write_test_%RANDOM%.tmp"
(type nul > "%_WRITE_TEST%") 2>nul
if exist "%_WRITE_TEST%" goto :data_dir_app
if defined LOCALAPPDATA goto :data_dir_localappdata
set "DATA_DIR=%USERPROFILE%\IsoVM"
goto :data_dir_ready

:data_dir_localappdata
set "DATA_DIR=%LOCALAPPDATA%\IsoVM"
goto :data_dir_ready

:data_dir_app
del /f /q "%_WRITE_TEST%" >nul 2>&1
set "DATA_DIR=%APP_DIR%"
goto :data_dir_ready

:use_env_data_dir
set "DATA_DIR=%ISOVM_DATA_DIR%"
if "%DATA_DIR:~-1%"=="\" set "DATA_DIR=%DATA_DIR:~0,-1%"

:data_dir_ready
set "VM_DIR=%DATA_DIR%\vms\default"
set "VM_TOML=%VM_DIR%\vm.toml"
set "VM_DISK=%VM_DIR%\disk.isodisk"

if not "%~1"=="" goto :have_arg1
if [%1]==[] goto :menu
:have_arg1

set "ARG1=%~1"
if /i "%ARG1%"=="--menu" goto :menu
if /i "%ARG1%"=="menu" goto :menu
if /i "%ARG1%"=="--web" goto :cmd_web
if /i "%ARG1%"=="web" goto :cmd_web
if /i "%ARG1%"=="--html" goto :cmd_html
if /i "%ARG1%"=="html" goto :cmd_html
if /i "%ARG1%"=="--gui" goto :cmd_gui
if /i "%ARG1%"=="gui" goto :cmd_gui
if /i "%ARG1%"=="--headless" goto :cmd_headless
if /i "%ARG1%"=="headless" goto :cmd_headless
if /i "%ARG1%"=="--help" goto :cmd_help
if /i "%ARG1%"=="-h" goto :cmd_help
if /i "%ARG1%"=="help" goto :cmd_help
if /i "%ARG1%"=="/?" goto :cmd_help

goto :cmd_forward

:: ============================================================================
:: CLI subcommand handlers (DisableDelayedExpansion active so ! in args is safe)
:: ============================================================================

:cmd_web
call :ensure_data_dir
set "_AFTER_COLLECT=:cmd_web_run"
goto :collect_rest_args_main
:cmd_web_run
if not "%HAS_PYTHON%"=="1" goto :cmd_web_fallback
if not exist "%PY_SCRIPT%" goto :cmd_web_fallback
%PY_CMD% "%PY_SCRIPT%" --mode web --html "%HTML_FILE%" --data-dir "%VM_DIR%" --disk "%VM_DISK%"%REST_ARGS%
exit /b %ERRORLEVEL%
:cmd_web_fallback
if not exist "%HTML_FILE%" goto :cmd_web_missing
echo [IsoVM] Python 3 ei loytynyt - avataan offline-selainversio isovm.html suoraan.
start "" "%HTML_FILE%"
exit /b 0
:cmd_web_missing
setlocal EnableDelayedExpansion
echo [IsoVM] Virhe: isovm.py tai isovm.html ei loytynyt kansiosta "!APP_DIR!".
endlocal
exit /b 1

:cmd_html
if not exist "%HTML_FILE%" goto :cmd_html_missing
start "" "%HTML_FILE%"
exit /b 0
:cmd_html_missing
setlocal EnableDelayedExpansion
echo [IsoVM] Virhe: isovm.html ei loytynyt polusta "!HTML_FILE!".
endlocal
exit /b 1

:cmd_gui
call :ensure_data_dir
set "_AFTER_COLLECT=:cmd_gui_run"
goto :collect_rest_args_main
:cmd_gui_run
if not "%HAS_NATIVE%"=="1" goto :cmd_gui_py
"%NATIVE_EXE%" run --config "%VM_TOML%" --firmware "%APP_DIR%\images\fw_jump.bin" --kernel "%APP_DIR%\images\linux-rv64-Image" --initrd "%APP_DIR%\images\initramfs.cpio.gz" --disk "%VM_DISK%"%REST_ARGS%
exit /b %ERRORLEVEL%
:cmd_gui_py
if not "%HAS_PYTHON%"=="1" goto :cmd_gui_missing
if not exist "%PY_SCRIPT%" goto :cmd_gui_missing
echo [IsoVM] Natiivi isovm.exe ei ole asennettu. Kaynnistetaan Python Tk 2D-ikkuna...
%PY_CMD% "%PY_SCRIPT%" --mode tk --html "%HTML_FILE%" --data-dir "%VM_DIR%" --disk "%VM_DISK%"%REST_ARGS%
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [IsoVM] Huom: Python Tk -tila vaatii valinnaisen paketin: pip install wasmtime
    echo [IsoVM] Vaihtoehtoisesti kayta selain/moni-OS-tilaa: isovm --web
)
exit /b %RC%
:cmd_gui_missing
echo [IsoVM] Virhe: GUI-tila vaatii natiivin isovm.exe:n tai Python 3 + wasmtime -paketin.
echo [IsoVM] Voit avata offline-selainversion komennolla: isovm --html
exit /b 1

:cmd_headless
call :ensure_data_dir
set "_AFTER_COLLECT=:cmd_headless_run"
goto :collect_rest_args_main
:cmd_headless_run
if not "%HAS_NATIVE%"=="1" goto :cmd_headless_py
"%NATIVE_EXE%" run --headless --config "%VM_TOML%" --firmware "%APP_DIR%\images\fw_jump.bin" --kernel "%APP_DIR%\images\linux-rv64-Image" --initrd "%APP_DIR%\images\initramfs.cpio.gz" --disk "%VM_DISK%"%REST_ARGS%
exit /b %ERRORLEVEL%
:cmd_headless_py
if not "%HAS_PYTHON%"=="1" goto :cmd_headless_missing
if not exist "%PY_SCRIPT%" goto :cmd_headless_missing
echo [IsoVM] Natiivi isovm.exe ei ole asennettu. Kaynnistetaan Python headless-konsoli...
%PY_CMD% "%PY_SCRIPT%" --mode headless --html "%HTML_FILE%" --data-dir "%VM_DIR%" --disk "%VM_DISK%"%REST_ARGS%
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" (
    echo.
    echo [IsoVM] Huom: Python headless -tila vaatii valinnaisen paketin: pip install wasmtime
    echo [IsoVM] Vaihtoehtoisesti kayta selain/moni-OS-tilaa: isovm --web
)
exit /b %RC%
:cmd_headless_missing
echo [IsoVM] Virhe: Headless-tila vaatii natiivin isovm.exe:n tai Python 3 + wasmtime -paketin.
echo [IsoVM] Voit avata offline-selainversion komennolla: isovm --html
exit /b 1

:cmd_help
setlocal EnableDelayedExpansion
echo.
echo IsoVM ^(Hypermachine^) - Windows Launcher
echo =========================================
echo Kaytto / Usage:
echo   isovm                   Avaa interaktiivinen valikko / Open interactive menu
echo   isovm --menu            Avaa interaktiivinen valikko / Open interactive menu
echo   isovm --web [args]      Selain / Moni-OS -tila ^(Alpine + Ubuntu + Windows^)
echo   isovm --html            Avaa offline isovm.html selaimessa ^(0 Python, 0 .exe^)
echo   isovm --gui [args]      Graafinen 2D-ikkuna ^(natiivi isovm.exe tai Python Tk^)
echo   isovm --headless [args] Headless-sarjakonsoli ^(natiivi tai Python^)
echo   isovm --help            Nayta tama ohje / Show this help
echo.
echo Alikomennot / Subcommands:
echo   isovm info              Jarjestelmatiedot / System and VM info
echo   isovm extract --out DIR Pura Wasm ja Linux-kuvat / Extract guest images ^(Python^)
echo   isovm init [dir]        Alusta uusi VM-profiili / Initialize VM profile
echo   isovm disk ...          Luo tai tarkasta .isodisk / Manage .isodisk images
echo   isovm snapshot ...      Tarkasta .isosnap / Inspect snapshots ^(natiivi exe^)
echo   isovm windows ...       x86_64 Windows/QEMU -tyokalut ^(natiivi exe^)
echo   isovm run [args]        Kaynnista mukautetuilla parametreilla / Custom run
echo.
echo Tila / Status:
echo   Asennuskansio : !APP_DIR!
echo   Datakansio    : !DATA_DIR!
if "!HAS_NATIVE!"=="1" (
    echo   Natiivi exe   : Asennettu ^(!NATIVE_EXE!^)
) else (
    echo   Natiivi exe   : Ei asennettu ^(vain selain/Python^)
)
if "!HAS_PYTHON!"=="1" (
    echo   Python        : Saatavilla ^(!PY_CMD!^)
) else (
    echo   Python        : Ei loytynyt ^(offline HTML toimii silti^)
)
echo.
endlocal
exit /b 0

:cmd_forward
if not "%HAS_NATIVE%"=="1" goto :cmd_forward_py
if /i "%ARG1%"=="extract" goto :cmd_forward_py
if /i "%ARG1%"=="info" goto :cmd_forward_native_info
"%NATIVE_EXE%" %*
exit /b %ERRORLEVEL%

:cmd_forward_native_info
set "_AFTER_COLLECT=:cmd_forward_native_info_run"
goto :collect_rest_args_main
:cmd_forward_native_info_run
if "%HAS_CONFIG_ARG%"=="1" goto :cmd_forward_native_raw
if not exist "%VM_TOML%" goto :cmd_forward_native_raw
"%NATIVE_EXE%" --config "%VM_TOML%" info%REST_ARGS%
exit /b %ERRORLEVEL%
:cmd_forward_native_raw
"%NATIVE_EXE%" %*
exit /b %ERRORLEVEL%

:cmd_forward_py
if not "%HAS_PYTHON%"=="1" goto :cmd_forward_missing
if not exist "%PY_SCRIPT%" goto :cmd_forward_missing
if /i "%ARG1%"=="info" goto :py_forward_info
if /i "%ARG1%"=="extract" goto :py_forward_with_html
if /i "%ARG1%"=="run" goto :py_forward_with_html
if /i "%ARG1%"=="disk" goto :py_forward_raw
if /i "%ARG1%"=="init-disk" goto :py_forward_raw
if /i "%ARG1%"=="init" goto :py_forward_raw
setlocal EnableDelayedExpansion
echo [IsoVM] Alikomento "!ARG1!" vaatii valinnaisen natiivin isovm.exe -komponentin.
echo [IsoVM] Subcommand "!ARG1!" requires the optional native isovm.exe component.
echo [IsoVM] Asenna natiivi moottori IsoVM-asennusohjelmalla tai suorita: isovm --help
endlocal
exit /b 1

:cmd_forward_missing
setlocal EnableDelayedExpansion
echo [IsoVM] Alikomento "!ARG1!" vaatii natiivin isovm.exe:n tai Python 3:n.
echo [IsoVM] Subcommand "!ARG1!" requires native isovm.exe or Python 3.
echo [IsoVM] Offline-selainversio toimii aina komennolla: isovm --html
endlocal
exit /b 1

:py_forward_info
set "_AFTER_COLLECT=:py_forward_info_run"
goto :collect_rest_args_main
:py_forward_info_run
set "PY_EXTRA_ARGS="
if "%HAS_HTML_ARG%"=="0" if exist "%HTML_FILE%" set PY_EXTRA_ARGS=%PY_EXTRA_ARGS% --html "%HTML_FILE%"
if "%HAS_DATA_DIR_ARG%"=="0" set PY_EXTRA_ARGS=%PY_EXTRA_ARGS% --data-dir "%VM_DIR%"
%PY_CMD% "%PY_SCRIPT%" info%PY_EXTRA_ARGS%%REST_ARGS%
exit /b %ERRORLEVEL%

:py_forward_with_html
set "_AFTER_COLLECT=:py_forward_with_html_run"
goto :collect_rest_args_main
:py_forward_with_html_run
if "%HAS_HTML_ARG%"=="1" goto :py_forward_raw
if not exist "%HTML_FILE%" goto :py_forward_raw
%PY_CMD% "%PY_SCRIPT%" "%ARG1%" --html "%HTML_FILE%"%REST_ARGS%
exit /b %ERRORLEVEL%

:py_forward_raw
%PY_CMD% "%PY_SCRIPT%" %*
exit /b %ERRORLEVEL%

:: ============================================================================
:: Interactive Menu
:: ============================================================================

:menu
setlocal EnableDelayedExpansion
:menu_loop
cls
echo ============================================================================
echo   IsoVM ^(Hypermachine^) - Portable RISC-V ^& Multi-OS Virtual Machine
echo ============================================================================
echo   Asennuskansio : !APP_DIR!
echo   Datakansio    : !DATA_DIR!
if "!HAS_NATIVE!"=="1" (
    echo   Natiivi exe   : Asennettu
) else (
    echo   Natiivi exe   : Ei asennettu ^(vain selain/Python^)
)
if "!HAS_PYTHON!"=="1" (
    echo   Python        : Saatavilla ^(!PY_CMD!^)
) else (
    echo   Python        : Ei loytynyt ^(offline HTML toimii silti^)
)
if exist "!VM_DISK!" (
    echo   Levy          : Valmis ^(!VM_DISK!^)
) else (
    echo   Levy          : Luodaan kaynnistettaessa
)
echo ============================================================================
echo   Valitse kaynnistystapa ^(selain tai erillinen ikkuna^):
echo.
echo   [1] Avaa selaimessa ^(Selain / Moni-OS: Alpine RV64 + Ubuntu + Windows^)
echo   [2] Avaa erillisessa ikkunassa ^(2D GUI-ikkuna - natiivi isovm.exe tai Python Tk^)
echo   [3] Headless-sarjakonsoli ^(terminaali - natiivi tai Python^)
echo   [4] Offline HTML suoraan selaimessa ^(isovm.html, 0 Python / 0 .exe^)
echo   [5] Asetukset ja tyokalut
echo   [0] Lopeta
echo.
set "CHOICE="
set /p "CHOICE=Valinta [1]: "
if "!CHOICE!"=="" set "CHOICE=1"

if "!CHOICE!"=="1" goto :menu_web
if "!CHOICE!"=="2" goto :menu_gui
if "!CHOICE!"=="3" goto :menu_headless
if "!CHOICE!"=="4" goto :menu_html
if "!CHOICE!"=="5" goto :settings_menu
if "!CHOICE!"=="0" exit /b 0

echo.
echo Tuntematon valinta: "!CHOICE!"
pause
goto :menu_loop

:menu_web
echo.
call :ensure_data_dir
if "!HAS_PYTHON!"=="1" (
    if exist "!PY_SCRIPT!" (
        echo Kaynnistetaan Selain / Moni-OS -tila... ^(Sulje painamalla Ctrl+C^)
        !PY_CMD! "!PY_SCRIPT!" --mode web --html "!HTML_FILE!" --data-dir "!VM_DIR!" --disk "!VM_DISK!"
        if errorlevel 1 (
            echo.
            echo [IsoVM] Selain-tila paattyi virhekoodiin !ERRORLEVEL!.
            pause
        )
        goto :menu_loop
    )
)
if exist "!HTML_FILE!" (
    echo Python 3 ei loytynyt - avataan offline-selainversio isovm.html...
    start "" "!HTML_FILE!"
    timeout /t 2 /nobreak >nul 2>&1
    goto :menu_loop
)
echo [IsoVM] Virhe: isovm.py tai isovm.html ei loytynyt.
pause
goto :menu_loop

:menu_gui
echo.
call :ensure_data_dir
if "!HAS_NATIVE!"=="1" (
    echo Kaynnistetaan natiivi 2D GUI ^(isovm.exe^)...
    "!NATIVE_EXE!" run --config "!VM_TOML!" --firmware "!APP_DIR!\images\fw_jump.bin" --kernel "!APP_DIR!\images\linux-rv64-Image" --initrd "!APP_DIR!\images\initramfs.cpio.gz" --disk "!VM_DISK!"
    if errorlevel 1 (
        echo.
        echo [IsoVM] Natiivi GUI paattyi virhekoodiin !ERRORLEVEL!.
        pause
    )
    goto :menu_loop
)
if "!HAS_PYTHON!"=="1" (
    if exist "!PY_SCRIPT!" (
        echo Natiivi isovm.exe ei ole asennettu. Kaynnistetaan Python Tk 2D-ikkuna...
        !PY_CMD! "!PY_SCRIPT!" --mode tk --html "!HTML_FILE!" --data-dir "!VM_DIR!" --disk "!VM_DISK!"
        if errorlevel 1 (
            echo.
            echo [IsoVM] Python Tk -tila vaatii valinnaisen paketin: pip install wasmtime
            echo [IsoVM] Suositus: kayta valintaa [1] Selain / Moni-OS -tila.
            pause
        )
        goto :menu_loop
    )
)
echo [IsoVM] GUI-tila vaatii natiivin isovm.exe:n tai Python 3 + wasmtime -paketin.
echo [IsoVM] Kayta valintaa [4] avataksesi offline-selainversion.
pause
goto :menu_loop

:menu_headless
echo.
call :ensure_data_dir
if "!HAS_NATIVE!"=="1" (
    echo Kaynnistetaan natiivi headless-sarjakonsoli ^(Ctrl+A, x lopettaa^)...
    "!NATIVE_EXE!" run --headless --config "!VM_TOML!" --firmware "!APP_DIR!\images\fw_jump.bin" --kernel "!APP_DIR!\images\linux-rv64-Image" --initrd "!APP_DIR!\images\initramfs.cpio.gz" --disk "!VM_DISK!"
    if errorlevel 1 (
        echo.
        echo [IsoVM] Headless-tila paattyi virhekoodiin !ERRORLEVEL!.
    )
    pause
    goto :menu_loop
)
if "!HAS_PYTHON!"=="1" (
    if exist "!PY_SCRIPT!" (
        echo Natiivi isovm.exe ei ole asennettu. Kaynnistetaan Python headless-konsoli...
        !PY_CMD! "!PY_SCRIPT!" --mode headless --html "!HTML_FILE!" --data-dir "!VM_DIR!" --disk "!VM_DISK!"
        if errorlevel 1 (
            echo.
            echo [IsoVM] Python headless -tila vaatii valinnaisen paketin: pip install wasmtime
            echo [IsoVM] Suositus: kayta valintaa [1] Selain / Moni-OS -tila.
        )
        pause
        goto :menu_loop
    )
)
echo [IsoVM] Headless-tila vaatii natiivin isovm.exe:n tai Python 3 + wasmtime -paketin.
pause
goto :menu_loop

:menu_html
echo.
if exist "!HTML_FILE!" (
    echo Avataan "!HTML_FILE!" oletusselaimessa...
    start "" "!HTML_FILE!"
    timeout /t 2 /nobreak >nul 2>&1
    goto :menu_loop
)
echo [IsoVM] Virhe: isovm.html ei loytynyt polusta "!HTML_FILE!".
pause
goto :menu_loop

:: ============================================================================
:: Settings & Tools Submenu
:: ============================================================================

:settings_menu
cls
echo ============================================================================
echo   IsoVM - Asetukset ja tyokalut
echo ============================================================================
echo   Datakansio : !DATA_DIR!
echo   vm.toml    : !VM_TOML!
echo   Levy       : !VM_DISK!
echo ============================================================================
echo.
echo   [1] Muuta RAM-muistia vm.toml:ssa
echo   [2] Luo/alusta 16 GiB disk.isodisk
echo   [3] Nayta jarjestelmatiedot ^(info^)
echo   [4] Tarkista x86_64/QEMU-tuki ^(setup-x86.ps1^)
echo   [5] Avaa datakansio Resurssienhallinnassa
echo   [0] Takaisin
echo.
set "SUBCHOICE="
set /p "SUBCHOICE=Valinta [0]: "
if "!SUBCHOICE!"=="" set "SUBCHOICE=0"

if "!SUBCHOICE!"=="1" goto :settings_ram
if "!SUBCHOICE!"=="2" goto :settings_disk
if "!SUBCHOICE!"=="3" goto :settings_info
if "!SUBCHOICE!"=="4" goto :settings_x86
if "!SUBCHOICE!"=="5" goto :settings_explorer
if "!SUBCHOICE!"=="0" goto :menu_loop

echo.
echo Tuntematon valinta: "!SUBCHOICE!"
pause
goto :settings_menu

:settings_ram
echo.
call :ensure_data_dir_dirs_and_toml
if not exist "!VM_TOML!" (
    echo [IsoVM] Virhe: vm.toml ei loytynyt eika sita voitu luoda polkuun "!VM_TOML!".
    pause
    goto :settings_menu
)
echo Nykyinen RAM-asetus tiedostossa "!VM_TOML!":
findstr /i /r "^ram_mb" "!VM_TOML!" 2>nul
echo.
set "NEW_RAM="
set /p "NEW_RAM=Uusi RAM-muisti MiB tai auto ^(puolet koneen muistista; esim. auto, 1024, 4096; tyhja peruuttaa^): "
if "!NEW_RAM!"=="" goto :settings_menu

if /i "!NEW_RAM!"=="auto" (
    set RAM_TOML_VAL="auto"
    call :write_ram_to_toml
    if errorlevel 1 (
        echo [IsoVM] Virhe: vm.toml -tiedoston paivitys epaonnistui.
    ) else (
        echo [IsoVM] Paivitetty / Updated: ram_mb = "auto" ^(puolet koneen muistista^)
    )
    pause
    goto :settings_menu
)

set /a "RAM_NUM=0"
set /a "RAM_NUM=!NEW_RAM!" 2>nul
if not "!RAM_NUM!"=="!NEW_RAM!" (
    echo [IsoVM] Virheellinen numero: "!NEW_RAM!". Anna auto tai kokonaisluku valilta 64 - 32768.
    pause
    goto :settings_menu
)
if !RAM_NUM! LSS 64 (
    echo [IsoVM] RAM-muistin on oltava vahintaan 64 MiB.
    pause
    goto :settings_menu
)
if !RAM_NUM! GTR 32768 (
    echo [IsoVM] RAM-muisti voi olla enintaan 32768 MiB.
    pause
    goto :settings_menu
)

set "RAM_TOML_VAL=!NEW_RAM!"
call :write_ram_to_toml
if errorlevel 1 (
    echo [IsoVM] Virhe: vm.toml -tiedoston paivitys epaonnistui.
) else (
    echo [IsoVM] Paivitetty / Updated: ram_mb = !NEW_RAM!
)
pause
goto :settings_menu

:write_ram_to_toml
powershell -NoProfile -Command "$p=$env:VM_TOML; $val=$env:RAM_TOML_VAL; $nl=[Environment]::NewLine; $c=[System.IO.File]::ReadAllText($p); $line='ram_mb = ' + $val; if ($c -match '(?m)^[ \t]*ram_mb\s*=') { $c=(New-Object regex('(?m)^[ \t]*ram_mb\s*=[^\r\n]*')).Replace($c, $line, 1) } elseif ($c -match '(?m)^[ \t]*\[vm\][ \t]*(?:\r?\n|$)') { $c=(New-Object regex('(?m)^([ \t]*\[vm\][ \t]*)(?:\r?\n|$)')).Replace($c, ('$1' + $nl + $line + $nl), 1) } else { $c='[vm]' + $nl + $line + $nl + $nl + $c }; [System.IO.File]::WriteAllText($p, $c, (New-Object System.Text.UTF8Encoding($false)))"
exit /b !ERRORLEVEL!

:settings_disk
echo.
call :ensure_data_dir_dirs_and_toml
if exist "!VM_DISK!" (
    echo Levy on jo olemassa: "!VM_DISK!"
    set "CONFIRM_DISK="
    set /p "CONFIRM_DISK=Haluatko varmasti alustaa levyn uudelleen ^(kaikki tiedot katoavat^)? [k/E]: "
    if /i not "!CONFIRM_DISK!"=="k" (
        if /i not "!CONFIRM_DISK!"=="y" (
            echo Peruutettu.
            pause
            goto :settings_menu
        )
    )
)
if "!HAS_NATIVE!"=="1" (
    echo Luodaan 16 GiB sparse .isodisk natiivilla isovm.exe:lla...
    "!NATIVE_EXE!" disk create "!VM_DISK!" --size-gb 16
    if errorlevel 1 (
        echo [IsoVM] Virhe levyn luonnissa!
    ) else (
        echo [IsoVM] Valmis: "!VM_DISK!"
    )
    pause
    goto :settings_menu
)
if "!HAS_PYTHON!"=="1" (
    if exist "!PY_SCRIPT!" (
        echo Luodaan 16 GiB sparse .isodisk Pythonilla...
        !PY_CMD! "!PY_SCRIPT!" disk create "!VM_DISK!" --size-gb 16 --force
        if errorlevel 1 (
            echo [IsoVM] Virhe levyn luonnissa Pythonilla!
        ) else (
            echo [IsoVM] Valmis: "!VM_DISK!"
        )
        pause
        goto :settings_menu
    )
)
echo [IsoVM] Levyn luonti komentorivilta vaatii natiivin isovm.exe:n tai Python 3:n.
echo [IsoVM] Offline-selainversio isovm.html luo muistilevyn automaattisesti selaimessa.
pause
goto :settings_menu

:settings_info
echo.
call :ensure_data_dir_dirs_and_toml
echo === IsoVM Jarjestelmatiedot ===
echo Asennuskansio : !APP_DIR!
echo Datakansio    : !DATA_DIR!
echo Konfiguraatio : !VM_TOML!
echo Levy          : !VM_DISK!
echo.
if "!HAS_NATIVE!"=="1" (
    echo --- Natiivi moottori ^(isovm.exe info^) ---
    if exist "!VM_TOML!" (
        "!NATIVE_EXE!" info --config "!VM_TOML!"
    ) else (
        "!NATIVE_EXE!" info
    )
    echo.
)
if "!HAS_PYTHON!"=="1" (
    if exist "!PY_SCRIPT!" (
        echo --- Python-kaynnistin ^(isovm.py info^) ---
        if exist "!HTML_FILE!" (
            !PY_CMD! "!PY_SCRIPT!" info --html "!HTML_FILE!" --data-dir "!VM_DIR!"
        ) else (
            !PY_CMD! "!PY_SCRIPT!" info --data-dir "!VM_DIR!"
        )
        echo.
    )
)
pause
goto :settings_menu

:settings_x86
echo.
if exist "!SETUP_X86_PS1!" (
    echo Suoritetaan x86_64/QEMU-tarkistus ^(!SETUP_X86_PS1!^)...
    powershell -NoProfile -ExecutionPolicy Bypass -File "!SETUP_X86_PS1!"
    echo.
) else if "!HAS_NATIVE!"=="1" (
    echo Suoritetaan isovm windows check...
    "!NATIVE_EXE!" windows check
    echo.
) else (
    echo [IsoVM] setup-x86.ps1 ei loytynyt polusta "!SETUP_X86_PS1!".
)
pause
goto :settings_menu

:settings_explorer
call :ensure_data_dir_dirs_and_toml
start "" explorer.exe "!DATA_DIR!"
goto :settings_menu

:: ============================================================================
:: Helper subroutines
:: ============================================================================

:detect_python
py -3 -c "import sys; assert sys.version_info[0] >= 3" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=py -3"
    set "HAS_PYTHON=1"
    exit /b 0
)
python -c "import sys; assert sys.version_info[0] >= 3" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=python"
    set "HAS_PYTHON=1"
    exit /b 0
)
python3 -c "import sys; assert sys.version_info[0] >= 3" >nul 2>&1
if not errorlevel 1 (
    set "PY_CMD=python3"
    set "HAS_PYTHON=1"
    exit /b 0
)
exit /b 1

:ensure_data_dir_dirs_and_toml
setlocal EnableDelayedExpansion
if not exist "!VM_DIR!\snapshots" mkdir "!VM_DIR!\snapshots" >nul 2>&1
if not exist "!VM_TOML!" (
    if exist "!APP_DIR!\vms\default\vm.toml" (
        copy /y "!APP_DIR!\vms\default\vm.toml" "!VM_TOML!" >nul 2>&1
    )
)
endlocal
exit /b 0

:ensure_data_dir
call :ensure_data_dir_dirs_and_toml
setlocal EnableDelayedExpansion
if not exist "!VM_DISK!" (
    if "!HAS_NATIVE!"=="1" (
        "!NATIVE_EXE!" disk create "!VM_DISK!" --size-gb 16 >nul 2>&1
    ) else if "!HAS_PYTHON!"=="1" (
        if exist "!PY_SCRIPT!" (
            !PY_CMD! "!PY_SCRIPT!" disk create "!VM_DISK!" --size-gb 16 >nul 2>&1
        )
    )
)
endlocal
exit /b 0

:collect_rest_args_main
set "REST_ARGS="
set "HAS_CONFIG_ARG=0"
set "HAS_DATA_DIR_ARG=0"
set "HAS_HTML_ARG=0"
shift
:collect_rest_args_loop
if not "%~1"=="" goto :collect_rest_args_add
if [%1]==[] goto %_AFTER_COLLECT%
:collect_rest_args_add
if /i "%~1"=="--config" set "HAS_CONFIG_ARG=1"
if /i "%~1"=="-c" set "HAS_CONFIG_ARG=1"
if /i "%~1"=="--data-dir" set "HAS_DATA_DIR_ARG=1"
if /i "%~1"=="--html" set "HAS_HTML_ARG=1"
set "_TOK=%~1"
if not defined _TOK goto :collect_rest_args_append
if /i "%_TOK:~0,9%"=="--config=" set "HAS_CONFIG_ARG=1"
if /i "%_TOK:~0,11%"=="--data-dir=" set "HAS_DATA_DIR_ARG=1"
if /i "%_TOK:~0,7%"=="--html=" set "HAS_HTML_ARG=1"
:collect_rest_args_append
set REST_ARGS=%REST_ARGS% %1
shift
goto :collect_rest_args_loop
