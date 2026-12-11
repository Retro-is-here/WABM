@echo off


setlocal


set "SDK=%IDA_SDK%"
if "%SDK%"=="" set "SDK=C:\idasdk94"
if not exist "%SDK%" set "SDK=C:\idasdk"
if not exist "%SDK%" set "SDK=C:\ida-sdk"
if not exist "%SDK%" (
    echo [!] IDA SDK not found. Set IDA_SDK to the SDK root.
    exit /b 1
)

set "INC=%SDK%\include"
if not exist "%INC%\ida.hpp" set "INC=%SDK%\src\include"
if not exist "%INC%\ida.hpp" (
    echo [!] ida.hpp not found under %SDK%
    exit /b 1
)


set "LIBDIR="
for %%D in (
    "%SDK%\src\lib\x64_win_64"
    "%SDK%\lib\x64_win_64"
    "%SDK%\src\lib\x64_win_vc_64"
    "%SDK%\lib\x64_win_vc_64"
    "%SDK%\src\lib\x64_win_vc"
    "%SDK%\lib\x64_win_vc"
) do (
    if not defined LIBDIR if exist "%%~D\ida.lib" set "LIBDIR=%%~D"
)
if "%LIBDIR%"=="" (
    for /f "delims=" %%F in ('dir /s /b "%SDK%\ida.lib" 2^>nul') do (
        echo %%F | findstr /i "x64_win" >nul
        if not errorlevel 1 for %%D in ("%%~dpF.") do set "LIBDIR=%%~fD"
    )
)
if "%LIBDIR%"=="" (
    echo [!] 64-bit Windows ida.lib not found under %SDK%
    exit /b 1
)

if defined VSCMD_ARG_TGT_ARCH if /I not "%VSCMD_ARG_TGT_ARCH%"=="x64" (
    echo [!] This project targets x64 IDA. Open the x64 Native Tools Command Prompt.
    exit /b 1
)

where cl >nul 2>nul
if errorlevel 1 (
    echo [!] cl.exe not found. Open x64 Native Tools Command Prompt for VS 2022.
    exit /b 1
)

echo SDK    : %SDK%
echo include: %INC%
echo lib    : %LIBDIR%
echo target : winapi_behavior_mapper.dll
echo.

cl /nologo /std:c++17 /EHsc /W3 /O2 /MT /LD ^
   /D__NT__ /D__X64__ /D__EA64__ ^
   /I"%INC%" /Isrc ^
   src\wabm_ida.cpp src\wabm_core.cpp src\wabm_tables.cpp ^
   /Fe:winapi_behavior_mapper.dll ^
   /link /LIBPATH:"%LIBDIR%" ida.lib Shell32.lib

if errorlevel 1 (
    echo.
    echo [!] Build failed - see the errors above.
    exit /b 1
)

if not exist "winapi_behavior_mapper.dll" (
    echo [!] Linker returned success but the DLL was not created.
    exit /b 1
)

echo.
echo done  : %CD%\winapi_behavior_mapper.dll


if not defined APPDATA (
    echo next  : copy the DLL manually into IDA's plugins directory.
    exit /b 0
)
set "PLUGDIR=%APPDATA%\Hex-Rays\IDA Pro\plugins"
if not exist "%PLUGDIR%" mkdir "%PLUGDIR%" 2>nul
if exist "%PLUGDIR%" (
    copy /y "winapi_behavior_mapper.dll" "%PLUGDIR%\winapi_behavior_mapper.dll" >nul
    if errorlevel 1 (
        echo [!] Could not copy automatically. Copy the DLL into:
        echo     %PLUGDIR%
    ) else (
        echo copied: %PLUGDIR%\winapi_behavior_mapper.dll
        echo next  : restart IDA Pro 9.4 and run Ctrl+Shift+W
    )
) else (
    echo [!] Could not create IDA plugin directory:
    echo     %PLUGDIR%
)
echo guide : BUILD_FA.md
endlocal
