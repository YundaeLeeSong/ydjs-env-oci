@echo off
setlocal DisableDelayedExpansion

rem [Script Header]
rem
rem Focused Windows Command Prompt (cmd.exe) wizard that installs the Oracle
rem Cloud Infrastructure (OCI) CLI strictly via Windows Package Manager
rem (winget), refreshes PATH inside the active session, guides both first-time
rem OCI newcomers and existing users through step-by-step Console UI navigation
rem and one-time IAM API signing key setup (oci setup bootstrap with manual
rem oci setup config fallback), and verifies permanent passwordless CLI access.
rem
rem Usage:
rem   .\scripts\vm-oci.bat              Interactive guided install, onboarding, and bootstrap
rem   .\scripts\vm-oci.bat --check      Non-interactive status diagnostic only
rem   .\scripts\vm-oci.bat --no-launch  Complete setup without auto-launching ydjs-oci
rem   .\scripts\vm-oci.bat --help       Display usage and workflow summary

title OCI CLI Installer (winget) and IAM Bootstrap

rem [ANSI Color Setup]
rem
rem Generates the ESC character dynamically via cmd prompt expansion so the
rem batch source remains pure printable ASCII with no raw control bytes.
set "ESC="
for /f "delims=" %%E in ('echo prompt $E^| cmd') do set "ESC=%%E"
set "C_RED=%ESC%[31m"
set "C_GRN=%ESC%[32m"
set "C_YLW=%ESC%[33m"
set "C_CYN=%ESC%[36m"
set "C_DIM=%ESC%[90m"
set "C_RST=%ESC%[0m"

rem [Global Configuration]
rem
rem Sets canonical winget package ID, official OCI URLs, config paths, and state.
set "MODE=interactive"
set "NO_LAUNCH=0"
if "%OCI_LAUNCHED_FROM_SCRIPT%"=="1" set "NO_LAUNCH=1"
set "SCRIPT_NAME=scripts\%~nx0"
set "WINGET_ID=Oracle.OCI-CLI"
for %%I in ("%~dp0..") do set "REPO_ROOT=%%~fI"
set "PYPROJECT_FILE=%REPO_ROOT%\pyproject.toml"
set "OCI_SIGNUP_URL=https://signup.oraclecloud.com/"
set "OCI_FREE_INFO_URL=https://www.oracle.com/cloud/free/"
set "OCI_CONSOLE_URL=https://cloud.oracle.com/"
set "OCI_CONFIG_FILE=%USERPROFILE%\.oci\config"
if defined OCI_CLI_CONFIG_FILE set "OCI_CONFIG_FILE=%OCI_CLI_CONFIG_FILE%"
for %%F in ("%OCI_CONFIG_FILE%") do set "OCI_CONFIG_DIR=%%~dpF"
if "%OCI_CONFIG_DIR:~-1%"=="\" set "OCI_CONFIG_DIR=%OCI_CONFIG_DIR:~0,-1%"
set "BOOTSTRAP_PORT=8181"
set "VERIFY_MAX=5"
set "VERIFY_WAIT_SEC=30"
set "OCI_BIN="
set "OCI_VERSION="
set "OCI_CONFIG_BROKEN=0"
set "BROKEN_KEY_PATH="
set "OCI_AUTH_OK=0"
set "BOOTSTRAP_PORT_BUSY=0"
set "BOOTSTRAP_PORT_PID="
set "IS_ADMIN=0"
set "HAS_WINGET=0"
set "HAS_PWSH=0"
set "EXIT_CODE=0"

rem [Argument Parsing]
rem
rem Supports arbitrary flag order via shift loop (--check, -c, --no-launch,
rem --help, -h, /?) so combined flags such as --check --no-launch work cleanly.
:Parse-Args
if "%~1"=="" goto :Args-Done
if /i "%~1"=="--help" goto :Show-Help
if /i "%~1"=="-h" goto :Show-Help
if /i "%~1"=="/?" goto :Show-Help
if /i "%~1"=="--check" set "MODE=check"
if /i "%~1"=="-c" set "MODE=check"
if /i "%~1"=="--no-launch" set "NO_LAUNCH=1"
shift
goto :Parse-Args
:Args-Done

goto :Main

rem ===========================================================================
rem Main Execution Flow
rem ===========================================================================
:Main
call :Print-Header
call :Step-Preflight

if /i "%MODE%"=="check" goto :Exit-Check-Mode

if defined OCI_BIN if "%OCI_AUTH_OK%"=="1" goto :Already-Ready-Menu

if defined OCI_BIN echo %C_GRN%[STEP 2/4] Install OCI CLI via winget - SKIPPED (v%OCI_VERSION% already installed)%C_RST%
if defined OCI_BIN echo.
if not defined OCI_BIN call :Step-Install
if "%EXIT_CODE%" NEQ "0" goto :Finish
if not defined OCI_BIN goto :Abort-Path-Restart

if "%OCI_AUTH_OK%"=="0" call :Step-Bootstrap
if "%EXIT_CODE%" NEQ "0" goto :Finish

call :Step-Verify
goto :Finish

rem ===========================================================================
rem [Help Output]
rem
rem Displays script arguments, winget install policy, onboarding scope, IAM
rem bootstrap fallback order, and check-mode exit codes.
rem ===========================================================================
:Show-Help
echo.
echo OCI CLI Installer and IAM Bootstrap (scripts\vm-oci.bat)
echo.
echo Usage:
echo   .\%SCRIPT_NAME%              Run guided winget install, IAM setup, and launch ydjs-oci
echo   .\%SCRIPT_NAME% --check      Inspect OCI CLI and IAM status without making changes
echo   .\%SCRIPT_NAME% --no-launch  Complete setup without prompting to launch ydjs-oci
echo   .\%SCRIPT_NAME% --help       Show this help screen
echo.
echo Installation Policy:
echo   winget only (Oracle.OCI-CLI official Windows MSI)
echo   Includes optional in-place winget source update retry on transient errors.
echo.
echo Onboarding and IAM Setup:
echo   - Supports brand-new OCI participants (Always Free signup walkthrough)
echo   - Supports existing OCI users (Console UI walkthrough to find Region/OCIDs)
echo   - Primary  : oci setup bootstrap (automatic RSA key upload via port %BOOTSTRAP_PORT%)
echo   - Fallback : oci setup config (manual OCIDs and Console API key upload)
echo.
echo Official OCI URLs:
echo   - Free Account Signup : %OCI_SIGNUP_URL%
echo   - Free Tier Overview  : %OCI_FREE_INFO_URL%
echo   - OCI Web Console     : %OCI_CONSOLE_URL%
echo.
echo Exit Codes (--check mode):
echo   0  OCI CLI installed and IAM authentication verified
echo   2  OCI CLI installed, IAM authentication not yet configured
echo   3  OCI CLI not installed
echo.
endlocal
exit /b 0

rem ===========================================================================
rem [Banner Printer]
rem
rem Renders a concise top banner explaining script scope.
rem ===========================================================================
:Print-Header
echo.
echo %C_CYN%========================================================================%C_RST%
echo %C_CYN%  OCI CLI Installer (winget) and Guided IAM Bootstrap%C_RST%
echo %C_DIM%  Flow: [1] Pre-Flight -^> [2] winget Install -^> [3] IAM Setup -^> [4] Verify%C_RST%
echo %C_CYN%========================================================================%C_RST%
echo.
goto :EOF

rem ===========================================================================
rem [Step 1 - Pre-Flight Environment Check]
rem
rem Inspects privilege level, winget availability, existing oci binary, local
rem OCI config file, and active IAM authentication status. Uses label branches
rem rather than parenthesized blocks so paths containing (x86) remain safe.
rem ===========================================================================
:Step-Preflight
echo %C_CYN%[STEP 1/4] Pre-Flight Environment Check%C_RST%
echo ------------------------------------------------------------------------

set "IS_ADMIN=0"
net session >nul 2>&1 && set "IS_ADMIN=1"

set "HAS_WINGET=0"
where winget >nul 2>&1 && set "HAS_WINGET=1"

set "HAS_PWSH=0"
where powershell >nul 2>&1 && set "HAS_PWSH=1"

call :Detect-Oci
call :Check-Broken-Config
call :Check-Oci-Auth

if "%IS_ADMIN%"=="1" goto :Preflight-Admin
echo   Privilege     : %C_YLW%Standard User%C_RST% (UAC prompts automatically if MSI runs)
goto :Preflight-Winget
:Preflight-Admin
echo   Privilege     : %C_GRN%Administrator%C_RST%

:Preflight-Winget
if "%HAS_WINGET%"=="1" goto :Preflight-Winget-Ok
echo   winget        : %C_RED%MISSING%C_RST% (required for installation)
goto :Preflight-Oci
:Preflight-Winget-Ok
echo   winget        : %C_GRN%READY%C_RST% (package: %WINGET_ID%)

:Preflight-Oci
if not defined OCI_BIN goto :Preflight-No-Oci
if defined OCI_VERSION echo   OCI CLI       : %C_GRN%INSTALLED%C_RST% (v%OCI_VERSION%)
if not defined OCI_VERSION echo   OCI CLI       : %C_GRN%INSTALLED%C_RST%
echo   OCI Path      : %OCI_BIN%
goto :Preflight-Config
:Preflight-No-Oci
echo   OCI CLI       : %C_YLW%NOT INSTALLED%C_RST%

:Preflight-Config
if not exist "%OCI_CONFIG_FILE%" goto :Preflight-Config-Missing
if "%OCI_CONFIG_BROKEN%"=="1" goto :Preflight-Config-Broken
echo   OCI Config    : %C_GRN%FOUND%C_RST% (%OCI_CONFIG_FILE%)
goto :Preflight-Auth
:Preflight-Config-Broken
echo   OCI Config    : %C_RED%BROKEN%C_RST% (missing key_file: %BROKEN_KEY_PATH%)
goto :Preflight-Auth
:Preflight-Config-Missing
echo   OCI Config    : %C_YLW%NOT FOUND%C_RST% (%OCI_CONFIG_FILE%)

:Preflight-Auth
if "%OCI_AUTH_OK%"=="1" goto :Preflight-Auth-Ok
echo   IAM Auth      : %C_YLW%NOT VERIFIED%C_RST%
echo.
goto :EOF
:Preflight-Auth-Ok
echo   IAM Auth      : %C_GRN%VERIFIED%C_RST% (permanent signed API access active)
echo.
goto :EOF

rem ===========================================================================
rem [Check-Mode Exit]
rem
rem Returns structured exit codes for automated or non-interactive checks.
rem ===========================================================================
:Exit-Check-Mode
if not defined OCI_BIN goto :Exit-Check-Missing
if "%OCI_AUTH_OK%"=="0" goto :Exit-Check-Unauth
echo %C_GRN%[STATUS] OCI CLI is installed and IAM authentication is active.%C_RST%
endlocal
exit /b 0

:Exit-Check-Missing
echo %C_YLW%[STATUS] OCI CLI is not installed. Run .\%SCRIPT_NAME% to install via winget and bootstrap.%C_RST%
endlocal
exit /b 3

:Exit-Check-Unauth
echo %C_YLW%[STATUS] OCI CLI is installed, but IAM auth is not configured. Run .\%SCRIPT_NAME% to bootstrap.%C_RST%
endlocal
exit /b 2

rem ===========================================================================
rem [Already-Ready Menu]
rem
rem Prevents overwriting a healthy OCI CLI and IAM setup while still offering
rem quick winget upgrade, additional profile setup, or starter CLI commands.
rem Honors --no-launch by defaulting to Option [2] instead of auto-launching.
rem ===========================================================================
:Already-Ready-Menu
echo %C_GRN%[OK] OCI CLI is already installed and permanently authenticated.%C_RST%
echo.
set "READY_DEFAULT=1"
if "%NO_LAUNCH%"=="1" set "READY_DEFAULT=2"
echo   Choose an action:
if "%NO_LAUNCH%"=="0" echo     [1] Launch OCI Control Plane Manager (uv run ydjs-oci) (Default)
if "%NO_LAUNCH%"=="1" echo     [1] Launch OCI Control Plane Manager (uv run ydjs-oci)
if "%NO_LAUNCH%"=="0" echo     [2] Show starter OCI commands and reference docs
if "%NO_LAUNCH%"=="1" echo     [2] Show starter OCI commands and reference docs (Default - --no-launch)
echo     [3] Upgrade OCI CLI via winget
echo     [4] Run IAM setup again (add another profile or rotate key)
echo     [Q] Quit
echo.
set "READY_CHOICE="
set /p "READY_CHOICE=Select [1/2/3/4/Q] (Enter for %READY_DEFAULT%): "
if "%READY_CHOICE%"=="" set "READY_CHOICE=%READY_DEFAULT%"
if /i "%READY_CHOICE%"=="1" goto :Ready-Launch-Manager
if /i "%READY_CHOICE%"=="2" goto :Ready-Show-Commands
if /i "%READY_CHOICE%"=="3" goto :Ready-Upgrade
if /i "%READY_CHOICE%"=="4" goto :Ready-Rebootstrap
if /i "%READY_CHOICE%"=="Q" goto :Finish
echo %C_YLW%[WARN] Unrecognized choice. Exiting without changes.%C_RST%
goto :Finish

:Ready-Launch-Manager
call :Launch-Oci-Manager "force"
goto :Finish

:Ready-Show-Commands
call :Print-Next-Commands
goto :Finish

:Ready-Upgrade
call :Upgrade-Oci-Winget
call :Print-Next-Commands
if "%NO_LAUNCH%"=="0" call :Launch-Oci-Manager
goto :Finish

:Ready-Rebootstrap
set "OCI_AUTH_OK=0"
call :Step-Bootstrap
if "%EXIT_CODE%"=="0" call :Step-Verify
goto :Finish

rem ===========================================================================
rem [Step 2 - Install OCI CLI Strictly via winget]
rem
rem Enforces winget (Oracle.OCI-CLI official Oracle Windows MSI) as the sole
rem installation mechanism. Offers a winget source update retry on transient
rem failures and refreshes PATH in-session so bootstrap runs without reopening
rem the Command Prompt window.
rem ===========================================================================
:Step-Install
echo %C_CYN%[STEP 2/4] Install OCI CLI via winget%C_RST%
echo ------------------------------------------------------------------------
if "%HAS_WINGET%"=="0" goto :Abort-Winget-Missing

echo   Package  : %WINGET_ID% (official Oracle Windows MSI via winget)
echo   Command  : winget install --id %WINGET_ID% -e --source winget
echo   Note     : Oracle's Windows MSI overwrites any prior OCI CLI install.
echo              Approve the Windows UAC prompt if it appears.
echo.

set "INSTALL_CONFIRM="
set /p "INSTALL_CONFIRM=Proceed with winget installation? [Y/n] (Enter for Y): "
if /i "%INSTALL_CONFIRM%"=="n" goto :Cancel-Install

:Run-Winget-Install
echo.
echo %C_CYN%[RUN] winget install --id "%WINGET_ID%" -e --source winget%C_RST%
winget install --id "%WINGET_ID%" -e --source winget --accept-package-agreements --accept-source-agreements
if %ERRORLEVEL% NEQ 0 goto :Winget-Failed

call :Refresh-Path
call :Detect-Oci
if not defined OCI_BIN goto :EOF
echo %C_GRN%[OK] OCI CLI v%OCI_VERSION% installed via winget.%C_RST%
echo %C_DIM%     Location: %OCI_BIN%%C_RST%
echo.
call :Prompt-Continue "Press [Enter] to continue to [STEP 3/4] OCI Onboarding and IAM Setup..."
goto :EOF

:Winget-Failed
echo.
echo %C_RED%[FAIL] winget installation returned a non-zero exit code.%C_RST%
echo   Common causes: stale winget index, UAC prompt declined, or offline network.
echo.
set "WINGET_RETRY="
set /p "WINGET_RETRY=[R]efresh winget sources and retry / [Q]uit (Enter for R): "
if "%WINGET_RETRY%"=="" set "WINGET_RETRY=R"
if /i "%WINGET_RETRY%"=="R" goto :Retry-Winget-Source
set "EXIT_CODE=1"
goto :EOF

:Retry-Winget-Source
echo %C_CYN%[RUN] winget source update%C_RST%
winget source update
goto :Run-Winget-Install

:Abort-Winget-Missing
echo %C_RED%[FAIL] winget (Windows Package Manager) was not found on this machine.%C_RST%
echo   This script uses winget exclusively for reliable MSI lifecycle management.
echo   Install 'App Installer' from the Microsoft Store, open a new Command Prompt,
echo   and run .\%SCRIPT_NAME% again.
set "EXIT_CODE=1"
goto :EOF

:Cancel-Install
echo %C_YLW%[INFO] Installation cancelled by user.%C_RST%
set "EXIT_CODE=1"
goto :EOF

rem ===========================================================================
rem [Post-Install PATH Restart Guidance]
rem
rem Shown only if winget reported success but oci.exe still did not resolve in
rem the current Command Prompt process after Registry PATH refresh.
rem ===========================================================================
:Abort-Path-Restart
echo.
echo %C_YLW%[ACTION REQUIRED] winget finished, but oci.exe is not visible in this window yet.%C_RST%
echo ------------------------------------------------------------------------
echo   Next steps:
echo     1. Close this Command Prompt window.
echo     2. Open a new Command Prompt window so Windows reloads system PATH.
echo     3. Run .\%SCRIPT_NAME% again - Step 2 will be skipped automatically
echo        and OCI onboarding / IAM setup (Step 3) will start immediately.
echo ------------------------------------------------------------------------
set "EXIT_CODE=2"
goto :Finish

rem ===========================================================================
rem [Step 3 - OCI Account Onboarding and Guided IAM API Key Setup]
rem
rem Supports both newcomers who do not yet have an OCI account and existing
rem users. Provides official URLs, optional browser launch, click-by-click OCI
rem Console UI navigation, port 8181 validation, automated oci setup bootstrap,
rem and full manual oci setup config fallback.
rem ===========================================================================
:Step-Bootstrap
echo %C_CYN%[STEP 3/4] OCI Account Onboarding and One-Time IAM Setup%C_RST%
echo ------------------------------------------------------------------------
echo   What this step does:
echo     - Connects your local OCI CLI to your Oracle Cloud Infrastructure
echo       account using a permanent RSA API signing key (%OCI_CONFIG_FILE%).
echo     - No OCI password is saved on your PC. After this ONE-TIME setup, all
echo       future oci CLI commands run directly from your terminal with no web
echo       login required.
echo.
echo   Do you already have an active Oracle Cloud Infrastructure (OCI) account?
echo     [1] Yes - I already have an OCI account (show Console UI steps ^& connect)
echo     [2] No  - I am new to OCI (show step-by-step Free Account signup guide)
echo     [3] Skip IAM setup for now and exit
echo.
set "ACCT_STATUS="
set /p "ACCT_STATUS=Select [1/2/3] (Enter for 1): "
if "%ACCT_STATUS%"=="" set "ACCT_STATUS=1"
if "%ACCT_STATUS%"=="1" goto :Choose-Auth-Method
if "%ACCT_STATUS%"=="2" goto :Guide-New-Account
if "%ACCT_STATUS%"=="3" goto :Skip-Bootstrap

echo %C_YLW%[WARN] Invalid selection. Proceeding with Option [1].%C_RST%
goto :Choose-Auth-Method

rem --- Newcomer Walkthrough: Creating an OCI Always Free Account ---
:Guide-New-Account
echo.
echo %C_CYN%========================================================================%C_RST%
echo %C_CYN%  New to OCI - Step-by-Step Always Free Account Creation Guide%C_RST%
echo %C_CYN%========================================================================%C_RST%
echo   Official Registration URL : %OCI_SIGNUP_URL%
echo   Free Tier Info Page       : %OCI_FREE_INFO_URL%
echo.
echo   Follow these screens in your web browser:
echo.
echo   [Screen 1 - Account Information]
echo     1. Open %OCI_SIGNUP_URL%
echo     2. Select your [Country/Territory], then enter [First Name], [Last Name],
echo        and a valid [Email] address (one OCI account per email).
echo     3. Complete the human verification box and click [Verify my email].
echo.
echo   [Screen 2 - Email Confirmation]
echo     4. Open the email titled "Confirm your Oracle cloud account" and click
echo        the verification link within 30 minutes.
echo.
echo   [Screen 3 - Password, Cloud Account Name, and Home Region]
echo     5. Create a password (min 8 chars: upper, lower, number, symbol).
echo     6. Choose a unique [Cloud Account Name] (also called your Tenancy Name).
echo        WRITE THIS NAME DOWN - you will type it whenever you sign in.
echo     7. Select your [Home Region] (for example US East Ashburn or US West
echo        Phoenix). IMPORTANT: Always Free VMs and databases must be created
echo        in your Home Region, and it CANNOT be changed after signup.
echo.
echo   [Screen 4 - Address and Identity Verification]
echo     8. Enter your address and payment card for identity verification.
echo        Note: Oracle does NOT charge an Always Free account unless you
echo        explicitly choose to upgrade to a paid "Pay As You Go" account.
echo     9. Accept the agreement and click [Start my free trial].
echo    10. Wait a few minutes for Oracle's welcome email confirming your account
echo        is provisioned and ready to open at %OCI_CONSOLE_URL%
echo %C_CYN%========================================================================%C_RST%
echo.
set "OPEN_SIGNUP="
set /p "OPEN_SIGNUP=Open %OCI_SIGNUP_URL% in your web browser now? [y/N] (Enter for N): "
if /i "%OPEN_SIGNUP%"=="y" start "" "%OCI_SIGNUP_URL%"
echo.
set "SIGNUP_DONE="
set /p "SIGNUP_DONE=Have you completed signup and received the welcome email? [y/N] (Enter for N): "
if /i "%SIGNUP_DONE%"=="y" goto :Choose-Auth-Method

echo.
echo %C_YLW%[INFO] Take your time finishing OCI account registration.%C_RST%
echo   Once your welcome email arrives, simply run .\%SCRIPT_NAME% again.
echo   Step 2 (winget install) will skip automatically and jump straight here.
set "EXIT_CODE=2"
goto :EOF

rem --- Select Automated Bootstrap vs. Manual Config ---
:Choose-Auth-Method
echo.
echo %C_CYN%--- Checking Readiness for Automated IAM Bootstrap ---%C_RST%
call :Check-Broken-Config
if "%OCI_CONFIG_BROKEN%"=="1" call :Repair-Broken-Config
if "%EXIT_CODE%" NEQ "0" goto :EOF
call :Check-Bootstrap-Port
if "%BOOTSTRAP_PORT_BUSY%"=="1" goto :Bootstrap-Port-Occupied
echo %C_GRN%  [OK] Local port %BOOTSTRAP_PORT% is free and ready for 'oci setup bootstrap'.%C_RST%
set "DEFAULT_BOOT=1"
goto :Prompt-Boot-Choice

:Bootstrap-Port-Occupied
echo %C_YLW%  [WARN] Local port %BOOTSTRAP_PORT% is currently in use (PID %BOOTSTRAP_PORT_PID%).%C_RST%
echo %C_YLW%         'oci setup bootstrap' needs port %BOOTSTRAP_PORT% for the local browser%C_RST%
echo %C_YLW%         callback. Free port %BOOTSTRAP_PORT% or choose Option [2] manual setup.%C_RST%
set "DEFAULT_BOOT=2"

:Prompt-Boot-Choice
echo.
echo   Choose how to connect your local CLI to OCI:
echo     [1] Automated Bootstrap - 'oci setup bootstrap' (Recommended)
echo         Opens one browser sign-in, generates your 2048-bit RSA API key,
echo         uploads the public key to OCI automatically, and writes config.
echo     [2] Manual Setup        - 'oci setup config' (Fallback)
echo         Paste User OCID + Tenancy OCID from OCI Console, generate key
echo         locally, and upload the .pem public key in Console UI.
echo     [3] Skip IAM setup for now and exit
echo.
set "BOOT_CHOICE="
set /p "BOOT_CHOICE=Select [1/2/3] (Enter for %DEFAULT_BOOT%): "
if "%BOOT_CHOICE%"=="" set "BOOT_CHOICE=%DEFAULT_BOOT%"

if "%BOOT_CHOICE%"=="1" goto :Run-Bootstrap-Auto
if "%BOOT_CHOICE%"=="2" goto :Run-Bootstrap-Manual
if "%BOOT_CHOICE%"=="3" goto :Skip-Bootstrap

echo %C_YLW%[WARN] Invalid selection. Defaulting to Option %DEFAULT_BOOT%.%C_RST%
if "%DEFAULT_BOOT%"=="1" goto :Run-Bootstrap-Auto
goto :Run-Bootstrap-Manual

:Skip-Bootstrap
echo %C_YLW%[INFO] Skipped IAM setup. Re-run .\%SCRIPT_NAME% whenever ready.%C_RST%
set "EXIT_CODE=2"
goto :EOF

rem --- Path 1: Thorough UI/UX Walkthrough for 'oci setup bootstrap' ---
:Run-Bootstrap-Auto
echo.
echo %C_CYN%========================================================================%C_RST%
echo %C_CYN%  UI/UX Walkthrough - Preparing for 'oci setup bootstrap'%C_RST%
echo %C_CYN%========================================================================%C_RST%
echo   PART A - Find Your Region Identifier in OCI Console (if unsure):
echo     1. Open the OCI Console URL : %OCI_CONSOLE_URL%
echo     2. Type your [Cloud Account Name] (Tenancy Name) and click [Next].
echo     3. Under "Oracle Cloud Infrastructure Direct Sign-In", enter your
echo        [User Name] (email) and [Password], then click [Sign In].
echo     4. Look at the top navigation bar (upper right, left of the Profile icon)
echo        and click the [Region dropdown] (e.g. "US East (Ashburn)").
echo     5. Click [Manage regions] at the bottom of that menu.
echo     6. Find the row marked "Home Region" and note its [Region Identifier]
echo        (format: ^<geo^>-^<city^>-^<num^>, shown in the Console table).
echo.
set "OPEN_CONSOLE_A="
set /p "OPEN_CONSOLE_A=Open %OCI_CONSOLE_URL% in your browser to check your Region first? [y/N] (Enter for N): "
if /i "%OPEN_CONSOLE_A%"=="y" start "" "%OCI_CONSOLE_URL%"

echo.
echo   PART B - What Happens Next (3 Simple Steps):
echo.
echo     Step 1 - Pick Your Region
echo       You will see a numbered region list and:
echo         Enter a region by index or name:
echo       -^> Type your [Region Identifier] or its list number, then Enter.
echo.
echo     Step 2 - Sign In Once in Your Browser
echo       Your browser opens https://login.^<region^>.oraclecloud.com/...
echo       (If it does not open, copy the link printed here into your browser.)
echo       -^> Enter [Cloud Account Name] -^> click [Next].
echo       -^> Enter [User Name] (email) and [Password] -^> click [Sign In]
echo          (plus MFA code if enabled).
echo       -^> When the browser says login succeeded, close that tab and return
echo          to this Command Prompt window.
echo.
echo     Step 3 - Set Private Key Passphrase (IMPORTANT - Typing Is Hidden)
echo       You will see:
echo         Enter a passphrase for your private key ("N/A" for no passphrase):
echo       -^> Nothing shows on screen as you type. This is normal.
echo       -^> Do NOT press empty Enter (it will keep repeating).
echo       -^> For NO passphrase (recommended for easy CLI use):
echo            1. Type exactly:  N/A   and press Enter.
echo            2. At "Repeat for confirmation:", type:  N/A   again ^& Enter.
echo       -^> Or type your own password twice to lock the key file.
echo.
echo     What Gets Saved on Your PC When Done:
echo       - Config file   : %OCI_CONFIG_FILE% (profile [DEFAULT])
echo       - Permanent key : %OCI_CONFIG_DIR%\sessions\DEFAULT\oci_api_key.pem
echo         (Oracle stores bootstrap keys under the "sessions\DEFAULT" folder,
echo          but this IS a permanent API signing key, not a temporary token.)
echo       - Note: If %OCI_CONFIG_FILE% already exists, oci asks for a new
echo         profile name. If you already have 3 API keys in OCI, oci lists
echo         existing fingerprints so you can paste an old one to replace it.
echo %C_CYN%========================================================================%C_RST%
echo.
call :Prompt-Continue "Ready? Press [Enter] to launch 'oci setup bootstrap'..."
echo %C_CYN%[RUN] "%OCI_BIN%" setup bootstrap%C_RST%
call "%OCI_BIN%" setup bootstrap
set "BOOT_ERR=%ERRORLEVEL%"
echo.
if "%BOOT_ERR%"=="0" goto :Bootstrap-Auto-Ok

echo %C_YLW%[WARN] 'oci setup bootstrap' exited with code %BOOT_ERR%.%C_RST%
echo   Common causes: port %BOOTSTRAP_PORT% blocked by firewall, browser closed before
echo   localhost:%BOOTSTRAP_PORT% redirect finished, or wrong Cloud Account Name / Region.
echo.
set "FALLBACK_MANUAL="
set /p "FALLBACK_MANUAL=Fall back to manual 'oci setup config' with full UI walkthrough? [Y/n] (Enter for Y): "
if /i "%FALLBACK_MANUAL%"=="n" goto :Bootstrap-Auto-Abort
goto :Run-Bootstrap-Manual

:Bootstrap-Auto-Ok
echo %C_GRN%[OK] 'oci setup bootstrap' completed and uploaded your API public key.%C_RST%
echo.
call :Prompt-Continue "Press [Enter] to continue to [STEP 4/4] Verification..."
goto :EOF

:Bootstrap-Auto-Abort
set "EXIT_CODE=1"
goto :EOF

rem --- Path 2: Thorough Click-by-Click UI/UX Walkthrough for 'oci setup config' ---
:Run-Bootstrap-Manual
echo.
echo %C_CYN%========================================================================%C_RST%
echo %C_CYN%  UI/UX Walkthrough - Manual Setup ('oci setup config')%C_RST%
echo %C_CYN%========================================================================%C_RST%
echo   PART A - Copy Three Values from the OCI Web Console (%OCI_CONSOLE_URL%):
echo     1. Sign in at %OCI_CONSOLE_URL% (Cloud Account Name -^> Next -^>
echo        User Name ^& Password -^> Sign In).
echo.
echo     2. Copy your [User OCID]:
echo        - Click the [Profile icon] (person icon, top-right corner).
echo        - Click [My profile] (or [User settings] on classic IAM view).
echo        - Under "User Information", find the "OCID" row and click [Copy].
echo.
echo     3. Copy your [Tenancy OCID]:
echo        - Click the [Profile icon] (top-right corner) again.
echo        - Click [Tenancy: ^<your_cloud_account_name^>].
echo        - Under "Tenancy Information", find "OCID" and click [Copy].
echo.
echo     4. Note your [Region Identifier]:
echo        - Click the [Region dropdown] (top bar, left of Profile icon).
echo        - Click [Manage regions] and copy your Home Region's
echo          [Region Identifier] from the table.
echo.
set "OPEN_CONSOLE_M="
set /p "OPEN_CONSOLE_M=Open %OCI_CONSOLE_URL% in your browser now? [y/N] (Enter for N): "
if /i "%OPEN_CONSOLE_M%"=="y" start "" "%OCI_CONSOLE_URL%"

echo.
echo   PART B - Exact Prompts During 'oci setup config':
echo     1. "Enter a location for your config" -^> Press Enter [%OCI_CONFIG_FILE%]
echo     2. "Enter a user OCID"                -^> Right-click to paste User OCID
echo     3. "Enter a tenancy OCID"             -^> Right-click to paste Tenancy OCID
echo     4. "Enter a region by index or name"  -^> Type Region Identifier ^& Enter
echo     5. "Generate a new RSA key pair?"     -^> Press Enter [Y]
echo     6. "Enter a directory for your keys"  -^> Press Enter [%OCI_CONFIG_DIR%]
echo     7. "Enter a name for your key"        -^> Press Enter [oci_api_key]
echo     8. "Enter a passphrase"               -^> Type N/A twice (typing is hidden,
echo                                              do NOT press empty Enter)
echo %C_CYN%========================================================================%C_RST%
echo.
call :Prompt-Continue "Ready? Press [Enter] to launch 'oci setup config'..."
echo %C_CYN%[RUN] "%OCI_BIN%" setup config%C_RST%
call "%OCI_BIN%" setup config
if %ERRORLEVEL% NEQ 0 goto :Manual-Config-Failed

echo.
echo %C_YLW%========================================================================%C_RST%
echo %C_YLW%  PART C - Final One-Time Public Key Upload in OCI Console UI%C_RST%
echo %C_YLW%========================================================================%C_RST%
echo   Your local config and RSA keys are saved, but OCI must receive your
echo   PUBLIC key once before it trusts commands from this computer:
echo.
echo     1. Go back to your OCI Console browser tab (%OCI_CONSOLE_URL%).
echo     2. Click the [Profile icon] (top-right corner).
echo     3. Click [My profile] (or [User settings]).
echo     4. In the left-hand menu (under "Tokens and keys" or "Resources"),
echo        click [API keys].
echo     5. Click the blue [Add API key] button.
echo     6. Select the radio button [Choose public key file].
echo     7. Click [select one...] and browse to this exact file:
echo          %OCI_CONFIG_DIR%\oci_api_key_public.pem
echo     8. Click the blue [Add] button at the bottom of the dialog.
echo     9. Click [Close] on the Configuration File Preview popup.
echo.
echo   (Tip: For least-privilege setups using a non-admin IAM service user,
echo    open Top-Left Hamburger Menu -^> Identity ^& Security -^> Domains /
echo    Users -^> click the user -^> API keys -^> Add API key.)
echo %C_YLW%========================================================================%C_RST%
echo.
call :Prompt-Continue "Press [Enter] AFTER clicking [Add] in OCI Console to run [STEP 4/4] Verification..."
goto :EOF

:Manual-Config-Failed
echo %C_RED%[FAIL] 'oci setup config' did not complete successfully.%C_RST%
set "EXIT_CODE=1"
goto :EOF

rem ===========================================================================
rem [Step 4 - Verify Permanent Headless IAM Authentication]
rem
rem Executes a read-only OCI IAM API call to prove signed requests succeed
rem without any browser login. Includes an in-place retry loop for manual uploads.
rem ===========================================================================
:Step-Verify
echo %C_CYN%[STEP 4/4] Verify Permanent IAM Authentication%C_RST%
echo ------------------------------------------------------------------------
echo %C_DIM%  Running: oci iam region-subscription list --output table%C_RST%
echo.

set "VERIFY_TRY=1"

:Step-Verify-Attempt
call "%OCI_BIN%" iam region-subscription list --output table
if %ERRORLEVEL% EQU 0 goto :Verify-Ok

if "%VERIFY_TRY%"=="%VERIFY_MAX%" goto :Verify-Failed
set /a "VERIFY_TRY+=1"
echo.
echo %C_YLW%[WAIT] Key not yet active in OCI IAM (propagation normally takes 1 to 3 min).%C_RST%
echo %C_DIM%       Waiting %VERIFY_WAIT_SEC% seconds before retry %VERIFY_TRY%/%VERIFY_MAX% (Ctrl+C to abort)...%C_RST%
timeout /t %VERIFY_WAIT_SEC% /nobreak >nul 2>&1
echo.
goto :Step-Verify-Attempt

:Verify-Failed
echo.
echo %C_RED%[FAIL] IAM verification did not succeed after %VERIFY_MAX% attempts.%C_RST%
echo   Troubleshooting checklist:
echo     1. Extended propagation: OCI IAM propagation can occasionally take up to
echo        5 minutes. Press [R] below to retry once more.
echo     2. Key exists in OCI Console and on disk: confirm your fingerprint is
echo        listed under %OCI_CONSOLE_URL% -^> Profile icon -^> My profile /
echo        User settings -^> Tokens and keys (or Resources) -^> API keys, AND
echo        confirm key_file in %OCI_CONFIG_FILE% exists on disk.
echo     3. Identity Domain / Region: confirm 'region' in %OCI_CONFIG_FILE% is a
echo        subscribed region (ideally your Home Region) and your user belongs to
echo        the Default Identity Domain (or a domain replicated to that region).
echo     4. Custom profile or clock skew: for non-[DEFAULT] profiles run
echo        'oci iam region-subscription list --profile ^<NAME^>', and confirm
echo        Windows date/time is synchronized within 5 minutes of UTC.
echo.
set "RETRY_CHOICE="
set /p "RETRY_CHOICE=[R]etry verification / [B]ootstrap again / [Q]uit (Enter for R): "
if "%RETRY_CHOICE%"=="" set "RETRY_CHOICE=R"
if /i "%RETRY_CHOICE%"=="R" goto :Step-Verify
if /i "%RETRY_CHOICE%"=="B" goto :Verify-Rebootstrap
set "EXIT_CODE=1"
goto :EOF

:Verify-Rebootstrap
call :Step-Bootstrap
if "%EXIT_CODE%"=="0" goto :Step-Verify
goto :EOF

:Verify-Ok
echo.
echo %C_GRN%[OK] Permanent IAM authentication verified with zero browser interaction.%C_RST%
set "OCI_AUTH_OK=1"
set "EXIT_CODE=0"
call :Print-Next-Commands
if "%NO_LAUNCH%"=="0" call :Launch-Oci-Manager
goto :EOF

rem ===========================================================================
rem [Next Commands Cheat Sheet]
rem
rem Prints universal starter commands suitable for both brand-new OCI users
rem (zero VMs yet) and experienced users managing existing instances.
rem ===========================================================================
:Print-Next-Commands
echo.
echo %C_CYN%========================================================================%C_RST%
echo %C_GRN%  Setup Complete - Ready for Local OCI Control%C_RST%
echo %C_CYN%========================================================================%C_RST%
echo   A. Interactive OCI Manager (Recommended):
echo      uv run ydjs-oci
echo      uv run ydjs-oci doctor
echo      uv run ydjs-oci audit
echo      uv run ydjs-oci audit --months 3
echo.
echo   B. Direct OCI CLI Account Checks (works even with zero VMs yet):
echo      oci iam region-subscription list --output table
echo      oci iam compartment list --compartment-id-in-subtree true --output table
echo.
echo   C. Guided Provisioning Order (VCN before VM):
echo      - Step 1 (Network) : uv run ydjs-oci vcn-create
echo      - Step 2 (Compute) : uv run ydjs-oci vm-create (tier-adaptive slots)
echo      - Or Console UI    : Open %OCI_CONSOLE_URL% -^> [Navigation menu] -^>
echo                           [Compute] -^> [Instances] -^> [Create instance]
echo                           (select an Always Free-eligible shape and save SSH key)
echo.
echo   D. Local Documentation:
echo      - Project Overview        : .\README.md
echo      - Architecture ^& Spec     : .\docs\ARCHITECTURE.md
echo      - Complete OCI CLI Manual : .\docs\ORACLE_CLOUD_INFRA.md
echo      - Setup ^& Recovery Guide  : .\docs\INSTRUCTIONS.md
echo      - Database Hosting Guide  : .\docs\DB-HOSTING.md
echo %C_CYN%========================================================================%C_RST%
echo.
goto :EOF

rem ===========================================================================
rem [Helper - Handoff to OCI Python Control Plane Manager]
rem
rem Redirects the user cleanly into uv run ydjs-oci after setup succeeds.
rem Skips automatic nesting when invoked as a child of ydjs-oci.
rem ===========================================================================
:Launch-Oci-Manager
if not exist "%PYPROJECT_FILE%" goto :Launch-Manager-Missing
where uv >nul 2>&1
if %ERRORLEVEL% NEQ 0 goto :Launch-Manager-No-Uv
if /i "%~1"=="force" goto :Launch-Manager-Exec
set "LAUNCH_PY="
set /p "LAUNCH_PY=Launch OCI Control Plane Manager (uv run ydjs-oci) now? [Y/n] (Enter for Y): "
if /i "%LAUNCH_PY%"=="n" goto :EOF

:Launch-Manager-Exec
echo.
echo %C_CYN%[HANDOFF] Launching: uv run --directory "%REPO_ROOT%" ydjs-oci%C_RST%
echo.
uv run --directory "%REPO_ROOT%" ydjs-oci
set "EXIT_CODE=%ERRORLEVEL%"
goto :EOF

:Launch-Manager-Missing
echo %C_YLW%[WARN] Project manifest not found at %PYPROJECT_FILE%.%C_RST%
goto :EOF

:Launch-Manager-No-Uv
echo %C_YLW%[WARN] 'uv' was not found on PATH, so ydjs-oci could not launch automatically.%C_RST%
echo   Install uv via winget: winget install --id astral-sh.uv -e --source winget
echo   Then run: uv run --directory "%REPO_ROOT%" ydjs-oci
goto :EOF

rem ===========================================================================
rem [Helper - Upgrade OCI CLI via winget]
rem
rem Upgrades Oracle.OCI-CLI cleanly, checks exit code, and refreshes PATH.
rem ===========================================================================
:Upgrade-Oci-Winget
if "%HAS_WINGET%"=="0" goto :Upgrade-No-Winget
echo %C_CYN%[RUN] Upgrading %WINGET_ID% via winget...%C_RST%
winget upgrade --id "%WINGET_ID%" -e --source winget --accept-package-agreements --accept-source-agreements
set "UPG_RC=%ERRORLEVEL%"
call :Refresh-Path
call :Detect-Oci
if "%UPG_RC%" NEQ "0" goto :Upgrade-NonZero
if defined OCI_BIN echo %C_GRN%[OK] Active OCI CLI version: v%OCI_VERSION%%C_RST%
goto :EOF

:Upgrade-NonZero
echo %C_YLW%[WARN] winget upgrade exited with code %UPG_RC% (already up to date or transient error).%C_RST%
if defined OCI_BIN echo %C_DIM%       Active OCI CLI version remains: v%OCI_VERSION%%C_RST%
goto :EOF

:Upgrade-No-Winget
echo %C_YLW%[WARN] winget is not available. Skipping upgrade.%C_RST%
goto :EOF

rem ===========================================================================
rem [Helper - Refresh PATH in Active Session]
rem
rem Reloads Machine and User PATH values dynamically from Windows Registry into
rem the current cmd.exe process so newly installed winget binaries resolve with
rem zero hardcoded vendor installation directories.
rem ===========================================================================
:Refresh-Path
if "%HAS_PWSH%"=="0" goto :Refresh-Path-Reg
set "TMP_PATH_FILE=%TEMP%\oci_refreshed_path.txt"
powershell -NoProfile -Command "$m=[Environment]::GetEnvironmentVariable('Path','Machine'); $u=[Environment]::GetEnvironmentVariable('Path','User'); if ($m -and $u) { $m + ';' + $u } elseif ($m) { $m } else { $u }" > "%TMP_PATH_FILE%" 2>nul
if not exist "%TMP_PATH_FILE%" goto :Refresh-Path-Reg
set "NEW_PATH="
for /f "usebackq delims=" %%P in ("%TMP_PATH_FILE%") do set "NEW_PATH=%%P"
del /f /q "%TMP_PATH_FILE%" >nul 2>&1
if defined NEW_PATH set "PATH=%NEW_PATH%"
goto :EOF

:Refresh-Path-Reg
set "REG_M_PATH="
set "REG_U_PATH="
for /f "tokens=2,*" %%A in ('reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment" /v Path 2^>nul') do set "REG_M_PATH=%%B"
for /f "tokens=2,*" %%A in ('reg query "HKCU\Environment" /v Path 2^>nul') do set "REG_U_PATH=%%B"
if defined REG_M_PATH if defined REG_U_PATH set "PATH=%REG_M_PATH%;%REG_U_PATH%"
if defined REG_M_PATH if not defined REG_U_PATH set "PATH=%REG_M_PATH%"
if not defined REG_M_PATH if defined REG_U_PATH set "PATH=%REG_U_PATH%"
goto :EOF

rem ===========================================================================
rem [Helper - Detect OCI Binary and Version]
rem
rem Locates oci dynamically via OCI_CLI_BIN, active PATH, or refreshed Registry
rem PATH, and captures --version via a temp file so parentheses in Windows paths
rem never break cmd.exe for /f parsing.
rem ===========================================================================
:Detect-Oci
set "OCI_BIN="
set "OCI_VERSION="
if defined OCI_CLI_BIN if exist "%OCI_CLI_BIN%" set "OCI_BIN=%OCI_CLI_BIN%"
if not defined OCI_BIN for /f "delims=" %%I in ('where oci 2^>nul') do if not defined OCI_BIN set "OCI_BIN=%%I"
if not defined OCI_BIN call :Refresh-Path
if not defined OCI_BIN for /f "delims=" %%I in ('where oci 2^>nul') do if not defined OCI_BIN set "OCI_BIN=%%I"

if not defined OCI_BIN goto :EOF
set "TMP_VER_FILE=%TEMP%\oci_cli_version.txt"
"%OCI_BIN%" --version > "%TMP_VER_FILE%" 2>nul
if not exist "%TMP_VER_FILE%" goto :EOF
for /f "usebackq delims=" %%V in ("%TMP_VER_FILE%") do if not defined OCI_VERSION set "OCI_VERSION=%%V"
del /f /q "%TMP_VER_FILE%" >nul 2>&1
goto :EOF

rem ===========================================================================
rem [Helper - Detect Broken OCI Config Referencing Deleted Key]
rem
rem Parses key_file entries in %USERPROFILE%\.oci\config because oci.exe
rem crashes on startup (even for oci setup bootstrap) if a referenced .pem
rem private key file was deleted from disk.
rem ===========================================================================
:Check-Broken-Config
set "OCI_CONFIG_BROKEN=0"
set "BROKEN_KEY_PATH="
if not exist "%OCI_CONFIG_FILE%" goto :EOF
for /f "usebackq tokens=1,* delims==" %%K in ("%OCI_CONFIG_FILE%") do call :Validate-Config-KeyLine "%%K" "%%L"
goto :EOF

:Validate-Config-KeyLine
set "_RAW_KEY_NAME="
for /f "tokens=* delims= " %%A in ("%~1") do set "_RAW_KEY_NAME=%%A"
:Trim-KeyName-Right
if not defined _RAW_KEY_NAME goto :EOF
if not "%_RAW_KEY_NAME:~-1%"==" " goto :Check-KeyName-Match
set "_RAW_KEY_NAME=%_RAW_KEY_NAME:~0,-1%"
goto :Trim-KeyName-Right
:Check-KeyName-Match
if /i not "%_RAW_KEY_NAME%"=="key_file" goto :EOF
set "_CHK_KEY="
for /f "tokens=* delims= " %%B in ("%~2") do set "_CHK_KEY=%%B"
:Trim-KeyVal-Right
if not defined _CHK_KEY goto :EOF
if not "%_CHK_KEY:~-1%"==" " goto :Check-KeyVal-Exists
set "_CHK_KEY=%_CHK_KEY:~0,-1%"
goto :Trim-KeyVal-Right
:Check-KeyVal-Exists
if "%_CHK_KEY:~0,2%"=="~\" set "_CHK_KEY=%USERPROFILE%\%_CHK_KEY:~2%"
if "%_CHK_KEY:~0,2%"=="~/" set "_CHK_KEY=%USERPROFILE%\%_CHK_KEY:~2%"
if exist "%_CHK_KEY%" goto :EOF
set "OCI_CONFIG_BROKEN=1"
set "BROKEN_KEY_PATH=%_CHK_KEY%"
goto :EOF

:Repair-Broken-Config
echo %C_YLW%  [WARN] Broken OCI config detected at %OCI_CONFIG_FILE%%C_RST%
echo %C_YLW%         It points to a missing key file: %BROKEN_KEY_PATH%%C_RST%
echo %C_YLW%         oci.exe crashes on startup until this stale config is moved.%C_RST%
echo.
set "FIX_CFG="
set /p "FIX_CFG=Move stale config to %OCI_CONFIG_FILE%.bak so setup can run cleanly? [Y/n] (Enter for Y): "
if /i "%FIX_CFG%"=="n" goto :Repair-Broken-Declined
move /y "%OCI_CONFIG_FILE%" "%OCI_CONFIG_FILE%.bak" >nul 2>&1
if %ERRORLEVEL% NEQ 0 goto :Repair-Broken-Failed
set "OCI_CONFIG_BROKEN=0"
set "BROKEN_KEY_PATH="
echo %C_GRN%  [OK] Backed up stale config to %OCI_CONFIG_FILE%.bak.%C_RST%
echo.
goto :EOF

:Repair-Broken-Declined
echo %C_RED%[FAIL] Cannot launch oci setup while %OCI_CONFIG_FILE% points to a deleted key.%C_RST%
set "EXIT_CODE=1"
goto :EOF

:Repair-Broken-Failed
echo %C_RED%[FAIL] Could not move %OCI_CONFIG_FILE%. Delete or rename it manually and retry.%C_RST%
set "EXIT_CODE=1"
goto :EOF

rem ===========================================================================
rem [Helper - Check Active OCI IAM Auth]
rem
rem Tests whether oci and %USERPROFILE%\.oci\config can authenticate cleanly.
rem ===========================================================================
:Check-Oci-Auth
set "OCI_AUTH_OK=0"
if not defined OCI_BIN goto :EOF
if not exist "%OCI_CONFIG_FILE%" goto :EOF
if "%OCI_CONFIG_BROKEN%"=="1" goto :EOF
call "%OCI_BIN%" iam region-subscription list >nul 2>&1
if %ERRORLEVEL% EQU 0 set "OCI_AUTH_OK=1"
goto :EOF

rem ===========================================================================
rem [Helper - Check Local Bootstrap Callback Port]
rem
rem Checks whether another process is listening on %BOOTSTRAP_PORT%, which is
rem required by oci setup bootstrap for its one-time local browser callback.
rem ===========================================================================
:Check-Bootstrap-Port
set "BOOTSTRAP_PORT_BUSY=0"
set "BOOTSTRAP_PORT_PID="
for /f "tokens=5" %%A in ('netstat -ano ^<nul 2^>nul ^| findstr /C:":%BOOTSTRAP_PORT% " ^| findstr /C:"LISTENING"') do set "BOOTSTRAP_PORT_PID=%%A"
if defined BOOTSTRAP_PORT_PID set "BOOTSTRAP_PORT_BUSY=1"
goto :EOF

rem ===========================================================================
rem [Helper - Interactive Enter Checkpoint]
rem
rem Displays a clear stage-specific prompt and waits for the user to press
rem Enter before advancing so output is always readable and trackable.
rem ===========================================================================
:Prompt-Continue
set "_CONT="
set /p "_CONT=%C_CYN%%~1%C_RST% "
echo.
goto :EOF

rem ===========================================================================
rem [Exit Handler]
rem
rem Always prompts for Enter before exiting in interactive mode so the window
rem never closes abruptly, while non-interactive --check and --help exit cleanly.
rem ===========================================================================
:Finish
echo.
call :Prompt-Continue "Finished (exit code %EXIT_CODE%). Press [Enter] to exit..."
endlocal & exit /b %EXIT_CODE%
