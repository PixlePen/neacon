/*
 * NeaconAgentService.exe – Windows-Dienst für den Neacon Agent (Nolden.Tech)
 *
 * Startet "python.exe -m app.agent run --service" aus dem Programmordner, startet ihn nach
 * einem Absturz neu (mit wachsender Pause) und beendet ihn beim Dienst-Stopp sauber über ein
 * benanntes Ereignis. Nach 20 s ohne Reaktion wird der Prozess hart beendet.
 *
 * Aufruf ohne Argumente: durch den Dienststeuerungs-Manager (SCM).
 */
#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <wchar.h>

#define SERVICE_NAME L"NeaconAgent"
#define STOP_EVENT     L"Local\\NeaconAgentStop"
#define SHUTDOWN_EVENT L"Local\\NeaconAgentShutdown"   /* gesetzt, wenn Windows herunterfährt/neu startet */
#define SUSPEND_EVENT  L"Local\\NeaconAgentSuspend"    /* Ruhezustand/Energiesparen (auch Schnellstart) */

static SERVICE_STATUS        g_status;
static SERVICE_STATUS_HANDLE g_handle;
static HANDLE                g_stop_service;   /* Dienst soll enden */
static HANDLE                g_stop_child;     /* benanntes Ereignis für den Agenten */
static HANDLE                g_shutdown;       /* Grund: System fährt herunter */
static HANDLE                g_suspend;        /* Ruhezustand steht bevor (Auto-Reset) */

static void set_state(DWORD state, DWORD wait_hint) {
    g_status.dwCurrentState = state;
    g_status.dwWaitHint = wait_hint;
    g_status.dwControlsAccepted = (state == SERVICE_RUNNING) ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT) : 0;
    SetServiceStatus(g_handle, &g_status);
}

static DWORD WINAPI control(DWORD ctrl, DWORD type, LPVOID data, LPVOID ctx) {
    (void)data; (void)ctx;
    if (ctrl == SERVICE_CONTROL_POWEREVENT) {
        if (type == PBT_APMSUSPEND) {
            SetEvent(g_suspend);
            Sleep(4000);            /* dem Agenten kurz Zeit geben, den Server zu informieren */
        }
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_PRESHUTDOWN || ctrl == SERVICE_CONTROL_SHUTDOWN) SetEvent(g_shutdown);
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN || ctrl == SERVICE_CONTROL_PRESHUTDOWN) {
        set_state(SERVICE_STOP_PENDING, 25000);
        SetEvent(g_stop_child);
        SetEvent(g_stop_service);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void program_dir(wchar_t *out, DWORD n) {
    GetModuleFileNameW(NULL, out, n);
    wchar_t *slash = wcsrchr(out, L'\\');
    if (slash) *slash = 0;
}

static BOOL start_child(PROCESS_INFORMATION *pi) {
    wchar_t dir[MAX_PATH], cmd[MAX_PATH * 2];
    program_dir(dir, MAX_PATH);
    swprintf(cmd, MAX_PATH * 2, L"\"%ls\\python.exe\" -I -m app.agent run --service", dir);
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    ZeroMemory(pi, sizeof *pi);
    SetEnvironmentVariableW(L"NEACON_AGENT_STOP_EVENT", STOP_EVENT);
    SetEnvironmentVariableW(L"NEACON_AGENT_SHUTDOWN_EVENT", SHUTDOWN_EVENT);
    SetEnvironmentVariableW(L"NEACON_AGENT_SUSPEND_EVENT", SUSPEND_EVENT);
    SetEnvironmentVariableW(L"PYTHONDONTWRITEBYTECODE", L"1");
    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    return CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, dir, &si, pi);
}

static void WINAPI service_main(DWORD argc, LPWSTR *argv) {
    (void)argc; (void)argv;
    g_handle = RegisterServiceCtrlHandlerExW(SERVICE_NAME, control, NULL);
    if (!g_handle) return;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    set_state(SERVICE_START_PENDING, 5000);
    g_stop_service = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_stop_child = CreateEventW(NULL, TRUE, FALSE, STOP_EVENT);
    g_shutdown = CreateEventW(NULL, TRUE, FALSE, SHUTDOWN_EVENT);
    g_suspend = CreateEventW(NULL, FALSE, FALSE, SUSPEND_EVENT);
    set_state(SERVICE_RUNNING, 0);

    DWORD pause_ms = 5000;
    for (;;) {
        PROCESS_INFORMATION pi;
        ResetEvent(g_stop_child);
        if (!start_child(&pi)) {
            if (WaitForSingleObject(g_stop_service, 30000) == WAIT_OBJECT_0) break;
            continue;
        }
        DWORD started = GetTickCount();
        HANDLE waits[2] = {pi.hProcess, g_stop_service};
        DWORD r = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
        if (r == WAIT_OBJECT_0 + 1) {               /* Dienst-Stopp: Agent sauber beenden */
            if (WaitForSingleObject(pi.hProcess, 20000) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
            break;
        }
        /* Agent hat sich beendet → neu starten (wachsende Pause bei schnellem Absturz) */
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
        pause_ms = (GetTickCount() - started > 120000) ? 5000 : (pause_ms < 300000 ? pause_ms * 2 : 300000);
        if (WaitForSingleObject(g_stop_service, pause_ms) == WAIT_OBJECT_0) break;
    }
    set_state(SERVICE_STOPPED, 0);
}

int wmain(void) {
    SERVICE_TABLE_ENTRYW table[] = {{SERVICE_NAME, service_main}, {NULL, NULL}};
    if (!StartServiceCtrlDispatcherW(table)) {
        /* Direkt gestartet statt als Dienst */
        MessageBoxW(NULL, L"NeaconAgentService.exe ist der Windows-Dienst des Neacon Agent und wird von Windows gestartet.\n\n"
                          L"Status: Dienste (services.msc) → „Neacon Agent“.",
                    L"Neacon Agent", MB_ICONINFORMATION);
        return 1;
    }
    return 0;
}
