/*
 * Neacon.exe – schlanker Starter für die eingebettete Python-Laufzeit.
 *
 * Lädt python313.dll aus dem Programmordner und startet "python -m app.desktop".
 * Als eigene .exe trägt Neacon damit sein eigenes Icon, seine Versionsinfos und
 * erscheint in Taskleiste und Task-Manager als "Neacon" statt als "Python".
 */
#define WIN32_LEAN_AND_MEAN
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <shellapi.h>
#include <stdlib.h>

typedef int (*Py_MainFunc)(int, wchar_t **);

static void fail(const wchar_t *msg) {
    MessageBoxW(NULL, msg, L"Neacon \x2013 Startfehler", MB_ICONERROR | MB_OK);
}

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE hPrev, PWSTR cmdLine, int show) {
    (void)hInst; (void)hPrev; (void)cmdLine; (void)show;
    wchar_t exe[MAX_PATH * 4];
    DWORD n = GetModuleFileNameW(NULL, exe, (DWORD)(sizeof(exe) / sizeof(exe[0])));
    if (n == 0 || n >= sizeof(exe) / sizeof(exe[0])) { fail(L"Programmpfad konnte nicht ermittelt werden."); return 1; }
    wchar_t dir[MAX_PATH * 4];
    lstrcpynW(dir, exe, (int)(sizeof(dir) / sizeof(dir[0])));
    wchar_t *slash = wcsrchr(dir, L'\\');
    if (slash) *slash = 0;

    /* DLL-Suche auf den Programmordner beschränken (DLL-Hijacking vermeiden). */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
    SetDllDirectoryW(dir);
    SetCurrentDirectoryW(dir);

    wchar_t dll[MAX_PATH * 4];
    lstrcpynW(dll, dir, (int)(sizeof(dll) / sizeof(dll[0])));
    lstrcatW(dll, L"\\python313.dll");
    HMODULE py = LoadLibraryExW(dll, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!py) { fail(L"python313.dll wurde nicht gefunden.\nBitte Neacon neu installieren."); return 1; }
    Py_MainFunc py_main = (Py_MainFunc)(void *)GetProcAddress(py, "Py_Main");
    if (!py_main) { fail(L"Die Python-Laufzeit ist beschädigt.\nBitte Neacon neu installieren."); return 1; }

    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) { fail(L"Befehlszeile konnte nicht gelesen werden."); return 1; }

    /* Neacon.exe [-B -m app.desktop] <Nutzerargumente> */
    int extra = 3;
    wchar_t **args = (wchar_t **)calloc((size_t)(argc + extra + 1), sizeof(wchar_t *));
    if (!args) return 1;
    args[0] = exe;
    args[1] = L"-B";              /* keine .pyc in den Programmordner schreiben */
    args[2] = L"-m";
    args[3] = L"app.desktop";
    for (int i = 1; i < argc; ++i) args[i + extra] = argv[i];
    int rc = py_main(argc + extra, args);
    LocalFree(argv);
    free(args);
    return rc;
}
