/* Helpers for the synchronous CLI examples. The Talos ABI takes UTF-8. */
#ifndef TALOS_EXAMPLE_H
#define TALOS_EXAMPLE_H
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#endif

static inline const char *talos_example_state_dir(void) {
#ifdef _WIN32
    /* getenv uses the active ANSI code page and may silently replace characters. */
    wchar_t path[32768];
    static char utf8[3 * 32768];
    SetLastError(ERROR_SUCCESS);
    DWORD n = GetEnvironmentVariableW(L"TALOS_STATE_DIR", path, 32768);
    if (!n) {
        DWORD error = GetLastError();
        if (error == ERROR_ENVVAR_NOT_FOUND || error == ERROR_SUCCESS) return "";
        exit(EXIT_FAILURE);
    }
    if (n >= 32768 || !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1,
                                           utf8, (int)sizeof(utf8), NULL, NULL))
        exit(EXIT_FAILURE);
    return utf8;
#else
    const char *value = getenv("TALOS_STATE_DIR");
    return value ? value : "";
#endif
}
#endif
