// The app bundle may be discovered/reopened by LaunchServices. Fail closed
// unless the Python launcher supplied its private-home instrumentation.
#include <unistd.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
__attribute__((constructor)) static void guard(void) {
    const char *home = getenv("ARC_LAB_HOME");
    const char *shim = getenv("DYLD_INSERT_LIBRARIES");
    if (!home || !strstr(home, "/working/preservation-lab/profiles/") ||
        !shim || !strstr(shim, "/working/preservation-lab/arc_lab_shim.dylib") ||
        !getenv("ARC_LAB_LAUNCHER")) {
        fputs("Arc Offline Lab refuses a direct launch. Use scripts/arc_preservation_lab.py.\n", stderr);
        _exit(78);
    }
}
