/* Does nothing. It only mentions the functions, so that they land in the import table.
   Without 100 arguments it ends at once, and the test never starts it anyway. */
#include <windows.h>
#include <wininet.h>
#include <stdio.h>

int main(int argc, char **argv) {
    if (argc < 100) return 0;
    void *all[] = {OpenSCManagerA, CreateServiceA, StartServiceCtrlDispatcherA, InternetOpenA,
                   InternetOpenUrlA, CreateThread, CreateMutexA, OpenMutexA, CreateWaitableTimerA,
                   SetWaitableTimer, WaitForSingleObject, SystemTimeToFileTime};
    printf("%p\n", all[argc % 12]);
    return 0;
}
