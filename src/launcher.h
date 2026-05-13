#pragma once

#include "pidset.h"

#include <atomic>
#include <string>
#include <thread>

#include <windows.h>

namespace proxycap {

struct LaunchResult {
    HANDLE process = nullptr;
    HANDLE thread = nullptr;
    HANDLE job = nullptr;
    HANDLE iocp = nullptr;
    DWORD  pid = 0;
};

// Creates the target process in suspended state inside a Job Object that
// kills all child processes when the job handle is closed. The Job Object is
// wired to an IOCP so we receive notifications when child processes get added
// or removed; those PIDs are reflected into `pids`.
bool launchSuspended(const std::wstring& cmdline, LaunchResult& out);

// Start a background thread that polls the job's IOCP and keeps `pids` in sync
// with the job's process list. Must be called after launchSuspended.
class JobWatcher {
public:
    bool start(LaunchResult& lr, PidSet* pids);
    void stop();

    // Block until the Job's last process has exited (ACTIVE_PROCESS_ZERO).
    // Returns immediately if the event has already fired.
    void waitForJobDrain();

private:
    void loop();
    HANDLE iocp_ = nullptr;
    HANDLE job_ = nullptr;
    HANDLE drained_ = nullptr;       // manual-reset event
    PidSet* pids_ = nullptr;
    std::thread thread_;
    std::atomic<bool> running_{false};
};

void resumeProcess(LaunchResult& r);
DWORD waitForExit(LaunchResult& r);
void closeLaunch(LaunchResult& r);

}
