#include "launcher.h"
#include "log.h"

#include <vector>

namespace proxycap {

bool launchSuspended(const std::wstring& cmdline, LaunchResult& out) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    std::vector<wchar_t> buf(cmdline.begin(), cmdline.end());
    buf.push_back(L'\0');

    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (!job) {
        LOG_ERR("CreateJobObject failed: %lu", GetLastError());
        return false;
    }
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info))) {
        LOG_WRN("SetInformationJobObject failed: %lu", GetLastError());
    }

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, nullptr, 0, 1);
    if (!iocp) {
        LOG_ERR("CreateIoCompletionPort failed: %lu", GetLastError());
        CloseHandle(job);
        return false;
    }
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT acp{};
    acp.CompletionKey = job;
    acp.CompletionPort = iocp;
    if (!SetInformationJobObject(job, JobObjectAssociateCompletionPortInformation, &acp, sizeof(acp))) {
        LOG_WRN("SetInformationJobObject(IOCP) failed: %lu", GetLastError());
    }

    if (!CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        LOG_ERR("CreateProcess failed: %lu", GetLastError());
        CloseHandle(iocp);
        CloseHandle(job);
        return false;
    }

    if (!AssignProcessToJobObject(job, pi.hProcess)) {
        LOG_WRN("AssignProcessToJobObject failed: %lu (continuing)", GetLastError());
    }

    out.process = pi.hProcess;
    out.thread  = pi.hThread;
    out.job     = job;
    out.iocp    = iocp;
    out.pid     = pi.dwProcessId;
    return true;
}

bool JobWatcher::start(LaunchResult& lr, PidSet* pids) {
    iocp_ = lr.iocp;
    job_ = lr.job;
    pids_ = pids;
    pids_->add(lr.pid);
    drained_ = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!drained_) {
        LOG_ERR("CreateEvent failed: %lu", GetLastError());
        return false;
    }
    running_ = true;
    thread_ = std::thread([this] { loop(); });
    return true;
}

void JobWatcher::stop() {
    running_ = false;
    // Post a wakeup so GetQueuedCompletionStatus returns.
    if (iocp_) PostQueuedCompletionStatus(iocp_, 0, 0, nullptr);
    if (thread_.joinable()) thread_.join();
    if (drained_) { CloseHandle(drained_); drained_ = nullptr; }
}

void JobWatcher::waitForJobDrain() {
    if (drained_) WaitForSingleObject(drained_, INFINITE);
}

void JobWatcher::loop() {
    while (running_) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = nullptr;
        if (!GetQueuedCompletionStatus(iocp_, &bytes, &key, &ov, INFINITE)) {
            if (running_) LOG_DBG("job iocp: GetQueuedCompletionStatus failed: %lu", GetLastError());
            continue;
        }
        if (!running_) break;
        if (reinterpret_cast<HANDLE>(key) != job_) continue;

        const DWORD msg = bytes;
        const DWORD pid = static_cast<DWORD>(reinterpret_cast<uintptr_t>(ov));
        switch (msg) {
            case JOB_OBJECT_MSG_NEW_PROCESS:
                pids_->add(pid);
                LOG_INF("job: new pid %lu (total tracked=%zu)", pid, pids_->size());
                break;
            case JOB_OBJECT_MSG_EXIT_PROCESS:
            case JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS:
                pids_->remove(pid);
                LOG_DBG("job: exit pid %lu (total tracked=%zu)", pid, pids_->size());
                break;
            case JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO:
                LOG_DBG("job: all processes exited");
                if (drained_) SetEvent(drained_);
                break;
            default:
                break;
        }
    }
}

void resumeProcess(LaunchResult& r) {
    if (r.thread) ResumeThread(r.thread);
}

DWORD waitForExit(LaunchResult& r) {
    if (!r.process) return 1;
    WaitForSingleObject(r.process, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(r.process, &code);
    return code;
}

void closeLaunch(LaunchResult& r) {
    if (r.thread)  { CloseHandle(r.thread);  r.thread  = nullptr; }
    if (r.process) { CloseHandle(r.process); r.process = nullptr; }
    if (r.iocp)    { CloseHandle(r.iocp);    r.iocp    = nullptr; }
    if (r.job)     { CloseHandle(r.job);     r.job     = nullptr; }
}

}
