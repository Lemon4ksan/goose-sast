// The C part of the goose-sast package.
//
// It holds two calls that the standard library has no name for. The
// first tells the walk of the scanner whether a path is a symbolic
// link. The walk skips a link, so a loop of links cannot make it read
// the same file again and a link cannot point the walk outside the tree
// it scans. The second gives the size of a regular file, and -1 for
// anything else, so the scanner reads no pipe, no device and no file
// above its size bound. Each call holds one argument, because a call
// with many argument slots crashes the TinyCC JIT on macOS/arm64.
//
// A reparse point of Windows counts as a link too. A junction and a
// OneDrive placeholder both carry the reparse attribute, and a walk
// that skips both cannot leave the tree.

#include "goose.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <limits.h>
#include <stdlib.h>
#include <string.h>

// The slice that an extern fn hands over. The layout is the one the
// generated C uses: a pointer and a count.
typedef struct { const uint8_t *data; int64_t len; } gs_sast_slice;
typedef struct { uint8_t *data; int64_t len; } gs_sast_mut_slice;

// gs_sast_is_link gives 1 when the path is a symbolic link or another
// reparse point, 0 when it is not, and -1 when the call cannot tell.
// A path that is too long counts as a link, so the walk never reads
// it.
int64_t gs_sast_is_link(gs_sast_slice path) {
    if (path.len <= 0 || path.len > 4096) { return path.len > 4096 ? 1 : 0; }
    char buf[4096];
    memcpy(buf, path.data, (size_t)path.len);
    buf[path.len] = 0;
#ifdef _WIN32
    // The wide call takes the path in UTF-16. A path that does not
    // convert counts as a link, so the walk never reads it.
    wchar_t wide[4096];
    int n = MultiByteToWideChar(CP_UTF8, 0, buf, -1, wide, 4096);
    if (n <= 0) { return 1; }
    DWORD attrs = GetFileAttributesW(wide);
    if (attrs == INVALID_FILE_ATTRIBUTES) { return -1; }
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) ? 1 : 0;
#else
    struct stat st;
    if (lstat(buf, &st) != 0) { return -1; }
    return S_ISLNK(st.st_mode) ? 1 : 0;
#endif
}

// gs_sast_regular_size gives the size in bytes of a regular file. It
// gives -1 for a directory, a pipe, a device, a path that does not
// exist and a path that is too long. A link counts as the file it
// names, because a caller names its own config file and rule files.
int64_t gs_sast_regular_size(gs_sast_slice path) {
    if (path.len <= 0 || path.len > 4095) { return -1; }
    char buf[4096];
    memcpy(buf, path.data, (size_t)path.len);
    buf[path.len] = 0;
#ifdef _WIN32
    wchar_t wide[4096];
    int n = MultiByteToWideChar(CP_UTF8, 0, buf, -1, wide, 4096);
    if (n <= 0) { return -1; }
    WIN32_FILE_ATTRIBUTE_DATA data;
    if (!GetFileAttributesExW(wide, GetFileExInfoStandard, &data)) { return -1; }
    if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { return -1; }
    return (int64_t)(((uint64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow);
#else
    struct stat st;
    if (stat(buf, &st) != 0) { return -1; }
    if (!S_ISREG(st.st_mode)) { return -1; }
    return (int64_t)st.st_size;
#endif
}

// Maximum bytes captured from git output (4 MiB).
#define GS_SAST_GIT_MAX (4u * 1024u * 1024u)

static uint8_t *gs_git_buf = NULL;
static size_t gs_git_len = 0;

static void gs_git_clear(void) {
    if (gs_git_buf != NULL) {
        free(gs_git_buf);
        gs_git_buf = NULL;
    }
    gs_git_len = 0;
}

static int gs_git_append(uint8_t **buf, size_t *len, size_t *cap,
                         const uint8_t *src, size_t n) {
    if (n == 0) { return 0; }
    if (n > GS_SAST_GIT_MAX || *len > GS_SAST_GIT_MAX - n) { return -1; }
    size_t need = *len + n;
    if (need > *cap) {
        size_t ncap = (*cap == 0) ? 4096u : *cap;
        while (ncap < need) {
            if (ncap > GS_SAST_GIT_MAX / 2u) { ncap = GS_SAST_GIT_MAX; break; }
            ncap *= 2u;
        }
        uint8_t *nb = (uint8_t *)realloc(*buf, ncap);
        if (nb == NULL) { return -1; }
        *buf = nb;
        *cap = ncap;
    }
    memcpy(*buf + *len, src, n);
    *len = need;
    return 0;
}

static int gs_git_ref_valid(gs_sast_slice ref) {
    if (ref.len < 0 || ref.len > 256) { return 0; }
    if (ref.len == 0) { return 1; }
    if (ref.data == NULL || ref.data[0] == '-') { return 0; }
    for (int64_t i = 0; i < ref.len; i++) {
        uint8_t b = ref.data[i];
        if (b <= 32 || b >= 127 || b == '"' || b == '\\') { return 0; }
    }
    return 1;
}

#ifdef _WIN32
static int gs_git_run_win(const char *cmd_utf8, uint8_t **buf,
                          size_t *len, size_t *cap) {
    wchar_t wcmd[1024];
    int wn = MultiByteToWideChar(CP_UTF8, 0, cmd_utf8, -1, wcmd, 1024);
    if (wn <= 0 || wn >= 1024) { return -1; }

    SECURITY_ATTRIBUTES sa = {0};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;

    HANDLE rpipe = NULL;
    HANDLE wpipe = NULL;
    if (!CreatePipe(&rpipe, &wpipe, &sa, 0)) { return -1; }
    SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    HANDLE nul_in = CreateFileW(L"NUL", GENERIC_READ,
                                FILE_SHARE_READ | FILE_SHARE_WRITE,
                                &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE nul_err = CreateFileW(L"NUL", GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 &sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    STARTUPINFOW si = {0};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wpipe;
    si.hStdError = (nul_err != INVALID_HANDLE_VALUE) ? nul_err : wpipe;
    si.hStdInput = (nul_in != INVALID_HANDLE_VALUE)
                       ? nul_in : GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(NULL, wcmd, NULL, NULL, TRUE,
                             CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    if (nul_in != INVALID_HANDLE_VALUE) { CloseHandle(nul_in); }
    if (nul_err != INVALID_HANDLE_VALUE) { CloseHandle(nul_err); }
    if (!ok) {
        CloseHandle(rpipe);
        return -1;
    }

    int err = 0;
    uint8_t tmp[4096];
    DWORD got = 0;
    while (ReadFile(rpipe, tmp, sizeof(tmp), &got, NULL) && got > 0) {
        if (!err && gs_git_append(buf, len, cap, tmp, (size_t)got) != 0) {
            err = 1;
        }
    }
    CloseHandle(rpipe);
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    if (!GetExitCodeProcess(pi.hProcess, &code)) { code = 1; }
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (err || code != 0) { return -1; }
    return 0;
}
#else
static int gs_git_run_posix(char *const argv[], uint8_t **buf,
                            size_t *len, size_t *cap) {
    int pfd[2];
    if (pipe(pfd) != 0) { return -1; }
    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]);
        close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        close(pfd[0]);
        if (dup2(pfd[1], STDOUT_FILENO) < 0) { _exit(127); }
        close(pfd[1]);
        int dn_in = open("/dev/null", O_RDONLY);
        if (dn_in >= 0) { dup2(dn_in, STDIN_FILENO); close(dn_in); }
        int dn_err = open("/dev/null", O_WRONLY);
        if (dn_err >= 0) { dup2(dn_err, STDERR_FILENO); close(dn_err); }
        execvp("git", argv);
        _exit(127);
    }
    close(pfd[1]);
    int err = 0;
    uint8_t tmp[4096];
    for (;;) {
        ssize_t n = read(pfd[0], tmp, sizeof(tmp));
        if (n > 0) {
            if (!err && gs_git_append(buf, len, cap, tmp, (size_t)n) != 0) {
                err = 1;
            }
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            err = 1;
            break;
        }
    }
    close(pfd[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) { return -1; }
    }
    if (err || !WIFEXITED(status) || WEXITSTATUS(status) != 0) { return -1; }
    return 0;
}
#endif

// gs_sast_git_changed runs git without a shell to list changed files and
// buffers stdout for gs_sast_git_copy. Returns total bytes (>= 0) or -1.
int64_t gs_sast_git_changed(gs_sast_slice ref) {
    gs_git_clear();
    if (!gs_git_ref_valid(ref)) { return -1; }

    uint8_t *buf = NULL;
    size_t len = 0;
    size_t cap = 0;
    int rc = 0;

    if (ref.len == 0) {
#ifdef _WIN32
        rc = gs_git_run_win("git -c core.quotepath=false diff --name-only HEAD",
                            &buf, &len, &cap);
        if (rc == 0 && len > 0 && buf[len - 1] != '\n') {
            uint8_t nl = '\n';
            rc = gs_git_append(&buf, &len, &cap, &nl, 1);
        }
        if (rc == 0) {
            rc = gs_git_run_win(
                "git -c core.quotepath=false ls-files --others --exclude-standard",
                &buf, &len, &cap);
        }
#else
        char *argv1[] = {
            "git", "-c", "core.quotepath=false",
            "diff", "--name-only", "HEAD", NULL
        };
        char *argv2[] = {
            "git", "-c", "core.quotepath=false",
            "ls-files", "--others", "--exclude-standard", NULL
        };
        rc = gs_git_run_posix(argv1, &buf, &len, &cap);
        if (rc == 0 && len > 0 && buf[len - 1] != '\n') {
            uint8_t nl = '\n';
            rc = gs_git_append(&buf, &len, &cap, &nl, 1);
        }
        if (rc == 0) {
            rc = gs_git_run_posix(argv2, &buf, &len, &cap);
        }
#endif
    } else {
        char range[280];
        memcpy(range, ref.data, (size_t)ref.len);
        memcpy(range + ref.len, "...HEAD", 8);
#ifdef _WIN32
        char cmd[384];
        const char *pfx = "git -c core.quotepath=false diff --name-only ";
        size_t plen = strlen(pfx);
        size_t rlen = (size_t)ref.len + 7u;
        memcpy(cmd, pfx, plen);
        memcpy(cmd + plen, range, rlen);
        memcpy(cmd + plen + rlen, " --", 4);
        rc = gs_git_run_win(cmd, &buf, &len, &cap);
#else
        char *argv[] = {
            "git", "-c", "core.quotepath=false",
            "diff", "--name-only", range, "--", NULL
        };
        rc = gs_git_run_posix(argv, &buf, &len, &cap);
#endif
    }

    if (rc != 0) {
        if (buf != NULL) { free(buf); }
        return -1;
    }
    gs_git_buf = buf;
    gs_git_len = len;
    return (int64_t)len;
}

// gs_sast_git_copy copies buffered git stdout into dst and clears the buffer.
int64_t gs_sast_git_copy(gs_sast_mut_slice dst) {
    size_t n = 0;
    if (gs_git_buf != NULL && dst.data != NULL && dst.len > 0) {
        n = ((size_t)dst.len < gs_git_len) ? (size_t)dst.len : gs_git_len;
        if (n > 0) { memcpy(dst.data, gs_git_buf, n); }
    }
    gs_git_clear();
    return (int64_t)n;
}
