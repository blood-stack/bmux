/* bmuxnative's C boundary: Unix-domain sockets, poll, non-blocking I/O, raw termios, TIOCGWINSZ,
 * the SIGWINCH self-pipe, the server flock, and the /proc foreground probe.
 *
 * Every bmux_* entry returns 0 or a descriptor on success and negative errno on failure; Blood
 * reads a negative result as `std.os.Errno`. Out buffers belong to the caller and are never
 * retained. The only process-global state is the SIGWINCH self-pipe and the small table of saved
 * terminal flags, both single-TTY by design. Nothing shells out, and no handler touches session
 * state: a resize signal becomes one byte in the pipe. */

/* POSIX 2008 plus the default extensions: `posix_openpt`, `grantpt`, `unlockpt` and `ptsname`
 * need the extended X/Open declarations, which `-std=c11` hides by default. */
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE 1

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <termios.h>
#include <unistd.h>

/* A Unix socket path is at most `sun_path` bytes, and every path here fits it. */
#define BMUX_PATH_MAX 108u
/* A listening server keeps this many pending connections; poll accepts one per ready event. */
#define BMUX_LISTEN_BACKLOG 64
/* How many terminals one process may hold in raw mode at once. */
#define BMUX_TERMIOS_SLOTS 4u
/* `/proc/<pid>/stat` for any int32 pid is far shorter than this. */
#define BMUX_STAT_MAX 1024

/* Keeps a write to a disconnected socket from raising `SIGPIPE`: the call reports `EPIPE` and the
 * server decides what to do with the client. Platforms without the flag keep the zero value. */
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* One `struct pollfd`; C reads this exact layout, and Blood declares it `@repr(C)`. */
struct bmux_pollfd {
    int32_t fd;
    int16_t events;
    int16_t revents;
};

/* `struct winsize`; Blood's `WinSize` has the same four fields in the same order. */
struct bmux_winsize {
    uint16_t rows;
    uint16_t cols;
    uint16_t xpixel;
    uint16_t ypixel;
};

/* `struct termios`'s four flag words, for asserting raw mode and its restore. */
struct bmux_tty_flags {
    uint32_t iflag;
    uint32_t oflag;
    uint32_t cflag;
    uint32_t lflag;
};

/* The SIGWINCH self-pipe, one per process. The write end is what the handler touches. */
static int32_t bmux_winch_read = -1;
static int32_t bmux_winch_write = -1;
static int32_t bmux_winch_armed = 0;
static struct sigaction bmux_winch_previous;

/* Saved terminal flags, keyed by descriptor: `bmux_termios_raw` fills a slot, restore empties it. */
struct bmux_termios_slot {
    int32_t fd;
    int32_t used;
    struct termios saved;
};

static struct bmux_termios_slot bmux_termios_slots[BMUX_TERMIOS_SLOTS];

/* Reports a positive errno as the negative C result Blood reads. Blood's compiler reads `errno`
 * after a negative result, so the shim sets it here instead of trusting a prior syscall's errno. */
static int32_t bmux_failure(int32_t code) {
    errno = code;
    return -code;
}

/* Re-raises a negative result a helper already prepared, keeping `errno` aligned with it after
 * any cleanup call that could have touched errno. */
static int32_t bmux_rerase(int32_t negative) {
    return bmux_failure(-negative);
}

/* Sets `FD_CLOEXEC` and/or `O_NONBLOCK` on a descriptor. */
static int32_t bmux_configure_fd(int32_t fd, int32_t nonblock, int32_t cloexec) {
    if (cloexec != 0) {
        if (fcntl(fd, F_SETFD, FD_CLOEXEC) != 0) {
            return bmux_failure(errno);
        }
    }
    if (nonblock != 0) {
        int32_t flags = fcntl(fd, F_GETFL, 0);
        if (flags < 0) {
            return bmux_failure(errno);
        }
        if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
            return bmux_failure(errno);
        }
    }
    return 0;
}

/* Creates every missing directory on the way to `path`'s parent, and makes the immediate parent
 * exactly 0700 when it was created here. An existing parent keeps its own mode: an explicit -S
 * path must never chmod a directory the server did not make. */
static int32_t bmux_ensure_parent(const char *path) {
    char dir[BMUX_PATH_MAX];
    if (path == NULL) {
        return bmux_failure(EINVAL);
    }
    size_t len = strlen(path);
    if (len == 0u || len >= BMUX_PATH_MAX) {
        return bmux_failure(ENAMETOOLONG);
    }
    memcpy(dir, path, len + 1u); /* keeps the NUL */
    char *slash = strrchr(dir, '/');
    if (slash == NULL || slash == dir) {
        return 0; /* a relative name, or "/name": the directory already exists */
    }
    *slash = '\0';
    int32_t made_last = 0;
    for (char *at = dir + 1; ; at += 1) {
        if (*at != '/' && *at != '\0') {
            continue;
        }
        char saved = *at;
        *at = '\0';
        int32_t made = 0;
        if (mkdir(dir, 0700) == 0) {
            made = 1;
        } else if (errno != EEXIST) {
            int32_t failure = errno;
            *at = saved;
            return bmux_failure(failure);
        }
        *at = saved;
        made_last = made;
        if (saved == '\0') {
            break;
        }
    }
    if (made_last != 0 && chmod(dir, 0700) != 0) {
        return bmux_failure(errno);
    }
    return 0;
}

/* Fills `address` for an abstract-free path socket. Returns 0 or negative errno. */
static int32_t bmux_sockaddr(const char *path, struct sockaddr_un *address) {
    size_t len = strlen(path);
    if (len >= BMUX_PATH_MAX) {
        return bmux_failure(ENAMETOOLONG);
    }
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, path, len);
    return 0;
}

/* Reads at most `cap - 1` bytes of `path` into `out`, NUL-terminating it. */
static int32_t bmux_read_file(const char *path, char *out, size_t cap) {
    if (cap == 0u) {
        return bmux_failure(EINVAL);
    }
    int32_t fd = open(path, O_RDONLY);
    if (fd < 0) {
        return bmux_failure(errno);
    }
    size_t got = 0u;
    for (;;) {
        ssize_t chunk = read(fd, out + got, cap - 1u - got);
        if (chunk < 0) {
            if (errno == EINTR) {
                continue;
            }
            int32_t failure = errno;
            (void)close(fd);
            return bmux_failure(failure);
        }
        if (chunk == 0) {
            break;
        }
        got += (size_t)chunk;
        if (got + 1u >= cap) {
            break;
        }
    }
    (void)close(fd);
    out[got] = '\0';
    return (int32_t)got;
}

/* Whether `path`'s parent directory belongs to this process and grants no group or other
 * permission at all. Only there may a stale socket be reclaimed: a directory anyone else can
 * write into, or see into, cannot prove whose socket the file was. Returns 0, or negative errno
 * when it is not private. */
static int32_t bmux_parent_private(const char *path) {
    char dir[BMUX_PATH_MAX];
    size_t len = strlen(path);
    if (len == 0u || len >= BMUX_PATH_MAX) {
        return bmux_failure(ENAMETOOLONG);
    }
    memcpy(dir, path, len + 1u); /* keeps the NUL */
    char *slash = strrchr(dir, '/');
    if (slash == NULL) {
        return bmux_failure(EPERM); /* a bare name: its directory is the caller's cwd */
    }
    if (slash == dir) {
        return bmux_failure(EPERM); /* "/name": the root directory is shared */
    }
    *slash = '\0';
    struct stat parent;
    if (lstat(dir, &parent) != 0) {
        return bmux_failure(errno);
    }
    if (!S_ISDIR(parent.st_mode) || parent.st_uid != geteuid()) {
        return bmux_failure(EPERM);
    }
    if ((parent.st_mode & (mode_t)0077) != 0) {
        return bmux_failure(EPERM);
    }
    return 0;
}

/* Probes the socket address: a listener that answers a non-blocking connect is still serving,
 * and a refused connection means the file is stale. Answers 1 when the path must be left alone,
 * 0 when it can be reclaimed, and a negative errno when no probe was possible at all. `EAGAIN`
 * (a full backlog), `EINPROGRESS` and `EACCES` all mean something may be listening, so they count
 * as occupied. */
static int32_t bmux_listener_live(const struct sockaddr_un *address) {
    int32_t probe = socket(AF_UNIX, SOCK_STREAM, 0);
    if (probe < 0) {
        return bmux_failure(errno);
    }
    int32_t configured = bmux_configure_fd(probe, 1, 1);
    if (configured < 0) {
        (void)close(probe);
        return bmux_rerase(configured);
    }
    if (connect(probe, (const struct sockaddr *)address, (socklen_t)sizeof(*address)) == 0) {
        (void)close(probe);
        return 1;
    }
    int32_t code = errno;
    (void)close(probe);
    if (code == ECONNREFUSED || code == ENOENT) {
        return 0;
    }
    return 1;
}

/* Makes the socket path free for a new bind without ever destroying someone else's file. A
 * missing path is already free; a symlink, a regular file, a live listener or a stale socket
 * outside a private directory of ours fails closed and leaves everything untouched. Only a
 * socket this process owns inside a private directory of this process, whose probe refused a
 * connection, is unlinked, and only while its inode is still the one verified above. */
static int32_t bmux_clear_stale(const char *path, const struct sockaddr_un *address) {
    struct stat found;
    if (lstat(path, &found) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return bmux_failure(errno);
    }
    if (S_ISLNK(found.st_mode)) {
        return bmux_failure(ELOOP);
    }
    if (!S_ISSOCK(found.st_mode)) {
        return bmux_failure(EADDRINUSE);
    }
    if (found.st_uid != geteuid()) {
        return bmux_failure(EPERM);
    }
    int32_t privacy = bmux_parent_private(path);
    if (privacy < 0) {
        return bmux_rerase(privacy);
    }
    int32_t live = bmux_listener_live(address);
    if (live < 0) {
        return bmux_rerase(live);
    }
    if (live != 0) {
        return bmux_failure(EADDRINUSE);
    }
    /* A socket rebound between the probe and now has a fresh inode, so it is never the one
     * verified above and must stay. */
    struct stat again;
    if (lstat(path, &again) != 0) {
        if (errno == ENOENT) {
            return 0;
        }
        return bmux_failure(errno);
    }
    if (!S_ISSOCK(again.st_mode) || again.st_dev != found.st_dev || again.st_ino != found.st_ino) {
        return bmux_failure(EADDRINUSE);
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return bmux_failure(errno);
    }
    return 0;
}

int32_t bmux_socket_listen(const char *path) {
    if (path == NULL) {
        return bmux_failure(EINVAL);
    }
    int32_t prepared = bmux_ensure_parent(path);
    if (prepared < 0) {
        return bmux_rerase(prepared);
    }
    struct sockaddr_un address;
    int32_t shaped = bmux_sockaddr(path, &address);
    if (shaped < 0) {
        return bmux_rerase(shaped);
    }
    /* A socket file survives its server, so a restart must clear the stale one, but only after
     * proving nobody else owns the name. */
    int32_t cleared = bmux_clear_stale(path, &address);
    if (cleared < 0) {
        return bmux_rerase(cleared);
    }
    int32_t fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return bmux_failure(errno);
    }
    int32_t configured = bmux_configure_fd(fd, 1, 1);
    if (configured < 0) {
        (void)close(fd);
        return bmux_rerase(configured);
    }
    if (bind(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) != 0) {
        int32_t failure = errno;
        (void)close(fd);
        return bmux_failure(failure);
    }
    if (chmod(path, 0600) != 0) {
        int32_t failure = errno;
        (void)close(fd);
        (void)unlink(path);
        return bmux_failure(failure);
    }
    if (listen(fd, BMUX_LISTEN_BACKLOG) != 0) {
        int32_t failure = errno;
        (void)close(fd);
        (void)unlink(path);
        return bmux_failure(failure);
    }
    return fd;
}

int32_t bmux_socket_connect(const char *path) {
    if (path == NULL) {
        return bmux_failure(EINVAL);
    }
    struct sockaddr_un address;
    int32_t shaped = bmux_sockaddr(path, &address);
    if (shaped < 0) {
        return bmux_rerase(shaped);
    }
    int32_t fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return bmux_failure(errno);
    }
    int32_t configured = bmux_configure_fd(fd, 1, 1);
    if (configured < 0) {
        (void)close(fd);
        return bmux_rerase(configured);
    }
    /* A non-blocking connect to a live server socket completes before it returns. */
    if (connect(fd, (const struct sockaddr *)&address, (socklen_t)sizeof(address)) != 0) {
        int32_t failure = errno;
        (void)close(fd);
        return bmux_failure(failure);
    }
    return fd;
}

int32_t bmux_socket_accept(int32_t fd) {
    int32_t peer = accept(fd, NULL, NULL);
    if (peer < 0) {
        return bmux_failure(errno);
    }
    int32_t configured = bmux_configure_fd(peer, 1, 1);
    if (configured < 0) {
        (void)close(peer);
        return bmux_rerase(configured);
    }
    return peer;
}

int32_t bmux_fd_close(int32_t fd) {
    if (fd < 0) {
        return bmux_failure(EBADF);
    }
    if (close(fd) != 0) {
        return bmux_failure(errno);
    }
    return 0;
}

int64_t bmux_read(int32_t fd, uint8_t *buf, size_t len) {
    if (buf == NULL && len != 0u) {
        return bmux_failure(EINVAL);
    }
    for (;;) {
        ssize_t got = read(fd, buf, len);
        if (got >= 0) {
            return (int64_t)got;
        }
        if (errno == EINTR) {
            continue;
        }
        return (int64_t)bmux_failure(errno);
    }
}

/* Whether `fd` is a socket, which is the only descriptor class that can raise `SIGPIPE`. */
static int32_t bmux_fd_is_socket(int32_t fd) {
    struct stat status;
    if (fstat(fd, &status) != 0) {
        return 0;
    }
    return S_ISSOCK(status.st_mode) ? 1 : 0;
}

int64_t bmux_write(int32_t fd, const uint8_t *buf, size_t len) {
    if (buf == NULL && len != 0u) {
        return bmux_failure(EINVAL);
    }
    int32_t socket_write = bmux_fd_is_socket(fd);
    for (;;) {
        /* A disconnected peer is a client that went away, not a reason to kill the server, and
         * files, pipes and PTY masters keep the ordinary `write`. */
        ssize_t put = socket_write != 0 ? send(fd, buf, len, MSG_NOSIGNAL) : write(fd, buf, len);
        if (put >= 0) {
            return (int64_t)put;
        }
        if (errno == EINTR) {
            continue;
        }
        return (int64_t)bmux_failure(errno);
    }
}

int32_t bmux_set_nonblock(int32_t fd, int32_t on) {
    if (fd < 0) {
        return bmux_failure(EBADF);
    }
    return bmux_configure_fd(fd, on != 0 ? 1 : 0, 0);
}

int32_t bmux_poll(struct bmux_pollfd *fds, size_t nfds, int32_t timeout_ms) {
    if (fds == NULL && nfds != 0u) {
        return bmux_failure(EINVAL);
    }
    for (;;) {
        int32_t ready = poll((struct pollfd *)fds, (nfds_t)nfds, (int)timeout_ms);
        if (ready >= 0) {
            return ready;
        }
        if (errno == EINTR) {
            continue;
        }
        return bmux_failure(errno);
    }
}

int32_t bmux_termios_raw(int32_t fd) {
    struct termios current;
    if (tcgetattr(fd, &current) != 0) {
        return bmux_failure(errno);
    }
    size_t slot = BMUX_TERMIOS_SLOTS;
    for (size_t at = 0u; at < BMUX_TERMIOS_SLOTS; at += 1u) {
        if (bmux_termios_slots[at].used != 0 && bmux_termios_slots[at].fd == fd) {
            slot = at;
            break;
        }
    }
    if (slot == BMUX_TERMIOS_SLOTS) {
        for (size_t at = 0u; at < BMUX_TERMIOS_SLOTS; at += 1u) {
            if (bmux_termios_slots[at].used == 0) {
                slot = at;
                break;
            }
        }
    }
    if (slot == BMUX_TERMIOS_SLOTS) {
        return bmux_failure(ENOSPC);
    }
    if (bmux_termios_slots[slot].used == 0) {
        bmux_termios_slots[slot].fd = fd;
        bmux_termios_slots[slot].used = 1;
        bmux_termios_slots[slot].saved = current;
    }
    current.c_iflag &= (tcflag_t)~(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    current.c_oflag &= (tcflag_t)~OPOST;
    current.c_lflag &= (tcflag_t)~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    current.c_cflag &= (tcflag_t)~(CSIZE | PARENB);
    current.c_cflag |= CS8;
    current.c_cc[VMIN] = 1;
    current.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSAFLUSH, &current) != 0) {
        return bmux_failure(errno);
    }
    return 0;
}

int32_t bmux_termios_restore(int32_t fd) {
    for (size_t at = 0u; at < BMUX_TERMIOS_SLOTS; at += 1u) {
        if (bmux_termios_slots[at].used != 0 && bmux_termios_slots[at].fd == fd) {
            bmux_termios_slots[at].used = 0;
            if (tcsetattr(fd, TCSAFLUSH, &bmux_termios_slots[at].saved) != 0) {
                return bmux_failure(errno);
            }
            return 0;
        }
    }
    return bmux_failure(ENOENT);
}

int32_t bmux_termios_flags(int32_t fd, struct bmux_tty_flags *flags) {
    struct termios current;
    if (flags == NULL) {
        return bmux_failure(EINVAL);
    }
    if (tcgetattr(fd, &current) != 0) {
        return bmux_failure(errno);
    }
    flags->iflag = (uint32_t)current.c_iflag;
    flags->oflag = (uint32_t)current.c_oflag;
    flags->cflag = (uint32_t)current.c_cflag;
    flags->lflag = (uint32_t)current.c_lflag;
    return 0;
}

int32_t bmux_winsize(int32_t fd, struct bmux_winsize *size) {
    struct winsize window;
    if (size == NULL) {
        return bmux_failure(EINVAL);
    }
    if (ioctl(fd, TIOCGWINSZ, &window) != 0) {
        return bmux_failure(errno);
    }
    size->rows = window.ws_row;
    size->cols = window.ws_col;
    size->xpixel = window.ws_xpixel;
    size->ypixel = window.ws_ypixel;
    return 0;
}

int32_t bmux_winsize_set(int32_t fd, const struct bmux_winsize *size) {
    struct winsize window;
    if (size == NULL) {
        return bmux_failure(EINVAL);
    }
    memset(&window, 0, sizeof(window));
    window.ws_row = size->rows;
    window.ws_col = size->cols;
    window.ws_xpixel = size->xpixel;
    window.ws_ypixel = size->ypixel;
    if (ioctl(fd, TIOCSWINSZ, &window) != 0) {
        return bmux_failure(errno);
    }
    return 0;
}

int32_t bmux_lock_file(const char *path) {
    if (path == NULL) {
        return bmux_failure(EINVAL);
    }
    int32_t fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) {
        return bmux_failure(errno);
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int32_t failure = errno;
        (void)close(fd);
        return bmux_failure(failure);
    }
    return fd;
}

int32_t bmux_path_mode(const char *path) {
    struct stat status;
    if (path == NULL) {
        return bmux_failure(EINVAL);
    }
    if (stat(path, &status) != 0) {
        return bmux_failure(errno);
    }
    return (int32_t)(status.st_mode & (mode_t)07777);
}

/* The handler must be async-signal-safe: one write to the pipe, nothing else. */
static void bmux_winch_handler(int signal_number) {
    (void)signal_number;
    if (bmux_winch_write >= 0) {
        char byte = 'w';
        (void)write(bmux_winch_write, &byte, 1);
    }
}

int32_t bmux_winch_start(int32_t *read_fd) {
    if (read_fd == NULL) {
        return bmux_failure(EINVAL);
    }
    if (bmux_winch_read >= 0) {
        *read_fd = bmux_winch_read;
        return 0;
    }
    int32_t fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
        return bmux_failure(errno);
    }
    int32_t configured = bmux_configure_fd(fds[0], 1, 1);
    if (configured >= 0) {
        configured = bmux_configure_fd(fds[1], 1, 1);
    }
    if (configured < 0) {
        (void)close(fds[0]);
        (void)close(fds[1]);
        return bmux_rerase(configured);
    }
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = bmux_winch_handler;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART;
    if (sigaction(SIGWINCH, &action, &bmux_winch_previous) != 0) {
        int32_t failure = errno;
        (void)close(fds[0]);
        (void)close(fds[1]);
        return bmux_failure(failure);
    }
    bmux_winch_read = fds[0];
    bmux_winch_write = fds[1];
    bmux_winch_armed = 1;
    *read_fd = bmux_winch_read;
    return 0;
}

int32_t bmux_winch_drain(void) {
    if (bmux_winch_read < 0) {
        return bmux_failure(EBADF);
    }
    int32_t total = 0;
    char bytes[64];
    for (;;) {
        ssize_t got = read(bmux_winch_read, bytes, sizeof(bytes));
        if (got > 0) {
            total += (int32_t)got;
            continue;
        }
        if (got == 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        }
        return bmux_failure(errno);
    }
    return total;
}

int32_t bmux_winch_stop(void) {
    if (bmux_winch_armed != 0) {
        (void)sigaction(SIGWINCH, &bmux_winch_previous, NULL);
        bmux_winch_armed = 0;
    }
    /* Drop the write end first, so a straggling signal has nothing to write to. */
    int32_t write_end = bmux_winch_write;
    int32_t read_end = bmux_winch_read;
    bmux_winch_write = -1;
    bmux_winch_read = -1;
    if (write_end >= 0) {
        (void)close(write_end);
    }
    if (read_end >= 0) {
        (void)close(read_end);
    }
    return 0;
}

int32_t bmux_winch_raise(void) {
    if (raise(SIGWINCH) != 0) {
        return bmux_failure(EINVAL);
    }
    return 0;
}

int32_t bmux_proc_tpgid(int32_t pid) {
    char path[64];
    char stat[BMUX_STAT_MAX];
    if (pid <= 0) {
        return -1;
    }
    (void)snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
    int32_t got = bmux_read_file(path, stat, sizeof(stat));
    if (got <= 0) {
        return -1;
    }
    /* The command name may hold ')' and spaces, so the fixed fields start after the last ')':
     * state, ppid, pgrp, session, tty_nr, then `tpgid`. */
    char *close_paren = strrchr(stat, ')');
    if (close_paren == NULL) {
        return -1;
    }
    char *field = close_paren + 1;
    for (int32_t index = 0; index < 5; index += 1) {
        while (*field == ' ') {
            field += 1;
        }
        if (*field == '\0') {
            return -1;
        }
        while (*field != ' ' && *field != '\0') {
            field += 1;
        }
    }
    while (*field == ' ') {
        field += 1;
    }
    long value = strtol(field, NULL, 10);
    /* 0 or a negative tpgid means the process has no controlling terminal. */
    if (value <= 0 || value > 2147483647L) {
        return -1;
    }
    return (int32_t)value;
}

int32_t bmux_proc_comm(int32_t pid, uint8_t *out, size_t len) {
    char path[64];
    char name[256];
    if (pid <= 0 || out == NULL || len == 0u) {
        return bmux_failure(EINVAL);
    }
    (void)snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    int32_t got = bmux_read_file(path, name, sizeof(name));
    if (got <= 0) {
        return bmux_failure(ENOENT);
    }
    int32_t count = got;
    if (name[count - 1] == '\n') {
        count -= 1;
    }
    if ((size_t)count > len) {
        count = (int32_t)len;
    }
    memcpy(out, name, (size_t)count);
    return count;
}

int32_t bmux_test_pty_open(int32_t *master, int32_t *slave) {
    if (master == NULL || slave == NULL) {
        return bmux_failure(EINVAL);
    }
    int32_t primary = posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (primary < 0) {
        return bmux_failure(errno);
    }
    if (grantpt(primary) != 0 || unlockpt(primary) != 0) {
        int32_t failure = errno;
        (void)close(primary);
        return bmux_failure(failure);
    }
    char *name = ptsname(primary);
    if (name == NULL) {
        (void)close(primary);
        return bmux_failure(EINVAL);
    }
    /* O_NOCTTY keeps the test's `/proc` foreground probe honest: the slave is never this process's
     * controlling terminal, so `tpgid` still reports what the test runner gave it. */
    int32_t secondary = open(name, O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (secondary < 0) {
        int32_t failure = errno;
        (void)close(primary);
        return bmux_failure(failure);
    }
    *master = primary;
    *slave = secondary;
    return 0;
}

/* The dispositions `bmux_test_sigpipe` swaps in and out, saved on the `0` call only. */
static struct sigaction bmux_test_sigpipe_previous;
static sigset_t bmux_test_sigpipe_previous_mask;
static int32_t bmux_test_sigpipe_saved = 0;

/* Test-only scaffold: puts `SIGPIPE` back to its default disposition and unblocks it (`0`), so a
 * stray write that raises the signal kills the test run exactly as it would kill a real server;
 * `1` restores the handler and mask the test suite had. Production code never calls this. */
int32_t bmux_test_sigpipe(int32_t mode) {
    if (mode == 0) {
        if (bmux_test_sigpipe_saved != 0) {
            return bmux_failure(EBUSY);
        }
        struct sigaction action;
        memset(&action, 0, sizeof(action));
        action.sa_handler = SIG_DFL;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGPIPE, &action, &bmux_test_sigpipe_previous) != 0) {
            return bmux_failure(errno);
        }
        if (sigprocmask(SIG_SETMASK, NULL, &bmux_test_sigpipe_previous_mask) != 0) {
            int32_t failure = errno;
            (void)sigaction(SIGPIPE, &bmux_test_sigpipe_previous, NULL);
            return bmux_failure(failure);
        }
        sigset_t unblocked = bmux_test_sigpipe_previous_mask;
        sigdelset(&unblocked, SIGPIPE);
        if (sigprocmask(SIG_SETMASK, &unblocked, NULL) != 0) {
            int32_t failure = errno;
            (void)sigaction(SIGPIPE, &bmux_test_sigpipe_previous, NULL);
            return bmux_failure(failure);
        }
        bmux_test_sigpipe_saved = 1;
        return 0;
    }
    if (mode == 1) {
        if (bmux_test_sigpipe_saved == 0) {
            return 0;
        }
        int32_t failure = 0;
        if (sigaction(SIGPIPE, &bmux_test_sigpipe_previous, NULL) != 0) {
            failure = errno;
        }
        if (sigprocmask(SIG_SETMASK, &bmux_test_sigpipe_previous_mask, NULL) != 0 && failure == 0) {
            failure = errno;
        }
        bmux_test_sigpipe_saved = 0;
        if (failure != 0) {
            return bmux_failure(failure);
        }
        return 0;
    }
    return bmux_failure(EINVAL);
}
