/*
 * ShellSense 2.0 Lightweight Native Linux Helper
 * 1. Fast /proc/<pid>/fd <-> /proc/net/tcp socket-to-PID correlation (--sockets <pid>)
 * 2. Privacy-preserving keystroke timing probe (--keystroke-stats <ms>)
 *    Strictly measures timestamps and backspace count; NEVER stores typed characters.
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <pty.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1000000.0;
}

static int collect_socket_inodes(long pid, unsigned long *inodes, int max_inodes) {
    char fd_dir[256];
    snprintf(fd_dir, sizeof(fd_dir), "/proc/%ld/fd", pid);
    DIR *dir = opendir(fd_dir);
    if (!dir) return 0;

    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && count < max_inodes) {
        if (ent->d_name[0] == '.') continue;
        char link_path[512];
        char target[256];
        snprintf(link_path, sizeof(link_path), "%s/%s", fd_dir, ent->d_name);
        ssize_t len = readlink(link_path, target, sizeof(target) - 1);
        if (len <= 0) continue;
        target[len] = '\0';
        unsigned long inode = 0;
        if (sscanf(target, "socket:[%lu]", &inode) == 1) {
            inodes[count++] = inode;
        }
    }
    closedir(dir);
    return count;
}

static int has_inode(const unsigned long *inodes, int count, unsigned long target) {
    for (int i = 0; i < count; i++) {
        if (inodes[i] == target) return 1;
    }
    return 0;
}

static int cmd_sockets(long pid) {
    if (pid <= 0) {
        printf("[]\n");
        return 0;
    }
    unsigned long inodes[512];
    int inode_count = collect_socket_inodes(pid, inodes, 512);
    if (inode_count == 0) {
        printf("[]\n");
        return 0;
    }

    FILE *fp = fopen("/proc/net/tcp", "r");
    if (!fp) {
        printf("[]\n");
        return 0;
    }

    char line[512];
    int first = 1;
    printf("[");
    if (fgets(line, sizeof(line), fp)) { /* skip header */ }
    while (fgets(line, sizeof(line), fp)) {
        unsigned int sl = 0, local_ip = 0, local_port = 0, rem_ip = 0, rem_port = 0;
        unsigned int st = 0, txq = 0, rxq = 0, tr = 0, tm_when = 0, retrnsmt = 0, uid = 0;
        int timeout = 0;
        unsigned long inode = 0;
        int matched = sscanf(
            line,
            "%u: %8X:%4X %8X:%4X %2X %8X:%8X %2X:%8X %8X %u %d %lu",
            &sl, &local_ip, &local_port, &rem_ip, &rem_port, &st,
            &txq, &rxq, &tr, &tm_when, &retrnsmt, &uid, &timeout, &inode
        );
        if (matched >= 14 && has_inode(inodes, inode_count, inode)) {
            if (rem_ip == 0 && rem_port == 0) continue;
            struct in_addr addr;
            addr.s_addr = rem_ip;
            char ip_str[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &addr, ip_str, sizeof(ip_str));
            if (!first) printf(",");
            first = 0;
            printf(
                "{\"ip\":\"%s\",\"port\":%u,\"protocol\":\"tcp\",\"pid\":%ld,\"source\":\"c_procfs\"}",
                ip_str, rem_port, pid
            );
        }
    }
    printf("]\n");
    fclose(fp);
    return 0;
}

static int cmd_keystroke_stats(int window_ms) {
    struct termios oldt, newt;
    if (tcgetattr(STDIN_FILENO, &oldt) != 0) {
        printf("{\"total_keys\":0,\"backspace_count\":0,\"duration_ms\":0}\n");
        return 0;
    }
    newt = oldt;
    newt.c_lflag &= ~(ICANON | ECHO);
    tcsetattr(STDIN_FILENO, TCSANOW, &newt);

    double start = now_ms();
    double first_key = 0.0;
    double last_key = 0.0;
    double iki_sum = 0.0;
    int total_keys = 0;
    int backspaces = 0;

    while ((now_ms() - start) < (double)window_ms) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        struct timeval tv = {0, 50000};
        int ready = select(STDIN_FILENO + 1, &rfds, NULL, NULL, &tv);
        if (ready > 0) {
            unsigned char ch = 0;
            if (read(STDIN_FILENO, &ch, 1) == 1) {
                double t = now_ms();
                if (ch == '\n' || ch == '\r') break;
                if (total_keys == 0) {
                    first_key = t;
                } else {
                    iki_sum += (t - last_key);
                }
                last_key = t;
                total_keys++;
                if (ch == 0x7f || ch == 0x08) {
                    backspaces++;
                }
                /* Intentionally discard `ch` immediately for privacy */
            }
        }
    }

    tcsetattr(STDIN_FILENO, TCSANOW, &oldt);

    double duration = (total_keys >= 2) ? (last_key - first_key) : 1.0;
    if (duration <= 0.0) duration = 1.0;
    double avg_iki = (total_keys >= 2) ? (iki_sum / (double)(total_keys - 1)) : 0.0;
    double kps = (total_keys > 0) ? ((double)total_keys / duration) * 1000.0 : 0.0;
    double corr_pct = (total_keys > 0) ? ((double)backspaces / (double)total_keys) * 100.0 : 0.0;

    printf(
        "{\"total_keys\":%d,\"backspace_count\":%d,\"duration_ms\":%.2f,"
        "\"avg_iki_ms\":%.2f,\"keys_per_sec\":%.2f,\"correction_rate_pct\":%.2f}\n",
        total_keys, backspaces, duration, avg_iki, kps, corr_pct
    );
    return 0;
}

static volatile sig_atomic_t g_winch = 0;

static void on_sigwinch(int sig) {
    (void)sig;
    g_winch = 1;
}

static int write_all(int fd, const unsigned char *buf, ssize_t len) {
    ssize_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, (size_t)(len - off));
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += w;
    }
    return 0;
}

static void write_ks_stats_file(
    pid_t shell_pid,
    int total_keys,
    int backspaces,
    double iki_sum
) {
    if (total_keys < 2 || shell_pid <= 0) return;
    double duration = (iki_sum >= 1.0) ? iki_sum : 1.0;
    double avg_iki = iki_sum / (double)(total_keys - 1);
    double kps = ((double)total_keys / duration) * 1000.0;
    double corr_pct = ((double)backspaces / (double)total_keys) * 100.0;

    char tmp_path[128];
    char final_path[128];
    snprintf(tmp_path, sizeof(tmp_path), "/tmp/.shellsense_ks_%ld.tmp", (long)shell_pid);
    snprintf(final_path, sizeof(final_path), "/tmp/.shellsense_ks_%ld.json", (long)shell_pid);

    FILE *fp = fopen(tmp_path, "w");
    if (!fp) return;
    fprintf(
        fp,
        "{\"total_keys\":%d,\"backspace_count\":%d,\"duration_ms\":%.2f,"
        "\"avg_iki_ms\":%.2f,\"keys_per_sec\":%.2f,\"correction_rate_pct\":%.2f}\n",
        total_keys, backspaces, duration, avg_iki, kps, corr_pct
    );
    fclose(fp);
    rename(tmp_path, final_path);
}

static int cmd_pty_shell(int argc, char **argv) {
    const char *shell_path = getenv("SHELL");
    if (!shell_path || !*shell_path) shell_path = "/bin/bash";

    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO)) {
        execvp(shell_path, argv);
        return 127;
    }

    struct termios orig_termios;
    if (tcgetattr(STDIN_FILENO, &orig_termios) != 0) {
        execvp(shell_path, argv);
        return 127;
    }
    struct winsize ws;
    if (ioctl(STDIN_FILENO, TIOCGWINSZ, &ws) != 0) {
        ws.ws_row = 24;
        ws.ws_col = 80;
        ws.ws_xpixel = 0;
        ws.ws_ypixel = 0;
    }

    int master_fd = -1;
    pid_t child = forkpty(&master_fd, NULL, &orig_termios, &ws);
    if (child < 0) {
        execvp(shell_path, argv);
        return 127;
    }

    if (child == 0) {
        setenv("SHELLSENSE_PTY", "1", 1);
        char pid_buf[32];
        snprintf(pid_buf, sizeof(pid_buf), "%ld", (long)getpid());
        setenv("SHELLSENSE_PTY_PID", pid_buf, 1);

        char **child_argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
        if (!child_argv) _exit(127);
        child_argv[0] = (char *)shell_path;
        for (int i = 1; i < argc; i++) {
            child_argv[i] = argv[i];
        }
        child_argv[argc] = NULL;
        execvp(shell_path, child_argv);
        _exit(127);
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_sigwinch;
    sigaction(SIGWINCH, &sa, NULL);

    struct termios raw = orig_termios;
    raw.c_iflag &= ~(ICRNL | IXON | INLCR | IGNCR | ISTRIP | BRKINT | PARMRK);
    raw.c_oflag &= ~OPOST;
    raw.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    raw.c_cflag &= ~(CSIZE | PARENB);
    raw.c_cflag |= CS8;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSANOW, &raw);

    double last_key = 0.0;
    double iki_sum = 0.0;
    int total_keys = 0;
    int backspaces = 0;
    int esc_state = 0; /* 0: normal, 1: got ESC, 2: inside CSI/OSC */

    unsigned char buf[4096];
    int status = 0;
    int child_alive = 1;

    while (child_alive) {
        if (g_winch) {
            g_winch = 0;
            struct winsize cur_ws;
            if (ioctl(STDIN_FILENO, TIOCGWINSZ, &cur_ws) == 0) {
                ioctl(master_fd, TIOCSWINSZ, &cur_ws);
            }
        }

        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(STDIN_FILENO, &rfds);
        FD_SET(master_fd, &rfds);
        int max_fd = (master_fd > STDIN_FILENO ? master_fd : STDIN_FILENO) + 1;
        struct timeval tv = {0, 200000};
        int ready = select(max_fd, &rfds, NULL, NULL, &tv);
        if (ready < 0) {
            if (errno == EINTR) continue;
            break;
        }

        if (FD_ISSET(master_fd, &rfds)) {
            ssize_t n = read(master_fd, buf, sizeof(buf));
            if (n <= 0) {
                if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                    /* continue */
                } else {
                    break;
                }
            } else {
                write_all(STDOUT_FILENO, buf, n);
            }
        }

        if (FD_ISSET(STDIN_FILENO, &rfds)) {
            ssize_t n = read(STDIN_FILENO, buf, sizeof(buf));
            if (n <= 0) {
                if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
                    /* continue */
                } else {
                    break;
                }
            } else {
                write_all(master_fd, buf, n);
                pid_t fg_pgid = tcgetpgrp(master_fd);
                if (fg_pgid == child) {
                    double batch_t = now_ms();
                    for (ssize_t i = 0; i < n; i++) {
                        unsigned char ch = buf[i];
                        if (esc_state == 1) {
                            esc_state = (ch == '[' || ch == 'O' || ch == ']') ? 2 : 0;
                            continue;
                        }
                        if (esc_state == 2) {
                            if ((ch >= 0x40 && ch <= 0x7e) || ch == 0x07) {
                                esc_state = 0;
                            }
                            continue;
                        }
                        if (ch == 0x1b) {
                            esc_state = 1;
                            continue;
                        }
                        if (ch == '\r' || ch == '\n') {
                            write_ks_stats_file(child, total_keys, backspaces, iki_sum);
                            last_key = 0.0;
                            iki_sum = 0.0;
                            total_keys = 0;
                            backspaces = 0;
                            continue;
                        }
                        if (ch == 0x03 || ch == 0x15 || ch == 0x04) {
                            /* Ctrl+C, Ctrl+U, Ctrl+D resets partial line metrics */
                            last_key = 0.0;
                            iki_sum = 0.0;
                            total_keys = 0;
                            backspaces = 0;
                            continue;
                        }
                        if (ch == 0x7f || ch == 0x08) {
                            if (total_keys > 0) {
                                double gap = batch_t - last_key;
                                if (gap > 3000.0) gap = 3000.0;
                                iki_sum += gap;
                            }
                            last_key = batch_t;
                            total_keys++;
                            backspaces++;
                            continue;
                        }
                        if (ch >= 0x20) {
                            if (total_keys > 0) {
                                double gap = batch_t - last_key;
                                if (gap > 3000.0) gap = 3000.0;
                                iki_sum += gap;
                            }
                            last_key = batch_t;
                            total_keys++;
                        }
                        /* Strictly discard `ch` for privacy */
                    }
                } else {
                    /* Child command owns TTY (e.g. sudo, vim, ssh): reset idle buffer */
                    last_key = 0.0;
                    iki_sum = 0.0;
                    total_keys = 0;
                    backspaces = 0;
                    esc_state = 0;
                }
            }
        }

        pid_t w = waitpid(child, &status, WNOHANG);
        if (w == child) {
            child_alive = 0;
        }
    }

    /* Drain any trailing output from master_fd */
    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(master_fd, &rfds);
        struct timeval tv = {0, 30000};
        if (select(master_fd + 1, &rfds, NULL, NULL, &tv) <= 0) break;
        ssize_t n = read(master_fd, buf, sizeof(buf));
        if (n <= 0) break;
        write_all(STDOUT_FILENO, buf, n);
    }

    tcsetattr(STDIN_FILENO, TCSANOW, &orig_termios);
    close(master_fd);

    if (child_alive) {
        waitpid(child, &status, 0);
    }
    char ks_path[128];
    snprintf(ks_path, sizeof(ks_path), "/tmp/.shellsense_ks_%ld.json", (long)child);
    unlink(ks_path);

    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 2 && strcmp(argv[1], "--pty") == 0) {
        return cmd_pty_shell(argc - 1, argv + 1);
    }
    if (argc >= 3 && strcmp(argv[1], "--sockets") == 0) {
        long pid = strtol(argv[2], NULL, 10);
        return cmd_sockets(pid);
    }
    if (argc >= 2 && strcmp(argv[1], "--keystroke-stats") == 0) {
        int ms = (argc >= 3) ? atoi(argv[2]) : 5000;
        if (ms < 100) ms = 100;
        if (ms > 60000) ms = 60000;
        return cmd_keystroke_stats(ms);
    }
    fprintf(stderr, "Usage: %s --pty [args] | --sockets <pid> | --keystroke-stats <ms>\n", argv[0]);
    return 1;
}
