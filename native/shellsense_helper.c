/*
 * ShellSense 2.0 Lightweight Native Linux Helper
 * 1. Fast /proc/<pid>/fd <-> /proc/net/tcp socket-to-PID correlation (--sockets <pid>)
 * 2. Privacy-preserving keystroke timing probe (--keystroke-stats <ms>)
 *    Strictly measures timestamps and backspace count; NEVER stores typed characters.
 */

#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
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

int main(int argc, char **argv) {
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
    fprintf(stderr, "Usage: %s --sockets <pid> | --keystroke-stats <ms>\n", argv[0]);
    return 1;
}
